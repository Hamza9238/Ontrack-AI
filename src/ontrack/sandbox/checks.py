"""Phase 2 sandbox-backed engineering checks executed inside hardened Docker containers."""

from __future__ import annotations

from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import AffectedLocation, Finding, Severity
from ontrack.orchestrator.checks.base import CheckContext, CheckResult
from ontrack.sandbox.artifacts import ArtifactStore
from ontrack.sandbox.models import (
    ExecutionStatus,
    NetworkPolicy,
    ResourceLimits,
    SandboxSpec,
)


class SandboxContainerBuildCheck:
    """Layer 7 (Deployment Simulation): Verify project Dockerfiles build in an isolated sandbox."""

    check_id = "infra.sandbox_docker_build"
    name = "Isolated Dockerfile Build Verification"
    layer = EngineeringLayer.HOSTING_CLOUD
    verification_mode = VerificationMode.DEPLOYMENT_SIMULATION

    def __init__(self, timeout_seconds: int = 120) -> None:
        self._timeout_seconds = timeout_seconds

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(a.kind == "dockerfile" for a in profile.infra_artifacts)

    def run(self, ctx: CheckContext) -> CheckResult:
        if ctx.sandbox is None:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason="Sandbox backend not enabled.",
            )

        dockerfiles = [a.path for a in ctx.profile.infra_artifacts if a.kind == "dockerfile"]
        evidence_records = []
        findings: list[Finding] = []
        any_executed = False

        for idx, df_rel in enumerate(dockerfiles, start=1):
            result = ctx.sandbox.build_image(
                context_dir=ctx.root_path,
                dockerfile=df_rel,
                step_id=f"docker_build_{idx}",
                run_id=ctx.run_id,
                timeout_seconds=self._timeout_seconds,
                artifact_store=ctx.artifact_store,
            )
            ev_id = ctx.next_evidence_id()
            summary = (
                f"Docker build for '{df_rel}' finished with status={result.status.value} "
                f"(exit_code={result.exit_code}, duration={result.duration_seconds:.2f}s)."
            )
            evidence_records.append(
                ArtifactStore.to_evidence_record(
                    evidence_id=ev_id,
                    layer=self.layer,
                    tool_name="ontrack.docker_sandbox",
                    check_id=self.check_id,
                    verification_mode=self.verification_mode,
                    summary=summary,
                    result=result,
                )
            )

            if result.status == ExecutionStatus.UNAVAILABLE:
                return CheckResult(
                    check_id=self.check_id,
                    layer=self.layer,
                    verification_mode=self.verification_mode,
                    executed=False,
                    skip_reason=result.error_message or "Docker daemon unavailable.",
                    evidence=evidence_records,
                )

            any_executed = True
            if result.status != ExecutionStatus.SUCCEEDED:
                title = (
                    f"Dockerfile build timed out for {df_rel}"
                    if result.timed_out
                    else f"Dockerfile build failed in sandbox for {df_rel}"
                )
                findings.append(
                    Finding(
                        finding_id=ctx.next_finding_id(),
                        rule_id="INFRA-005",
                        layer=self.layer,
                        title=title,
                        severity=Severity.HIGH,
                        description=(
                            f"Building '{df_rel}' inside the isolated sandbox failed "
                            f"(status={result.status.value}, exit_code={result.exit_code}). "
                            "Unbuildable container definitions block reproducible deployments."
                        ),
                        evidence_ids=[ev_id],
                        affected_locations=[AffectedLocation(file_path=df_rel)],
                        reproduction_steps=[
                            f"Run `docker build -f {df_rel} .` from project root.",
                            f"Inspect collected logs at {result.artifact_dir or 'sandbox artifacts'}.",
                        ],
                        recommendation=(
                            "Fix broken base images, missing files, or dependency install errors "
                            "in the Dockerfile and re-verify the build."
                        ),
                    )
                )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=any_executed,
            evidence=evidence_records,
            findings=findings,
        )


class SandboxPytestCheck:
    """Layer 13 (Automated Runtime Test): Execute pytest inside an air-gapped Docker container."""

    check_id = "testing.sandbox_pytest"
    name = "Sandboxed Python Test Suite Execution (pytest)"
    layer = EngineeringLayer.TESTING
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(
        self,
        *,
        image: str = "python:3.13-slim",
        timeout_seconds: int = 120,
        limits: ResourceLimits | None = None,
    ) -> None:
        self._image = image
        self._timeout_seconds = timeout_seconds
        self._limits = limits or ResourceLimits(memory_mb=512, cpus=1.0, pids_limit=128)

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(f.lower().endswith(".py") for f in profile.test_files)

    def run(self, ctx: CheckContext) -> CheckResult:
        if ctx.sandbox is None:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason="Sandbox backend not enabled.",
            )

        spec = SandboxSpec(
            step_id="pytest_suite",
            image=self._image,
            command=[
                "python",
                "-m",
                "pytest",
                "-q",
                "-o",
                "cache_dir=/tmp/pytest_cache",
                "--junitxml=/artifacts/junit.xml",
            ],
            workspace_path=ctx.root_path,
            timeout_seconds=self._timeout_seconds,
            network_policy=NetworkPolicy.NONE,
            limits=self._limits,
            env_vars={
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": "/workspace/src:/workspace",
                "HOME": "/tmp",
            },
        )
        result = ctx.sandbox.run(
            spec,
            run_id=ctx.run_id,
            artifact_store=ctx.artifact_store,
        )

        ev_id = ctx.next_evidence_id()
        summary = (
            f"Sandboxed pytest run finished with status={result.status.value} "
            f"(exit_code={result.exit_code}, duration={result.duration_seconds:.2f}s, "
            f"network={result.network_policy.value})."
        )
        evidence = ArtifactStore.to_evidence_record(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.docker_sandbox.pytest",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=summary,
            result=result,
        )

        if result.status == ExecutionStatus.UNAVAILABLE:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=result.error_message or "Docker daemon unavailable.",
                evidence=[evidence],
            )

        findings: list[Finding] = []
        if result.timed_out:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="TEST-003",
                    layer=self.layer,
                    title="Automated test suite timed out in isolated sandbox",
                    severity=Severity.HIGH,
                    description=(
                        f"pytest exceeded the {self._timeout_seconds}s execution timeout inside "
                        "the isolated sandbox container and was forcibly terminated."
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=[
                        "Run `ontrack sandbox run <project> --cmd \"python -m pytest -q\"`.",
                        f"Inspect collected logs in {result.artifact_dir or 'sandbox artifacts'}.",
                    ],
                    recommendation=(
                        "Identify hanging tests, unmocked network calls (sandbox runs with --network=none), "
                        "or infinite loops."
                    ),
                )
            )
        elif result.status != ExecutionStatus.SUCCEEDED:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="TEST-002",
                    layer=self.layer,
                    title="Automated test suite failed in isolated sandbox",
                    severity=Severity.HIGH,
                    description=(
                        f"pytest exited with code {result.exit_code} inside the air-gapped sandbox container."
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=[
                        "Run `python -m pytest -q` inside an isolated container without network access.",
                        f"Inspect stdout.log / stderr.log in {result.artifact_dir or 'sandbox artifacts'}.",
                    ],
                    recommendation="Fix failing tests or missing test isolation before deployment.",
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


def get_sandbox_checks() -> list:
    """Return the Phase 2 sandbox-backed engineering checks."""
    return [
        SandboxContainerBuildCheck(),
        SandboxPytestCheck(),
    ]
