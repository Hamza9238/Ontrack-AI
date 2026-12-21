"""Phase 7 LayerCheck plugins for Layer 7 (Hosting & Cloud) and Layer 8 (CI/CD & Version Control)."""

from __future__ import annotations

import os
from pathlib import Path
import py_compile

from ontrack.devops.cicd import CicdGovernanceAuditor
from ontrack.devops.infra import (
    CloudConfigInspector,
    DeploymentRollbackVerifier,
    InfraDeploymentAuditor,
)
from ontrack.devops.models import CloudSnapshot, GitHubGovernanceSnapshot
from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import (
    AffectedLocation,
    EvidenceRecord,
    Finding,
    Severity,
)
from ontrack.orchestrator.checks.base import CheckContext, CheckResult

_SEV_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class HostingDeepConfigCheck:
    """Layer 7 (Config Inspection): .dockerignore, ADD URLs, env-var coverage, K8s probes/PDB, Terraform state."""

    check_id = "infra.deep_hosting_iac_audit"
    name = "Deep Docker, Env-Var, Kubernetes & Terraform IaC Audit"
    layer = EngineeringLayer.HOSTING_CLOUD
    verification_mode = VerificationMode.CONFIG_INSPECTION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_containers_or_iac or profile.has_backend_api or profile.has_frontend

    def run(self, ctx: CheckContext) -> CheckResult:
        files_audited, env_audit, issues = InfraDeploymentAuditor().audit_static_infra(ctx.root_path)
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.infra_auditor",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Audited {files_audited} infra/IaC file(s) and {len(env_audit.referenced_in_code)} env var(s); "
                f"found {len(issues)} issue(s)."
            ),
            raw_output="\n".join(
                f"[{i.rule_id}] {i.title} ({i.file_path or 'env'})" for i in issues
            )
            or "No static hosting/IaC/env-var defects detected.",
            structured_data={
                "files_audited": files_audited,
                "env_audit": env_audit.model_dump(),
                "issues": [i.model_dump() for i in issues],
            },
        )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                description=iss.description,
                evidence_ids=[ev_id],
                affected_locations=(
                    [AffectedLocation(file_path=iss.file_path, line_start=iss.line)]
                    if iss.file_path
                    else []
                ),
                reproduction_steps=[f"Run `ontrack infra hosting <project>` and inspect {iss.file_path or 'configs'}."],
                recommendation=iss.recommendation,
            )
            for iss in issues
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class HostingDeploymentRestartCheck:
    """Layer 7 (Deployment Simulation): Rollback readiness & simulated service restart/health verification."""

    check_id = "infra.deployment_rollback_simulation"
    name = "Deployment Rollback & Service Restart Health Simulation"
    layer = EngineeringLayer.HOSTING_CLOUD
    verification_mode = VerificationMode.DEPLOYMENT_SIMULATION

    def __init__(self, *, api_url: str | None = None, asgi_app: str | None = None) -> None:
        self._api_url = api_url
        self._asgi_app = asgi_app

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_containers_or_iac or profile.has_backend_api

    def run(self, ctx: CheckContext) -> CheckResult:
        res = DeploymentRollbackVerifier().verify(
            ctx.root_path, api_url=self._api_url, asgi_app=self._asgi_app
        )
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.rollback_verifier",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Rollback config={res.has_rollback_procedure}; restart_sim={res.restart_simulation_executed} "
                f"(cycles_passed={res.restart_cycles_passed}, health={res.health_endpoint or 'none'})."
            ),
            raw_output=res.skip_reason
            or f"Rollback evidence: {res.rollback_evidence}\nRestart cycles passed: {res.restart_cycles_passed} ({res.health_endpoint})",
            structured_data=res.model_dump(),
        )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                description=iss.description,
                evidence_ids=[ev_id],
                reproduction_steps=["Run `ontrack infra hosting <project>` to replay rollback/restart verification."],
                recommendation=iss.recommendation,
            )
            for iss in res.issues
        ]
        executed = res.restart_simulation_executed or bool(findings)
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=executed,
            skip_reason=None if executed else (res.skip_reason or "Restart simulation did not execute."),
            evidence=[evidence],
            findings=findings,
        )


class HostingCloudIntegrationCheck:
    """Layer 7 (External Integration): Authorized read-only cloud account posture inspection."""

    check_id = "infra.cloud_readonly_integration"
    name = "Authorized Read-Only Cloud Account Inspection"
    layer = EngineeringLayer.HOSTING_CLOUD
    verification_mode = VerificationMode.EXTERNAL_INTEGRATION

    def __init__(self, *, cloud_snapshot: CloudSnapshot | None = None) -> None:
        self._snapshot = cloud_snapshot

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_containers_or_iac or profile.has_backend_api or self._snapshot is not None

    def run(self, ctx: CheckContext) -> CheckResult:
        res = CloudConfigInspector().inspect(self._snapshot)
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.cloud_inspector",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Inspected read-only {res.provider.upper()} cloud snapshot; found {len(res.issues)} issue(s)."
                if res.connected and res.provider
                else f"Cloud inspection skipped: {res.skip_reason}"
            ),
            raw_output=res.skip_reason
            or "\n".join(f"[{i.rule_id}] {i.title}" for i in res.issues)
            or "All read-only cloud posture checks passed.",
            structured_data=res.model_dump(),
        )
        if not res.connected:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=res.skip_reason,
                evidence=[evidence],
            )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.HIGH),
                description=iss.description,
                evidence_ids=[ev_id],
                reproduction_steps=["Inspect cloud IAM/storage/DB configuration via read-only cloud integration."],
                recommendation=iss.recommendation,
            )
            for iss in res.issues
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class CicdDeepPipelineCheck:
    """Layer 8 (Config Inspection): Workflow pinning, permissions, injection, approvals, and Git history hygiene."""

    check_id = "cicd.deep_pipeline_and_git_audit"
    name = "Deep CI/CD Security, Approval Gate & Git History Audit"
    layer = EngineeringLayer.CICD_VERSION_CONTROL
    verification_mode = VerificationMode.CONFIG_INSPECTION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        auditor = CicdGovernanceAuditor()
        hygiene, git_issues = auditor.audit_git_hygiene(ctx.root_path)
        workflows, wf_issues = auditor.audit_workflows(ctx.root_path)
        # Keep lockfile check in CicdBuildReproducibilityCheck to avoid duplicate rule reporting
        issues = [i for i in wf_issues + git_issues if i.rule_id != "CICD-006"]

        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.cicd_deep_auditor",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Audited {len(workflows)} workflow(s) and Git repo hygiene "
                f"(commits={hygiene.commit_count}, history_secrets={len(hygiene.sensitive_files_in_history)}); "
                f"found {len(issues)} issue(s)."
            ),
            raw_output="\n".join(
                f"[{i.rule_id}] {i.title} ({i.file_path or 'repo'})" for i in issues
            )
            or "No CI/CD security or Git history issues detected.",
            structured_data={
                "workflows": workflows,
                "git_hygiene": hygiene.model_dump(),
                "issues": [i.model_dump() for i in issues],
            },
        )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                description=iss.description,
                evidence_ids=[ev_id],
                affected_locations=(
                    [AffectedLocation(file_path=iss.file_path, line_start=iss.line)]
                    if iss.file_path
                    else []
                ),
                reproduction_steps=[f"Run `ontrack infra cicd <project>` and inspect {iss.file_path or 'Git history'}."],
                recommendation=iss.recommendation,
            )
            for iss in issues
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class CicdBuildReproducibilityCheck:
    """Layer 8 (Automated Runtime Test): Lockfile reproducibility & deterministic source build/compile stage."""

    check_id = "cicd.build_reproducibility_stage"
    name = "Build Reproducibility (Lockfile) & Source Compile Verification"
    layer = EngineeringLayer.CICD_VERSION_CONTROL
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        hygiene, git_issues = CicdGovernanceAuditor().audit_git_hygiene(ctx.root_path)
        lock_issues = [i for i in git_issues if i.rule_id == "CICD-006"]

        # Verify Python source compilation (deterministic build stage smoke test)
        compile_errors: list[str] = []
        compiled_count = 0
        for curr_root, dirs, files in os.walk(ctx.root_path):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                if not fname.endswith(".py"):
                    continue
                fpath = curr / fname
                try:
                    py_compile.compile(str(fpath), doraise=True)
                    compiled_count += 1
                except py_compile.PyCompileError as exc:
                    rel = fpath.relative_to(ctx.root_path).as_posix()
                    compile_errors.append(f"{rel}: {exc.msg}")

        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.build_verifier",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Lockfiles={len(hygiene.lockfiles_found)}; compiled {compiled_count} Python file(s) "
                f"with {len(compile_errors)} syntax/build error(s)."
            ),
            raw_output="\n".join(compile_errors) if compile_errors else f"Compiled {compiled_count} Python file(s) cleanly.",
            structured_data={
                "lockfiles": hygiene.lockfiles_found,
                "compiled_files": compiled_count,
                "compile_errors": compile_errors,
            },
        )

        findings: list[Finding] = []
        for iss in lock_issues:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id=iss.rule_id,
                    layer=self.layer,
                    title=iss.title,
                    severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                    description=iss.description,
                    evidence_ids=[ev_id],
                    affected_locations=(
                        [AffectedLocation(file_path=iss.file_path)] if iss.file_path else []
                    ),
                    reproduction_steps=["Inspect repository for committed dependency lockfiles."],
                    recommendation=iss.recommendation,
                )
            )
        if compile_errors:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="CICD-011",
                    layer=self.layer,
                    title=f"Build stage failed: {len(compile_errors)} Python source file(s) failed compilation",
                    severity=Severity.HIGH,
                    description="; ".join(compile_errors[:5]),
                    evidence_ids=[ev_id],
                    reproduction_steps=["Run `python -m compileall .` in project root."],
                    recommendation="Fix syntax/build errors before merging or deploying.",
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


class CicdGovernanceIntegrationCheck:
    """Layer 8 (External Integration): Read-only GitHub branch protection & PR governance inspection."""

    check_id = "cicd.github_branch_protection"
    name = "GitHub Branch Protection & Repository Governance Check"
    layer = EngineeringLayer.CICD_VERSION_CONTROL
    verification_mode = VerificationMode.EXTERNAL_INTEGRATION

    def __init__(
        self,
        *,
        github_snapshot: GitHubGovernanceSnapshot | None = None,
        github_repo: str | None = None,
        github_token: str | None = None,
    ) -> None:
        self._snapshot = github_snapshot
        self._repo = github_repo
        self._token = github_token

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        verified, skip_reason, issues = CicdGovernanceAuditor().audit_github_governance(
            snapshot=self._snapshot,
            github_repo=self._repo,
            github_token=self._token,
        )
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.github_governance",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Verified remote branch-protection governance; found {len(issues)} issue(s)."
                if verified
                else f"Remote branch-protection check skipped: {skip_reason}"
            ),
            raw_output=skip_reason
            or "\n".join(f"[{i.rule_id}] {i.title}" for i in issues)
            or "Branch protection requirements satisfied.",
            structured_data={
                "verified": verified,
                "skip_reason": skip_reason,
                "issues": [i.model_dump() for i in issues],
            },
        )
        if not verified:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=skip_reason,
                evidence=[evidence],
            )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.HIGH),
                description=iss.description,
                evidence_ids=[ev_id],
                reproduction_steps=["Inspect repository branch protection settings on default branch."],
                recommendation=iss.recommendation,
            )
            for iss in issues
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


def get_phase7_checks(
    *,
    api_url: str | None = None,
    asgi_app: str | None = None,
    cloud_snapshot: CloudSnapshot | None = None,
    github_snapshot: GitHubGovernanceSnapshot | None = None,
    github_repo: str | None = None,
    github_token: str | None = None,
) -> list:
    """Return all Phase 7 Hosting/Cloud and CI/CD Governance checks (Layers 7 & 8)."""
    return [
        HostingDeepConfigCheck(),
        HostingDeploymentRestartCheck(api_url=api_url, asgi_app=asgi_app),
        HostingCloudIntegrationCheck(cloud_snapshot=cloud_snapshot),
        CicdDeepPipelineCheck(),
        CicdBuildReproducibilityCheck(),
        CicdGovernanceIntegrationCheck(
            github_snapshot=github_snapshot,
            github_repo=github_repo,
            github_token=github_token,
        ),
    ]
