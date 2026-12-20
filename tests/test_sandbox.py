"""Comprehensive tests for Phase 2 Secure Execution Engine (Docker sandbox, limits, timeouts, networking, artifacts)."""

from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus, ReadinessVerdict
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.sandbox.artifacts import ArtifactStore
from ontrack.sandbox.docker_runner import DockerSandboxBackend
from ontrack.sandbox.models import (
    ExecutionStatus,
    NetworkPolicy,
    ResourceLimits,
    SandboxExecutionResult,
    SandboxPreflightResult,
    SandboxSpec,
)


def _ok(args: list[str], stdout: str = "", stderr: str = "", rc: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=args, returncode=rc, stdout=stdout, stderr=stderr)


def test_resource_limits_defaults_swap_and_validates_bounds() -> None:
    limits = ResourceLimits(memory_mb=256, cpus=0.5, pids_limit=64)
    assert limits.memory_swap_mb == 256

    with pytest.raises(ValueError, match="memory_swap_mb"):
        ResourceLimits(memory_mb=512, memory_swap_mb=256)


def test_build_run_args_enforces_full_hardening_and_limits(tmp_path: Path) -> None:
    backend = DockerSandboxBackend()
    ws = tmp_path / "project"
    ws.mkdir()
    out_dir = tmp_path / "artifacts"
    out_dir.mkdir()

    spec = SandboxSpec(
        step_id="unit_tests",
        image="python:3.13-slim",
        command=["python", "-m", "pytest", "-q"],
        workspace_path=ws,
        timeout_seconds=45,
        network_policy=NetworkPolicy.NONE,
        limits=ResourceLimits(memory_mb=256, cpus=0.5, pids_limit=64, tmpfs_mb=32),
        env_vars={"PYTHONPATH": "/workspace/src"},
    )

    args = backend.build_run_args(
        spec,
        docker_binary="/usr/bin/docker",
        container_name="ontrack-test-1",
        run_id="run-123",
        container_out_dir=out_dir,
        network_name="none",
    )

    assert args[:4] == ["/usr/bin/docker", "run", "--rm", "--name"]
    assert "--memory=256m" in args
    assert "--memory-swap=256m" in args
    assert "--cpus=0.5" in args
    assert "--pids-limit=64" in args
    assert "--network=none" in args
    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges:true" in args
    assert "--read-only" in args
    assert "/tmp:rw,noexec,nosuid,size=32m" in args
    assert "65534:65534" in args
    assert f"{ws.resolve()}:/workspace:ro" in args
    assert f"{out_dir.resolve()}:/artifacts:rw" in args
    assert "PYTHONPATH=/workspace/src" in args
    assert args[-4:] == ["python", "-m", "pytest", "-q"]


def test_sandbox_timeout_forces_container_removal_and_saves_partial_logs(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_runner(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
        calls.append(cmd)
        if cmd[1] == "version":
            return _ok(cmd, stdout="28.3.0\n")
        if cmd[1] == "info":
            return _ok(cmd, stdout="28.3.0\n")
        if cmd[1] == "run":
            raise subprocess.TimeoutExpired(
                cmd=cmd,
                timeout=kwargs.get("timeout", 5),
                output="partial stdout before hang\n",
                stderr="hanging...\n",
            )
        if cmd[1] == "rm":
            return _ok(cmd)
        raise AssertionError(f"Unexpected docker command: {cmd}")

    backend = DockerSandboxBackend(runner=fake_runner, which_fn=lambda _: "docker")
    store = ArtifactStore(tmp_path / "artifacts")
    ws = tmp_path / "proj"
    ws.mkdir()

    spec = SandboxSpec(
        step_id="slow_step",
        image="python:3.13-slim",
        command=["python", "-c", "while True: pass"],
        workspace_path=ws,
        timeout_seconds=2,
    )
    result = backend.run(spec, run_id="run-timeout", artifact_store=store)

    assert result.status == ExecutionStatus.TIMED_OUT
    assert result.timed_out is True
    assert "partial stdout before hang" in result.stdout
    assert "hanging..." in result.stderr
    assert any(c[:3] == ["docker", "rm", "-f"] and c[3] == result.container_name for c in calls)
    assert result.artifact_dir is not None
    assert (Path(result.artifact_dir) / "execution_result.json").exists()
    assert (Path(result.artifact_dir) / "stdout.log").exists()


def test_sandbox_isolated_internal_network_created_and_cleaned_up(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_runner(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
        calls.append(cmd)
        if cmd[1] == "version":
            return _ok(cmd, stdout="28.3.0\n")
        if cmd[1] == "info":
            return _ok(cmd, stdout="28.3.0\n")
        if cmd[1] == "network" and cmd[2] == "create":
            return _ok(cmd, stdout="net-id\n")
        if cmd[1] == "run":
            return _ok(cmd, stdout="service check ok\n", rc=0)
        if cmd[1] == "network" and cmd[2] == "rm":
            return _ok(cmd)
        raise AssertionError(f"Unexpected docker command: {cmd}")

    backend = DockerSandboxBackend(runner=fake_runner, which_fn=lambda _: "docker")
    store = ArtifactStore(tmp_path / "artifacts")
    ws = tmp_path / "proj"
    ws.mkdir()

    spec = SandboxSpec(
        step_id="db_integration",
        image="python:3.13-slim",
        command=["python", "-m", "pytest"],
        workspace_path=ws,
        network_policy=NetworkPolicy.ISOLATED_INTERNAL,
    )
    result = backend.run(spec, run_id="run-net", artifact_store=store)

    assert result.status == ExecutionStatus.SUCCEEDED
    create_calls = [c for c in calls if c[1:3] == ["network", "create"]]
    rm_calls = [c for c in calls if c[1:3] == ["network", "rm"]]
    assert len(create_calls) == 1
    assert "--internal" in create_calls[0]
    net_name = create_calls[0][-1]
    assert f"--network={net_name}" in result.docker_args
    assert len(rm_calls) == 1
    assert rm_calls[0][-1] == net_name


def test_artifact_store_hashes_files_and_enforces_size_budget(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "store")
    step_dir, out_dir = store.prepare_step_dirs("run-art", "pytest_step")

    (out_dir / "junit.xml").write_text("<testsuite tests='2'/>", encoding="utf-8")
    (out_dir / "too_big.bin").write_bytes(b"X" * 5000)

    raw_res = SandboxExecutionResult(
        run_id="run-art",
        step_id="pytest_step",
        container_name="ontrack-art-1",
        image="python:3.13-slim",
        command=["pytest"],
        status=ExecutionStatus.SUCCEEDED,
        exit_code=0,
        network_policy=NetworkPolicy.NONE,
        limits=ResourceLimits(max_artifact_bytes=2048),
        stdout="2 passed\n",
        stderr="",
    )
    recorded = store.record_execution(step_dir, out_dir, raw_res)
    rel_paths = {a.relative_path for a in recorded.artifacts}

    assert "stdout.log" in rel_paths
    assert "stderr.log" in rel_paths
    assert "files/junit.xml" in rel_paths
    assert "files/too_big.bin" not in rel_paths
    assert not (out_dir / "too_big.bin").exists()
    for art in recorded.artifacts:
        assert len(art.sha256) == 64


def test_build_image_cleans_up_ephemeral_tag(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_runner(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
        calls.append(cmd)
        if cmd[1] in {"version", "info"}:
            return _ok(cmd, stdout="28.3.0\n")
        if cmd[1] == "build":
            return _ok(cmd, stdout="Successfully built abc123\n", rc=0)
        if cmd[1] == "rmi":
            return _ok(cmd)
        raise AssertionError(f"Unexpected docker command: {cmd}")

    backend = DockerSandboxBackend(runner=fake_runner, which_fn=lambda _: "docker")
    ws = tmp_path / "app"
    ws.mkdir()
    (ws / "Dockerfile").write_text("FROM python:3.13-slim\n", encoding="utf-8")

    result = backend.build_image(
        context_dir=ws,
        dockerfile="Dockerfile",
        run_id="run-build",
        artifact_store=ArtifactStore(tmp_path / "artifacts"),
    )
    assert result.status == ExecutionStatus.SUCCEEDED
    assert any(c[:3] == ["docker", "rmi", "-f"] for c in calls)


class _StubSandboxBackend:
    """Deterministic SandboxBackend stub for testing Orchestrator Phase 2 integration."""

    def __init__(self, *, run_status: ExecutionStatus, exit_code: int | None = 0, timed_out: bool = False) -> None:
        self._run_status = run_status
        self._exit_code = exit_code
        self._timed_out = timed_out

    def check_availability(self) -> SandboxPreflightResult:
        avail = self._run_status != ExecutionStatus.UNAVAILABLE
        return SandboxPreflightResult(available=avail, daemon_reachable=avail)

    def run(
        self,
        spec: SandboxSpec,
        *,
        run_id: str | None = None,
        artifact_store: ArtifactStore | None = None,
    ) -> SandboxExecutionResult:
        store = artifact_store or ArtifactStore()
        rid = run_id or "stub-run"
        step_dir, out_dir = store.prepare_step_dirs(rid, spec.step_id)
        if self._run_status == ExecutionStatus.SUCCEEDED:
            (out_dir / "junit.xml").write_text("<testsuite tests='1' failures='0'/>", encoding="utf-8")
        res = SandboxExecutionResult(
            run_id=rid,
            step_id=spec.step_id,
            container_name="stub-container",
            image=spec.image,
            command=list(spec.command),
            status=self._run_status,
            exit_code=self._exit_code,
            timed_out=self._timed_out,
            network_policy=spec.network_policy,
            limits=spec.limits,
            stdout="1 passed" if self._run_status == ExecutionStatus.SUCCEEDED else "1 failed",
            error_message="Docker daemon unreachable" if self._run_status == ExecutionStatus.UNAVAILABLE else None,
        )
        return store.record_execution(step_dir, out_dir, res)

    def build_image(
        self,
        *,
        context_dir: Path,
        dockerfile: str = "Dockerfile",
        step_id: str = "docker_build",
        run_id: str | None = None,
        timeout_seconds: int = 120,
        limits: ResourceLimits | None = None,
        network_policy: NetworkPolicy = NetworkPolicy.CONTROLLED_BRIDGE,
        artifact_store: ArtifactStore | None = None,
    ) -> SandboxExecutionResult:
        store = artifact_store or ArtifactStore()
        rid = run_id or "stub-run"
        step_dir, out_dir = store.prepare_step_dirs(rid, step_id)
        res = SandboxExecutionResult(
            run_id=rid,
            step_id=step_id,
            container_name="stub-build",
            image="stub-build",
            command=["docker", "build"],
            status=self._run_status,
            exit_code=self._exit_code,
            network_policy=network_policy,
            limits=limits or ResourceLimits(),
            error_message="Docker daemon unreachable" if self._run_status == ExecutionStatus.UNAVAILABLE else None,
        )
        return store.record_execution(step_dir, out_dir, res)


def _create_clean_python_project(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text("# Clean Lib\n", encoding="utf-8")
    (root / "pyproject.toml").write_text('[project]\nname="clean"\n', encoding="utf-8")
    pkg = root / "clean"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("def ok() -> bool:\n    return True\n", encoding="utf-8")
    tests = root / "tests"
    tests.mkdir()
    (tests / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    return root


def test_orchestrator_upgrades_testing_layer_to_pass_when_sandbox_pytest_succeeds(tmp_path: Path) -> None:
    proj = _create_clean_python_project(tmp_path / "proj")
    orchestrator = AuditOrchestrator(
        sandbox=_StubSandboxBackend(run_status=ExecutionStatus.SUCCEEDED, exit_code=0),
        artifacts_dir=tmp_path / "artifacts",
    )
    report = orchestrator.audit_workspace_path(proj)
    by_layer = {la.layer: la for la in report.layer_assessments}

    testing = by_layer[EngineeringLayer.TESTING]
    assert testing.status == LayerStatus.PASS
    assert "testing.sandbox_pytest" in testing.checks_executed
    assert testing.unverified_modes == []


def test_orchestrator_fails_testing_and_blocks_release_when_sandbox_pytest_fails(tmp_path: Path) -> None:
    proj = _create_clean_python_project(tmp_path / "proj")
    orchestrator = AuditOrchestrator(
        sandbox=_StubSandboxBackend(run_status=ExecutionStatus.FAILED, exit_code=1),
        artifacts_dir=tmp_path / "artifacts",
    )
    report = orchestrator.audit_workspace_path(proj)
    by_layer = {la.layer: la for la in report.layer_assessments}

    assert by_layer[EngineeringLayer.TESTING].status == LayerStatus.FAIL
    assert any(f.rule_id == "TEST-002" for f in report.findings)
    assert report.release_decision.verdict == ReadinessVerdict.BLOCKED


def test_orchestrator_keeps_testing_partial_honestly_when_docker_unavailable(tmp_path: Path) -> None:
    proj = _create_clean_python_project(tmp_path / "proj")
    orchestrator = AuditOrchestrator(
        sandbox=_StubSandboxBackend(run_status=ExecutionStatus.UNAVAILABLE, exit_code=None),
        artifacts_dir=tmp_path / "artifacts",
    )
    report = orchestrator.audit_workspace_path(proj)
    by_layer = {la.layer: la for la in report.layer_assessments}

    testing = by_layer[EngineeringLayer.TESTING]
    assert testing.status == LayerStatus.PARTIAL
    assert any("testing.sandbox_pytest" in entry for entry in testing.checks_not_executed)
