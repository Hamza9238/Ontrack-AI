"""Hardened Docker sandbox backend with resource limits, timeouts, and controlled networking."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Callable, Protocol
import uuid

from ontrack.sandbox.artifacts import ArtifactStore
from ontrack.sandbox.models import (
    ExecutionStatus,
    NetworkPolicy,
    ResourceLimits,
    SandboxExecutionResult,
    SandboxPreflightResult,
    SandboxSpec,
)

_CONTAINER_SAFE_RE = re.compile(r"[^a-z0-9_.-]+")


def _sanitize_container_name(raw: str) -> str:
    cleaned = _CONTAINER_SAFE_RE.sub("-", raw.lower()).strip("-.")
    return cleaned[:60] or "ontrack-sbx"


def _truncate_output(text: str | bytes | None, max_bytes: int) -> tuple[str, bool]:
    if text is None:
        return "", False
    if isinstance(text, bytes):
        raw_bytes = text
    else:
        raw_bytes = text.encode("utf-8", errors="replace")
    if len(raw_bytes) <= max_bytes:
        return raw_bytes.decode("utf-8", errors="replace"), False
    clipped = raw_bytes[:max_bytes].decode("utf-8", errors="replace")
    return clipped + f"\n... [truncated at {max_bytes} bytes]", True


class SandboxBackend(Protocol):
    """Protocol for isolated execution backends."""

    def check_availability(self) -> SandboxPreflightResult: ...

    def run(
        self,
        spec: SandboxSpec,
        *,
        run_id: str | None = None,
        artifact_store: ArtifactStore | None = None,
    ) -> SandboxExecutionResult: ...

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
    ) -> SandboxExecutionResult: ...


class DockerSandboxBackend:
    """
    Executes untrusted commands and container builds inside hardened Docker containers.

    Enforces:
    - Memory, swap, CPU, PID, and tmpfs quotas
    - Hard wall-clock timeouts with guaranteed `docker rm -f` cleanup
    - Air-gapped (`--network=none`) or ephemeral `--internal` bridge networking
    - Dropped Linux capabilities, `no-new-privileges`, read-only rootfs, non-root user
    - Read-only workspace mount + bounded `/artifacts` collection
    """

    def __init__(
        self,
        *,
        docker_binary: str = "docker",
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        which_fn: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._docker_binary = docker_binary
        self._runner = runner
        self._which = which_fn

    def check_availability(self) -> SandboxPreflightResult:
        """Check whether Docker CLI is installed and the Docker daemon is reachable."""
        binary = self._which(self._docker_binary)
        if not binary:
            return SandboxPreflightResult(
                available=False,
                docker_binary=None,
                daemon_reachable=False,
                error=f"Docker CLI '{self._docker_binary}' was not found on PATH.",
                recommended_actions=[
                    "Install Docker Desktop (Windows/macOS) or Docker Engine (Linux).",
                    "Ensure the `docker` binary is available on PATH.",
                ],
            )

        client_version: str | None = None
        try:
            ver_proc = self._runner(
                [binary, "version", "--format", "{{.Client.Version}}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if ver_proc.returncode == 0:
                client_version = ver_proc.stdout.strip() or None
        except Exception:
            client_version = None

        try:
            info_proc = self._runner(
                [binary, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return SandboxPreflightResult(
                available=False,
                docker_binary=binary,
                client_version=client_version,
                daemon_reachable=False,
                error="Timed out waiting for Docker daemon response.",
                recommended_actions=["Check that Docker Desktop / dockerd is running and responsive."],
            )
        except OSError as exc:
            return SandboxPreflightResult(
                available=False,
                docker_binary=binary,
                client_version=client_version,
                daemon_reachable=False,
                error=f"Failed to invoke Docker CLI: {exc}",
                recommended_actions=["Verify Docker installation permissions."],
            )

        if info_proc.returncode != 0:
            err_msg = (info_proc.stderr or info_proc.stdout or "Docker daemon unreachable").strip()
            return SandboxPreflightResult(
                available=False,
                docker_binary=binary,
                client_version=client_version,
                daemon_reachable=False,
                error=err_msg,
                recommended_actions=[
                    "Start Docker Desktop or the local dockerd service.",
                    "Confirm your user account has permission to access the Docker socket/pipe.",
                ],
            )

        server_version = info_proc.stdout.strip() or None
        return SandboxPreflightResult(
            available=True,
            docker_binary=binary,
            client_version=client_version,
            server_version=server_version,
            daemon_reachable=True,
        )

    def build_run_args(
        self,
        spec: SandboxSpec,
        *,
        docker_binary: str,
        container_name: str,
        run_id: str,
        container_out_dir: Path,
        network_name: str,
    ) -> list[str]:
        """Construct the hardened `docker run` argument vector."""
        limits = spec.limits
        args: list[str] = [
            docker_binary,
            "run",
            "--rm",
            "--name",
            container_name,
            "--label",
            "ontrack.managed=true",
            "--label",
            f"ontrack.run_id={run_id}",
            "--label",
            f"ontrack.step_id={spec.step_id}",
            f"--memory={limits.memory_mb}m",
            f"--memory-swap={limits.memory_swap_mb}m",
            f"--cpus={limits.cpus}",
            f"--pids-limit={limits.pids_limit}",
            f"--network={network_name}",
        ]

        if spec.drop_all_capabilities:
            args.append("--cap-drop=ALL")
        if spec.no_new_privileges:
            args.append("--security-opt=no-new-privileges:true")
        if spec.read_only_root:
            args.append("--read-only")

        args.extend(
            [
                "--tmpfs",
                f"/tmp:rw,noexec,nosuid,size={limits.tmpfs_mb}m",
            ]
        )
        for extra in spec.extra_tmpfs:
            args.extend(["--tmpfs", extra])

        if spec.user:
            args.extend(["--user", spec.user])

        ws_mode = "ro" if spec.read_only_workspace else "rw"
        workspace_resolved = spec.workspace_path.resolve()
        artifacts_resolved = container_out_dir.resolve()

        args.extend(
            [
                "-w",
                spec.workdir,
                "-v",
                f"{workspace_resolved}:/workspace:{ws_mode}",
                "-v",
                f"{artifacts_resolved}:/artifacts:rw",
            ]
        )

        # Strict environment variable allowlist
        for key in sorted(spec.env_vars):
            args.extend(["-e", f"{key}={spec.env_vars[key]}"])

        args.append(spec.image)
        args.extend(spec.command)
        return args

    def _force_remove_container(self, binary: str, container_name: str) -> None:
        try:
            self._runner(
                [binary, "rm", "-f", container_name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except Exception:
            pass

    def _create_internal_network(self, binary: str, net_name: str, run_id: str) -> bool:
        try:
            proc = self._runner(
                [
                    binary,
                    "network",
                    "create",
                    "--internal",
                    "--label",
                    "ontrack.managed=true",
                    "--label",
                    f"ontrack.run_id={run_id}",
                    net_name,
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            return proc.returncode == 0
        except Exception:
            return False

    def _remove_network(self, binary: str, net_name: str) -> None:
        try:
            self._runner(
                [binary, "network", "rm", net_name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except Exception:
            pass

    def run(
        self,
        spec: SandboxSpec,
        *,
        run_id: str | None = None,
        artifact_store: ArtifactStore | None = None,
    ) -> SandboxExecutionResult:
        """Execute a SandboxSpec inside a hardened Docker container and collect artifacts."""
        effective_run_id = run_id or f"run-{uuid.uuid4().hex[:8]}"
        container_name = _sanitize_container_name(
            f"ontrack-{effective_run_id}-{spec.step_id}-{uuid.uuid4().hex[:4]}"
        )
        store = artifact_store or ArtifactStore()
        step_dir, container_out = store.prepare_step_dirs(effective_run_id, spec.step_id)

        started_at = datetime.now(timezone.utc)
        t0 = time.monotonic()

        preflight = self.check_availability()
        if not preflight.available or not preflight.docker_binary:
            finished_at = datetime.now(timezone.utc)
            res = SandboxExecutionResult(
                run_id=effective_run_id,
                step_id=spec.step_id,
                container_name=container_name,
                image=spec.image,
                command=list(spec.command),
                status=ExecutionStatus.UNAVAILABLE,
                started_at=started_at,
                finished_at=finished_at,
                duration_seconds=round(time.monotonic() - t0, 3),
                network_policy=spec.network_policy,
                limits=spec.limits,
                error_message=preflight.error or "Docker sandbox is unavailable.",
            )
            return store.record_execution(step_dir, container_out, res)

        binary = preflight.docker_binary
        ephemeral_net: str | None = None

        if spec.network_policy == NetworkPolicy.NONE:
            network_name = "none"
        elif spec.network_policy == NetworkPolicy.ISOLATED_INTERNAL:
            ephemeral_net = _sanitize_container_name(
                f"ontrack-net-{effective_run_id}-{uuid.uuid4().hex[:6]}"
            )
            if not self._create_internal_network(binary, ephemeral_net, effective_run_id):
                finished_at = datetime.now(timezone.utc)
                res = SandboxExecutionResult(
                    run_id=effective_run_id,
                    step_id=spec.step_id,
                    container_name=container_name,
                    image=spec.image,
                    command=list(spec.command),
                    status=ExecutionStatus.ERROR,
                    started_at=started_at,
                    finished_at=finished_at,
                    duration_seconds=round(time.monotonic() - t0, 3),
                    network_policy=spec.network_policy,
                    limits=spec.limits,
                    error_message=f"Failed to create isolated internal Docker network '{ephemeral_net}'.",
                )
                return store.record_execution(step_dir, container_out, res)
            network_name = ephemeral_net
        else:
            network_name = "bridge"

        docker_args = self.build_run_args(
            spec,
            docker_binary=binary,
            container_name=container_name,
            run_id=effective_run_id,
            container_out_dir=container_out,
            network_name=network_name,
        )

        stdout_str = ""
        stderr_str = ""
        stdout_trunc = False
        stderr_trunc = False
        exit_code: int | None = None
        timed_out = False
        error_msg: str | None = None

        try:
            proc = self._runner(
                docker_args,
                capture_output=True,
                text=True,
                timeout=spec.timeout_seconds,
                check=False,
            )
            exit_code = proc.returncode
            stdout_str, stdout_trunc = _truncate_output(
                proc.stdout, spec.limits.max_output_bytes
            )
            stderr_str, stderr_trunc = _truncate_output(
                proc.stderr, spec.limits.max_output_bytes
            )
            status = (
                ExecutionStatus.SUCCEEDED if exit_code == 0 else ExecutionStatus.FAILED
            )
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            self._force_remove_container(binary, container_name)
            stdout_str, stdout_trunc = _truncate_output(
                exc.stdout, spec.limits.max_output_bytes
            )
            stderr_str, stderr_trunc = _truncate_output(
                exc.stderr, spec.limits.max_output_bytes
            )
            status = ExecutionStatus.TIMED_OUT
            error_msg = (
                f"Container '{container_name}' exceeded timeout of {spec.timeout_seconds}s "
                "and was forcibly terminated."
            )
        except Exception as exc:
            self._force_remove_container(binary, container_name)
            status = ExecutionStatus.ERROR
            error_msg = f"Sandbox execution error: {exc}"
        finally:
            if ephemeral_net:
                self._remove_network(binary, ephemeral_net)

        finished_at = datetime.now(timezone.utc)
        res = SandboxExecutionResult(
            run_id=effective_run_id,
            step_id=spec.step_id,
            container_name=container_name,
            image=spec.image,
            command=list(spec.command),
            docker_args=docker_args,
            status=status,
            exit_code=exit_code,
            timed_out=timed_out,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=round(time.monotonic() - t0, 3),
            network_policy=spec.network_policy,
            limits=spec.limits,
            stdout=stdout_str,
            stderr=stderr_str,
            stdout_truncated=stdout_trunc,
            stderr_truncated=stderr_trunc,
            error_message=error_msg,
        )
        return store.record_execution(step_dir, container_out, res)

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
        """
        Verify that a project Dockerfile builds cleanly within resource and timeout bounds,
        then clean up the ephemeral image tag.
        """
        effective_run_id = run_id or f"run-{uuid.uuid4().hex[:8]}"
        effective_limits = limits or ResourceLimits(memory_mb=1024, cpus=2.0)
        image_tag = _sanitize_container_name(f"ontrack-build-{effective_run_id}-{step_id}")
        store = artifact_store or ArtifactStore()
        step_dir, container_out = store.prepare_step_dirs(effective_run_id, step_id)

        started_at = datetime.now(timezone.utc)
        t0 = time.monotonic()

        preflight = self.check_availability()
        if not preflight.available or not preflight.docker_binary:
            finished_at = datetime.now(timezone.utc)
            res = SandboxExecutionResult(
                run_id=effective_run_id,
                step_id=step_id,
                container_name=image_tag,
                image=image_tag,
                command=["docker", "build", "-f", dockerfile, "."],
                status=ExecutionStatus.UNAVAILABLE,
                started_at=started_at,
                finished_at=finished_at,
                duration_seconds=round(time.monotonic() - t0, 3),
                network_policy=network_policy,
                limits=effective_limits,
                error_message=preflight.error or "Docker sandbox is unavailable.",
            )
            return store.record_execution(step_dir, container_out, res)

        binary = preflight.docker_binary
        dockerfile_path = (context_dir / dockerfile).resolve()
        net_arg = "none" if network_policy == NetworkPolicy.NONE else "default"
        docker_args = [
            binary,
            "build",
            "--pull=false",
            f"--memory={effective_limits.memory_mb}m",
            f"--network={net_arg}",
            "-f",
            str(dockerfile_path),
            "-t",
            image_tag,
            str(context_dir.resolve()),
        ]

        stdout_str = ""
        stderr_str = ""
        stdout_trunc = False
        stderr_trunc = False
        exit_code: int | None = None
        timed_out = False
        error_msg: str | None = None

        try:
            proc = self._runner(
                docker_args,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            exit_code = proc.returncode
            stdout_str, stdout_trunc = _truncate_output(
                proc.stdout, effective_limits.max_output_bytes
            )
            stderr_str, stderr_trunc = _truncate_output(
                proc.stderr, effective_limits.max_output_bytes
            )
            status = (
                ExecutionStatus.SUCCEEDED if exit_code == 0 else ExecutionStatus.FAILED
            )
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout_str, stdout_trunc = _truncate_output(
                exc.stdout, effective_limits.max_output_bytes
            )
            stderr_str, stderr_trunc = _truncate_output(
                exc.stderr, effective_limits.max_output_bytes
            )
            status = ExecutionStatus.TIMED_OUT
            error_msg = f"Docker build exceeded timeout of {timeout_seconds}s."
        except Exception as exc:
            status = ExecutionStatus.ERROR
            error_msg = f"Docker build error: {exc}"
        finally:
            try:
                self._runner(
                    [binary, "rmi", "-f", image_tag],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
            except Exception:
                pass

        finished_at = datetime.now(timezone.utc)
        res = SandboxExecutionResult(
            run_id=effective_run_id,
            step_id=step_id,
            container_name=image_tag,
            image=image_tag,
            command=["docker", "build", "-f", dockerfile, "."],
            docker_args=docker_args,
            status=status,
            exit_code=exit_code,
            timed_out=timed_out,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=round(time.monotonic() - t0, 3),
            network_policy=network_policy,
            limits=effective_limits,
            stdout=stdout_str,
            stderr=stderr_str,
            stdout_truncated=stdout_trunc,
            stderr_truncated=stderr_trunc,
            error_message=error_msg,
        )
        return store.record_execution(step_dir, container_out, res)
