"""Pydantic models for Phase 2 Secure Execution Engine."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from pydantic import BaseModel, Field, model_validator


class NetworkPolicy(str, Enum):
    """Controlled container networking modes."""

    NONE = "none"
    ISOLATED_INTERNAL = "isolated_internal"
    CONTROLLED_BRIDGE = "controlled_bridge"


class ExecutionStatus(str, Enum):
    """Outcome state of a sandboxed execution."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class ResourceLimits(BaseModel):
    """Strict resource quotas enforced on every sandbox container."""

    memory_mb: int = Field(default=512, ge=64, le=16384)
    memory_swap_mb: int | None = Field(
        default=None,
        description="Total memory + swap limit in MB. Defaults to memory_mb (swap disabled).",
    )
    cpus: float = Field(default=1.0, gt=0.0, le=16.0)
    pids_limit: int = Field(default=128, ge=16, le=4096)
    tmpfs_mb: int = Field(default=64, ge=8, le=2048)
    max_output_bytes: int = Field(default=512 * 1024, ge=4096)
    max_artifact_bytes: int = Field(default=25 * 1024 * 1024, ge=1024)

    @model_validator(mode="after")
    def _validate_swap(self) -> ResourceLimits:
        if self.memory_swap_mb is None:
            self.memory_swap_mb = self.memory_mb
        elif self.memory_swap_mb < self.memory_mb:
            raise ValueError(
                f"memory_swap_mb ({self.memory_swap_mb}) cannot be less than memory_mb ({self.memory_mb})."
            )
        return self


class SandboxSpec(BaseModel):
    """Specification for a single isolated container execution."""

    step_id: str = Field(min_length=1, max_length=64)
    image: str = Field(min_length=1)
    command: list[str] = Field(min_length=1)
    workspace_path: Path
    workdir: str = "/workspace"
    timeout_seconds: int = Field(default=60, ge=1, le=3600)
    network_policy: NetworkPolicy = NetworkPolicy.NONE
    limits: ResourceLimits = Field(default_factory=ResourceLimits)
    read_only_root: bool = True
    read_only_workspace: bool = True
    drop_all_capabilities: bool = True
    no_new_privileges: bool = True
    user: str | None = "65534:65534"
    env_vars: dict[str, str] = Field(default_factory=dict)
    extra_tmpfs: list[str] = Field(default_factory=list)


class CollectedArtifact(BaseModel):
    """Metadata and integrity hash for a single collected sandbox artifact file."""

    relative_path: str
    stored_path: str
    size_bytes: int
    sha256: str
    truncated: bool = False


class SandboxExecutionResult(BaseModel):
    """Complete deterministic telemetry from a sandboxed container execution."""

    run_id: str
    step_id: str
    container_name: str
    image: str
    command: list[str]
    docker_args: list[str] = Field(default_factory=list)
    status: ExecutionStatus
    exit_code: int | None = None
    timed_out: bool = False
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    duration_seconds: float = 0.0
    network_policy: NetworkPolicy
    limits: ResourceLimits
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    artifact_dir: str | None = None
    artifacts: list[CollectedArtifact] = Field(default_factory=list)
    error_message: str | None = None


class SandboxPreflightResult(BaseModel):
    """Result of checking whether Docker sandbox execution is ready on this host."""

    available: bool
    docker_binary: str | None = None
    client_version: str | None = None
    server_version: str | None = None
    daemon_reachable: bool = False
    error: str | None = None
    recommended_actions: list[str] = Field(default_factory=list)
