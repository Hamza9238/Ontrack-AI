"""Base contracts for deterministic, evidence-producing layer checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import EvidenceRecord, Finding
from ontrack.domain.parameters import get_default_parameters

if TYPE_CHECKING:
    from ontrack.sandbox.artifacts import ArtifactStore
    from ontrack.sandbox.docker_runner import SandboxBackend


@dataclass
class CheckContext:
    """Shared context supplied to every layer check."""

    root_path: Path
    profile: ProjectProfile
    run_id: str = "run-local"
    sandbox: SandboxBackend | None = None
    artifact_store: ArtifactStore | None = None
    layer_parameters: dict[EngineeringLayer, dict[str, Any]] = field(default_factory=dict)
    evidence_counter: int = 0
    finding_counter: int = 0

    def get_param(self, layer: EngineeringLayer, key: str, default: Any = None) -> Any:
        """Read an effective testing parameter for a layer (user override or canonical default)."""
        layer_cfg = self.layer_parameters.get(layer)
        if layer_cfg is not None and key in layer_cfg:
            return layer_cfg[key]
        defaults = get_default_parameters(layer)
        if key in defaults:
            return defaults[key]
        return default

    def next_evidence_id(self, prefix: str = "EVD") -> str:
        self.evidence_counter += 1
        return f"{prefix}-{self.evidence_counter:04d}"

    def next_finding_id(self, prefix: str = "FND") -> str:
        self.finding_counter += 1
        return f"{prefix}-{self.finding_counter:04d}"


@dataclass
class CheckResult:
    """Deterministic output produced by a single check."""

    check_id: str
    layer: EngineeringLayer
    verification_mode: VerificationMode
    executed: bool = True
    skip_reason: str | None = None
    evidence: list[EvidenceRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class LayerCheck(Protocol):
    """Protocol implemented by all layer checks."""

    check_id: str
    name: str
    layer: EngineeringLayer
    verification_mode: VerificationMode

    def is_applicable(self, profile: ProjectProfile) -> bool: ...

    def run(self, ctx: CheckContext) -> CheckResult: ...
