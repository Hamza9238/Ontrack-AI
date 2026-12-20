"""Core domain models for OnTrack AI's 14-layer engineering assessment."""

from ontrack.domain.discovery import (
    DependencyInfo,
    FrameworkDetection,
    InfraArtifact,
    LanguageStat,
    ProjectProfile,
    ProjectStructureReport,
)
from ontrack.domain.layers import (
    AGENT_REGISTRY,
    LAYER_CATALOG,
    AgentRole,
    EngineeringLayer,
    LayerDefinition,
    VerificationMode,
)
from ontrack.domain.models import (
    AIInterpretation,
    AffectedLocation,
    EvidenceRecord,
    ExecutionPlan,
    Finding,
    LayerAssessment,
    LayerExecutionPlan,
    LayerStatus,
    ReadinessVerdict,
    ReleaseDecision,
    Severity,
    UnifiedAssessmentReport,
)

__all__ = [
    "AGENT_REGISTRY",
    "AIInterpretation",
    "AffectedLocation",
    "AgentRole",
    "DependencyInfo",
    "EngineeringLayer",
    "EvidenceRecord",
    "ExecutionPlan",
    "Finding",
    "FrameworkDetection",
    "InfraArtifact",
    "LAYER_CATALOG",
    "LanguageStat",
    "LayerAssessment",
    "LayerDefinition",
    "LayerExecutionPlan",
    "LayerStatus",
    "ProjectProfile",
    "ProjectStructureReport",
    "ReadinessVerdict",
    "ReleaseDecision",
    "Severity",
    "UnifiedAssessmentReport",
    "VerificationMode",
]
