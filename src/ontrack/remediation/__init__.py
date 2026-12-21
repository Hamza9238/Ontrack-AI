"""Phase 10 Remediation Engine: patch generation, human approval gates, regression testing, and re-verification."""

from ontrack.remediation.engine import ApprovalCallback, RemediationEngine
from ontrack.remediation.models import (
    ApprovalStatus,
    FileEditOp,
    GeneratedPatch,
    PatchApprovalRecord,
    PatchVerificationOutcome,
    PatchVerificationStatus,
    RemediationSessionReport,
)
from ontrack.remediation.patcher import PatchGenerator

__all__ = [
    "ApprovalCallback",
    "ApprovalStatus",
    "FileEditOp",
    "GeneratedPatch",
    "PatchApprovalRecord",
    "PatchGenerator",
    "PatchVerificationOutcome",
    "PatchVerificationStatus",
    "RemediationEngine",
    "RemediationSessionReport",
]
