"""Pydantic domain models for Phase 10 Remediation Engine."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field

from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import Severity


class ApprovalStatus(str, Enum):
    """Human approval decision for a generated patch."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class PatchVerificationStatus(str, Enum):
    """End-to-end verification lifecycle state of a remediation patch."""

    PROPOSED = "proposed"
    AWAITING_APPROVAL = "awaiting_approval"
    REJECTED = "rejected"
    VERIFIED_FIXED = "verified_fixed"
    REGRESSION_ROLLED_BACK = "regression_rolled_back"
    FIX_INCOMPLETE = "fix_incomplete"
    APPLY_FAILED = "apply_failed"


class FileEditOp(BaseModel):
    """Represents a concrete text replacement on a single workspace file."""

    file_path: str
    original_content: str
    patched_content: str
    before_sha256: str
    after_sha256: str
    unified_diff: str


class GeneratedPatch(BaseModel):
    """A structured, diff-backed remediation patch linked to a confirmed finding."""

    patch_id: str
    finding_id: str
    rule_id: str
    layer: EngineeringLayer
    severity: Severity
    title: str
    summary: str
    generator: str = "ontrack.deterministic_patcher"
    confidence: float = Field(ge=0.0, le=1.0, default=0.9)
    edits: list[FileEditOp] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PatchApprovalRecord(BaseModel):
    """Auditable human approval decision for a specific patch."""

    patch_id: str
    finding_id: str
    rule_id: str
    status: ApprovalStatus
    reviewer: str = "human"
    reason: str = ""
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class PatchVerificationOutcome(BaseModel):
    """Full lifecycle result of approving, applying, regression-testing, and re-verifying one patch."""

    patch_id: str
    finding_id: str
    rule_id: str
    layer: EngineeringLayer
    approval: PatchApprovalRecord
    status: PatchVerificationStatus
    applied: bool = False
    rolled_back: bool = False
    regression_tests_run: bool = False
    regression_detected: bool = False
    newly_failing_tests: list[str] = Field(default_factory=list)
    security_reverified: bool = False
    finding_resolved: bool = False
    new_findings_introduced: list[str] = Field(default_factory=list)
    detail: str = ""


class RemediationSessionReport(BaseModel):
    """Aggregated Phase 10 Remediation Session Report with patch success measurements."""

    session_id: str
    project_name: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    dry_run: bool = False
    findings_before: int = 0
    findings_after: int = 0
    net_findings_resolved: int = 0
    patches_proposed: int = 0
    patches_approved: int = 0
    patches_rejected: int = 0
    patches_verified_fixed: int = 0
    patches_rolled_back: int = 0
    patches_incomplete: int = 0
    patch_success_rate_pct: float = Field(ge=0.0, le=100.0, default=0.0)
    patches: list[GeneratedPatch] = Field(default_factory=list)
    outcomes: list[PatchVerificationOutcome] = Field(default_factory=list)
