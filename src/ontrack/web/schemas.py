"""Pydantic v2 API request and response schemas for the Phase 11 FastAPI Web Backend."""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=1, max_length=160)
    role: Literal["admin", "member", "viewer"] = "member"

    @field_validator("email")
    @classmethod
    def _validate_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not _EMAIL_RE.match(cleaned):
            raise ValueError("Invalid email address format.")
        return cleaned


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def _normalize_email(cls, v: str) -> str:
        return v.strip().lower()


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=16)


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: UserResponse


class AuthProvidersResponse(BaseModel):
    google_oauth_enabled: bool
    google_client_id: str = ""
    github_oauth_enabled: bool
    smtp_enabled: bool
    dev_reset_mode: bool


class ForgotPasswordRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)

    @field_validator("email")
    @classmethod
    def _normalize_email(cls, v: str) -> str:
        return v.strip().lower()


class ForgotPasswordResponse(BaseModel):
    status: str
    message: str
    delivery: str
    dev_reset_token: str | None = None
    expires_in_minutes: int = 30


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=8, max_length=128)


class GoogleIdTokenRequest(BaseModel):
    id_token: str = Field(min_length=16)


class OAuthExchangeRequest(BaseModel):
    code: str = Field(min_length=16)


class GitHubConnectRequest(BaseModel):
    access_token: str = Field(min_length=8, max_length=512)


class GitHubStatusResponse(BaseModel):
    connected: bool
    username: str = ""
    email: str = ""
    avatar_url: str = ""
    scopes: str = ""
    oauth_configured: bool = False


class GitHubRepoItem(BaseModel):
    id: int
    full_name: str
    name: str
    owner: str
    description: str = ""
    private: bool = False
    default_branch: str = "main"
    clone_url: str
    html_url: str
    language: str = ""
    stargazers_count: int = 0
    updated_at: str = ""


class GitHubImportRepoRequest(BaseModel):
    full_name: str = Field(min_length=3, max_length=200)
    name: str = Field(default="", max_length=180)
    clone_url: str = Field(min_length=8, max_length=1024)
    default_branch: str = Field(default="main", max_length=120)
    description: str = Field(default="", max_length=1000)
    run_scan: bool = False


class ProjectCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=180)
    source_type: Literal["local", "git", "zip"] = "local"
    source_uri: str = Field(min_length=1, max_length=1024)
    description: str = Field(default="", max_length=1000)
    default_branch: str = Field(default="main", max_length=120)


class ProjectUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=180)
    description: str | None = Field(default=None, max_length=1000)
    default_branch: str | None = Field(default=None, max_length=120)


class ProjectResponse(BaseModel):
    id: str
    owner_id: str
    name: str
    source_type: str
    source_uri: str
    description: str
    default_branch: str
    created_at: datetime
    updated_at: datetime
    scan_count: int = 0
    latest_scan_id: str | None = None
    latest_verdict: str | None = None


class ScanTriggerRequest(BaseModel):
    mode: Literal["standard", "multi_agent"] = "standard"
    selection_mode: Literal["auto", "manual"] = "auto"
    selected_layers: list[str] = Field(default_factory=list)
    layer_parameters: dict[str, dict[str, Any]] = Field(default_factory=dict)
    all_phases: bool = False
    functional: bool = False
    security: bool = False
    arch_db: bool = False
    performance: bool = False
    devops: bool = False
    observability: bool = False
    run_async: bool = False


class LayerResultResponse(BaseModel):
    layer: str
    display_name: str
    agent: str
    status: str
    status_reason: str
    verified_modes: list[str]
    unverified_modes: list[str]
    checks_executed: int
    finding_count: int


class FindingResponse(BaseModel):
    finding_id: str
    rule_id: str
    layer: str
    severity: str
    title: str
    description: str
    recommendation: str
    evidence_ids: list[str]
    locations: list[dict[str, Any]]
    reproduction_steps: list[str]


class EvidenceRecordResponse(BaseModel):
    evidence_id: str
    layer: str
    tool_name: str
    check_id: str
    verification_mode: str
    sha256_digest: str
    summary: str
    raw_output: str
    structured_data: dict[str, Any]
    collected_at: datetime


class AIInterpretationResponse(BaseModel):
    agent: str
    layer: str | None
    model_name: str
    confidence: float
    summary: str
    cited_evidence_ids: list[str]
    caveats: list[str]
    generated_at: datetime


class ScanSummaryResponse(BaseModel):
    id: str
    project_id: str
    mode: str
    status: str
    verdict: str | None
    verdict_rationale: str
    findings_total: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    hallucination_passed: bool | None = None
    grounding_rate_pct: float | None = None
    error_message: str | None = None
    created_at: datetime
    finished_at: datetime | None = None


class ScanDetailResponse(ScanSummaryResponse):
    options: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    layers: list[LayerResultResponse] = Field(default_factory=list)
    findings: list[FindingResponse] = Field(default_factory=list)
    evidence_count: int = 0
    ai_interpretation_count: int = 0
    has_markdown_artifact: bool = False
    has_json_artifact: bool = False
    has_txt_artifact: bool = False


class ScanDiffResponse(BaseModel):
    base_scan_id: str
    target_scan_id: str
    new_findings: list[str]
    resolved_findings: list[str]
    layer_status_changes: dict[str, dict[str, str]]
    verdict_before: str | None
    verdict_after: str | None


class RemediationPlanRequest(BaseModel):
    all_phases: bool = False
    functional: bool = False
    security: bool = False
    arch_db: bool = False
    performance: bool = False
    devops: bool = False
    observability: bool = False


class RemediationApplyRequest(RemediationPlanRequest):
    approve_all: bool = False
    approved_rules: list[str] = Field(default_factory=list)
    approved_finding_ids: list[str] = Field(default_factory=list)
    run_regression_tests: bool = True


class RemediationSessionResponse(BaseModel):
    id: str
    project_id: str
    dry_run: bool
    findings_before: int
    findings_after: int
    net_findings_resolved: int
    patches_proposed: int
    patches_approved: int
    patches_verified_fixed: int
    patches_rolled_back: int
    patch_success_rate_pct: float
    created_at: datetime
    report: dict[str, Any]


class ScheduleCreateRequest(BaseModel):
    cron_expression: str = Field(min_length=5, max_length=64)
    mode: Literal["standard", "multi_agent"] = "standard"
    all_phases: bool = False
    enabled: bool = True


class ScheduleResponse(BaseModel):
    id: str
    project_id: str
    cron_expression: str
    mode: str
    all_phases: bool
    enabled: bool
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None
    created_at: datetime


class NotificationChannelCreateRequest(BaseModel):
    channel_type: Literal["slack", "webhook", "teams", "email"]
    target: str = Field(min_length=3, max_length=1024)
    trigger: Literal["always", "blocked_only", "verdict_changed", "critical_or_high"] = "always"
    enabled: bool = True


class NotificationChannelResponse(BaseModel):
    id: str
    project_id: str
    channel_type: str
    target: str
    trigger: str
    enabled: bool
    created_at: datetime


class FleetOverviewResponse(BaseModel):
    total_projects: int
    scanned_projects: int
    unscanned_projects: int
    verdict_counts: dict[str, int]
    total_findings: int
    total_critical: int
    total_high: int
    layer_failure_heatmap: dict[str, int]
    projects: list[ProjectResponse]
