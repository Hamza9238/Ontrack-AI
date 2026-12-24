"""Pydantic v2 models for Phase 12 Production Integrations."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

from ontrack.devops.models import CloudSnapshot
from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import ReadinessVerdict


class GitHubWebhookEvent(BaseModel):
    """Normalized GitHub webhook event parsed after HMAC-SHA256 verification."""

    event_type: str  # push, pull_request, workflow_dispatch, ping
    delivery_id: str = ""
    repository: str
    default_branch: str = "main"
    branch: str = ""
    commit_sha: str = ""
    pr_number: int | None = None
    action: str = ""
    sender: str = ""
    clone_url: str = ""


class GitHubPublishResult(BaseModel):
    """Audit record of posting a commit status or PR comment to GitHub."""

    action: Literal["commit_status", "pr_comment"]
    repository: str
    target_ref: str
    state: str = ""
    published: bool = False
    http_status: int | None = None
    url: str | None = None
    detail: str = ""


class CloudInspectionResult(BaseModel):
    """Result of executing a read-only cloud provider inspection."""

    provider: str  # aws, gcp, azure, file
    read_only: bool = True
    connected: bool = False
    snapshot: CloudSnapshot | None = None
    skip_reason: str | None = None
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ReleaseGatePolicy(BaseModel):
    """Non-numeric CI/CD release gate rules enforced against a 14-layer report."""

    block_on_critical: bool = True
    block_on_high: bool = False
    block_on_blocked_verdict: bool = True
    require_no_failed_layers: bool = False
    required_passing_layers: list[EngineeringLayer] = Field(default_factory=list)
    max_medium_findings: int | None = None


class ReleaseGateResult(BaseModel):
    """Outcome of evaluating a 14-layer assessment report against a CI/CD release gate policy."""

    passed: bool
    exit_code: int  # 0 = passed, 2 = blocked
    verdict: ReadinessVerdict
    reasons: list[str] = Field(default_factory=list)
    findings_total: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    failed_layers: list[str] = Field(default_factory=list)


class NotificationChannelType(str, Enum):
    SLACK = "slack"
    WEBHOOK = "webhook"
    TEAMS = "teams"
    EMAIL = "email"


class NotificationTrigger(str, Enum):
    ALWAYS = "always"
    BLOCKED_ONLY = "blocked_only"
    VERDICT_CHANGED = "verdict_changed"
    CRITICAL_OR_HIGH = "critical_or_high"


class NotificationChannelConfig(BaseModel):
    """Configuration for a single outbound notification destination."""

    channel_id: str = "default"
    channel_type: NotificationChannelType
    target: str  # webhook URL or recipient email address
    trigger: NotificationTrigger = NotificationTrigger.ALWAYS
    signing_secret: str | None = None
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_from: str = "ontrack-ai@localhost"
    enabled: bool = True


class NotificationDeliveryResult(BaseModel):
    """Auditable delivery outcome for one notification channel."""

    channel_id: str
    channel_type: NotificationChannelType
    target: str
    skipped: bool = False
    delivered: bool = False
    http_status: int | None = None
    payload_sha256: str = ""
    detail: str = ""
    sent_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ScheduledScanJob(BaseModel):
    """Recurring scheduled scan definition driven by a 5-field UTC cron expression."""

    job_id: str
    project_name: str
    source_uri: str
    cron_expression: str  # standard 5-field UTC cron: min hour dom mon dow
    mode: Literal["standard", "multi_agent"] = "standard"
    all_phases: bool = False
    enabled: bool = True
    last_run_at: datetime | None = None
    last_verdict: ReadinessVerdict | None = None
    channels: list[NotificationChannelConfig] = Field(default_factory=list)


class ScheduledScanRunResult(BaseModel):
    """Outcome of running one due scheduled scan job."""

    job_id: str
    project_name: str
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    verdict: ReadinessVerdict
    previous_verdict: ReadinessVerdict | None = None
    findings_total: int = 0
    notifications: list[NotificationDeliveryResult] = Field(default_factory=list)
    error: str | None = None


class FleetProjectEntry(BaseModel):
    """Single project entry inside a multi-project FleetManifest."""

    project_id: str
    name: str
    source_uri: str
    team: str = "platform"
    tier: Literal["tier0", "tier1", "tier2"] = "tier1"
    tags: list[str] = Field(default_factory=list)
    mode: Literal["standard", "multi_agent"] = "standard"
    all_phases: bool = False


class FleetManifest(BaseModel):
    """Declarative multi-project portfolio manifest for org-wide engineering audits."""

    organization: str = "OnTrack Organization"
    projects: list[FleetProjectEntry] = Field(default_factory=list)


class FleetProjectResult(BaseModel):
    """Aggregated readiness summary for one project within a fleet run."""

    project_id: str
    name: str
    team: str
    tier: str
    tags: list[str] = Field(default_factory=list)
    verdict: ReadinessVerdict
    findings_total: int = 0
    critical_count: int = 0
    high_count: int = 0
    failed_layers: list[str] = Field(default_factory=list)
    layer_statuses: dict[str, str] = Field(default_factory=dict)
    error: str | None = None


class FleetReadinessReport(BaseModel):
    """Organization-wide multi-project engineering readiness overview."""

    organization: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    total_projects: int = 0
    ready_count: int = 0
    conditional_count: int = 0
    needs_verification_count: int = 0
    blocked_count: int = 0
    total_findings: int = 0
    total_critical: int = 0
    total_high: int = 0
    layer_failure_heatmap: dict[str, int] = Field(default_factory=dict)
    top_recurring_rules: list[dict[str, Any]] = Field(default_factory=list)
    projects: list[FleetProjectResult] = Field(default_factory=list)
