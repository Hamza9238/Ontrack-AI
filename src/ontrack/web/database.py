"""SQLAlchemy 2.0 persistence layer (PostgreSQL & SQLite) with strict Evidence vs AI separation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import shutil
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    create_engine,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for all OnTrack AI platform tables."""


class UserModel(Base):
    """Authenticated platform user with RBAC role."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="member", index=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    projects: Mapped[list["ProjectModel"]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )


class RevokedTokenModel(Base):
    """Revoked JWT token JTI table for session invalidation on logout/refresh rotation."""

    __tablename__ = "revoked_tokens"

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    revoked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)


class PasswordResetTokenModel(Base):
    """Single-use time-limited password reset token (stored strictly as SHA-256 hash)."""

    __tablename__ = "password_reset_tokens"

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class OAuthAccountModel(Base):
    """Linked external identity or integration account (Google Sign-In / GitHub Repos)."""

    __tablename__ = "oauth_accounts"
    __table_args__ = (
        Index("ix_oauth_provider_uid", "provider", "provider_user_id", unique=True),
        Index("ix_oauth_user_provider", "user_id", "provider"),
    )

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_username: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    provider_email: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    avatar_url: Mapped[str] = mapped_column(Text, default="", nullable=False)
    access_token: Mapped[str] = mapped_column(Text, default="", nullable=False)
    scopes: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)


class ProjectModel(Base):
    """Tracked software project registered in OnTrack AI."""

    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    owner_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(180), index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), default="local", nullable=False)
    source_uri: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    default_branch: Mapped[str] = mapped_column(String(120), default="main", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    owner: Mapped["UserModel"] = relationship(back_populates="projects")
    scans: Mapped[list["ScanModel"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    remediation_sessions: Mapped[list["RemediationSessionModel"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    schedules: Mapped[list["ScanScheduleModel"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    notification_channels: Mapped[list["NotificationChannelModel"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )


class ScanModel(Base):
    """Single 14-layer audit or multi-agent scan run for a project."""

    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_project_created", "project_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    triggered_by_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    mode: Mapped[str] = mapped_column(String(32), default="standard", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True, nullable=False)
    verdict: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    verdict_rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    options_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    full_report_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    artifact_json_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    artifact_md_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hallucination_passed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    grounding_rate_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    project: Mapped["ProjectModel"] = relationship(back_populates="scans")
    layer_results: Mapped[list["LayerResultModel"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    findings: Mapped[list["FindingModel"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    evidence_records: Mapped[list["EvidenceRecordModel"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    ai_interpretations: Mapped[list["AIInterpretationModel"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class LayerResultModel(Base):
    """Per-layer 6-state honest verdict persisted for fast matrix & trend queries."""

    __tablename__ = "scan_layer_results"
    __table_args__ = (
        Index("ix_layer_results_scan_layer", "scan_id", "layer"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    layer: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    agent: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    status_reason: Mapped[str] = mapped_column(Text, nullable=False)
    verified_modes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    unverified_modes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    checks_executed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    scan: Mapped["ScanModel"] = relationship(back_populates="layer_results")


class FindingModel(Base):
    """Structured engineering finding referencing deterministic evidence IDs."""

    __tablename__ = "scan_findings"
    __table_args__ = (
        Index("ix_findings_scan_severity", "scan_id", "severity"),
        Index("ix_findings_scan_layer", "scan_id", "layer"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    layer: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    locations_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    reproduction_steps: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)

    scan: Mapped["ScanModel"] = relationship(back_populates="findings")


class EvidenceRecordModel(Base):
    """Deterministic tool evidence stored strictly SEPARATE from AI interpretations."""

    __tablename__ = "evidence_records"
    __table_args__ = (
        Index("ix_evidence_scan_evid", "scan_id", "evidence_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    evidence_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    layer: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    check_id: Mapped[str] = mapped_column(String(120), nullable=False)
    verification_mode: Mapped[str] = mapped_column(String(64), nullable=False)
    sha256_digest: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    raw_output: Mapped[str] = mapped_column(Text, default="", nullable=False)
    structured_data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scan: Mapped["ScanModel"] = relationship(back_populates="evidence_records")


class AIInterpretationModel(Base):
    """AI-generated agent commentary stored strictly SEPARATE from deterministic evidence."""

    __tablename__ = "ai_interpretations"
    __table_args__ = (
        Index("ix_ai_interp_scan_agent", "scan_id", "agent"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    agent: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    layer: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    model_name: Mapped[str] = mapped_column(String(120), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    cited_evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    caveats: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scan: Mapped["ScanModel"] = relationship(back_populates="ai_interpretations")


class RemediationSessionModel(Base):
    """Persisted Phase 10 remediation plan or approval-gated apply session."""

    __tablename__ = "remediation_sessions"
    __table_args__ = (
        Index("ix_rem_project_created", "project_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    triggered_by_id: Mapped[str | None] = mapped_column(
        String(48), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    dry_run: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    findings_before: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_after: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    net_findings_resolved: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    patches_proposed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    patches_approved: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    patches_verified_fixed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    patches_rolled_back: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    patch_success_rate_pct: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    report_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True, nullable=False)

    project: Mapped["ProjectModel"] = relationship(back_populates="remediation_sessions")


class ScanScheduleModel(Base):
    """Recurring cron schedule bound to a tracked project."""

    __tablename__ = "scan_schedules"
    __table_args__ = (
        Index("ix_schedules_project_enabled", "project_id", "enabled"),
    )

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    cron_expression: Mapped[str] = mapped_column(String(64), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="standard", nullable=False)
    all_phases: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    project: Mapped["ProjectModel"] = relationship(back_populates="schedules")


class NotificationChannelModel(Base):
    """Outbound Slack, Teams, Webhook, or SMTP Email alert channel for a project."""

    __tablename__ = "notification_channels"
    __table_args__ = (
        Index("ix_notifications_project_enabled", "project_id", "enabled"),
    )

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    project_id: Mapped[str] = mapped_column(
        String(48), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    channel_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False)
    trigger: Mapped[str] = mapped_column(String(32), default="always", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    project: Mapped["ProjectModel"] = relationship(back_populates="notification_channels")


def build_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine tuned for either SQLite (local/tests) or PostgreSQL (production)."""
    kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if database_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        kwargs["pool_size"] = 10
        kwargs["max_overflow"] = 20
        kwargs["pool_recycle"] = 1800
    return create_engine(database_url, **kwargs)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Build a standard SQLAlchemy 2.0 sessionmaker."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(engine: Engine) -> None:
    """Create all database tables and indexes if they do not already exist."""
    Base.metadata.create_all(bind=engine)


def reset_db(engine: Engine, artifact_dir: Path | None = None) -> None:
    """Drop and recreate all tables and clear persisted artifacts for a clean start."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    if artifact_dir is not None:
        resolved = Path(artifact_dir)
        if resolved.exists():
            shutil.rmtree(resolved, ignore_errors=True)
        resolved.mkdir(parents=True, exist_ok=True)
