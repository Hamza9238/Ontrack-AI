"""Environment-driven settings for the OnTrack AI Phase 11 Web Backend."""

from __future__ import annotations

import os
from pathlib import Path
import secrets

from pydantic import BaseModel, Field


def _default_data_dir() -> Path:
    raw = os.environ.get("ONTRACK_DATA_DIR", ".ontrack-data")
    return Path(raw).expanduser().resolve()


def _default_db_url() -> str:
    env_url = os.environ.get("ONTRACK_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if env_url:
        return env_url
    data_dir = _default_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    db_file = (data_dir / "ontrack.db").as_posix()
    return f"sqlite:///{db_file}"


def _default_origins() -> list[str]:
    raw = os.environ.get(
        "ONTRACK_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:8000,http://127.0.0.1:8000",
    )
    return [o.strip() for o in raw.split(",") if o.strip()]


class WebSettings(BaseModel):
    """Runtime configuration for FastAPI, SQLAlchemy (PostgreSQL/SQLite), JWT auth, and Redis/Celery."""

    app_name: str = "OnTrack AI Platform API"
    database_url: str = Field(default_factory=_default_db_url)
    artifact_dir: Path = Field(default_factory=lambda: _default_data_dir() / "artifacts")
    jwt_secret: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_JWT_SECRET") or secrets.token_urlsafe(48)
    )
    jwt_algorithm: str = "HS256"
    access_token_ttl_minutes: int = 60
    refresh_token_ttl_minutes: int = 60 * 24 * 7
    allowed_origins: list[str] = Field(default_factory=_default_origins)
    redis_url: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_REDIS_URL", "redis://localhost:6379/0")
    )
    celery_enabled: bool = Field(
        default_factory=lambda: os.environ.get("ONTRACK_CELERY_ENABLED", "false").lower() == "true"
    )
    github_webhook_secret: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_GITHUB_WEBHOOK_SECRET", "")
    )
    public_base_url: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_PUBLIC_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
    )
    google_client_id: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_GOOGLE_CLIENT_ID", "")
    )
    google_client_secret: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_GOOGLE_CLIENT_SECRET", "")
    )
    google_redirect_uri: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_GOOGLE_REDIRECT_URI", "")
    )
    github_client_id: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_GITHUB_CLIENT_ID", "")
    )
    github_client_secret: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_GITHUB_CLIENT_SECRET", "")
    )
    github_redirect_uri: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_GITHUB_REDIRECT_URI", "")
    )
    smtp_host: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_SMTP_HOST", "")
    )
    smtp_port: int = Field(
        default_factory=lambda: int(os.environ.get("ONTRACK_SMTP_PORT", "587"))
    )
    smtp_username: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_SMTP_USERNAME", "")
    )
    smtp_password: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_SMTP_PASSWORD", "")
    )
    smtp_from: str = Field(
        default_factory=lambda: os.environ.get("ONTRACK_SMTP_FROM", "no-reply@ontrack.local")
    )
    allow_dev_reset_token: bool = Field(
        default_factory=lambda: os.environ.get("ONTRACK_ENV", "development").lower() != "production"
    )
    allow_local_paths: bool = True

    @property
    def google_oauth_enabled(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    @property
    def github_oauth_enabled(self) -> bool:
        return bool(self.github_client_id and self.github_client_secret)

    @property
    def smtp_enabled(self) -> bool:
        return bool(self.smtp_host)

    @property
    def effective_google_redirect_uri(self) -> str:
        return self.google_redirect_uri or f"{self.public_base_url}/api/v1/auth/google/callback"

    @property
    def effective_github_redirect_uri(self) -> str:
        return self.github_redirect_uri or f"{self.public_base_url}/api/v1/integrations/github/oauth/callback"
