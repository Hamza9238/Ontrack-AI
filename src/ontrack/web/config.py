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
    allow_local_paths: bool = True
