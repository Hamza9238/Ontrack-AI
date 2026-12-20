"""Pydantic domain models for project discovery and structural profiling."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field


class InputSourceType(str, Enum):
    """Supported project input sources."""

    LOCAL_DIRECTORY = "local_directory"
    ZIP_ARCHIVE = "zip_archive"
    GIT_REPOSITORY = "git_repository"


class LanguageStat(BaseModel):
    """Per-language file and line count statistics."""

    language: str
    file_count: int
    line_count: int
    percentage: float = Field(ge=0.0, le=100.0)


class FrameworkDetection(BaseModel):
    """Detected framework, runtime, or platform capability with file evidence."""

    name: str
    category: str  # backend, frontend, database, cache, testing, auth, observability, infra, cicd
    confidence: str = "high"  # high, medium, low
    evidence_files: list[str] = Field(default_factory=list)
    evidence_signals: list[str] = Field(default_factory=list)


class DependencyInfo(BaseModel):
    """A declared project dependency parsed from a manifest or lockfile."""

    name: str
    version_spec: str = "*"
    ecosystem: str  # python, node, go, rust, docker
    source_file: str
    is_dev: bool = False


class InfraArtifact(BaseModel):
    """Detected infrastructure, deployment, or configuration artifact."""

    kind: str  # dockerfile, docker_compose, github_actions, kubernetes, terraform, env_template, prometheus, etc.
    path: str
    summary: str = ""


class ProjectProfile(BaseModel):
    """High-level technical profile derived from project discovery."""

    project_name: str
    source_type: InputSourceType
    source_location: str
    resolved_root: str
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    total_files: int = 0
    total_directories: int = 0
    total_lines: int = 0
    skipped_files: int = 0

    languages: list[LanguageStat] = Field(default_factory=list)
    primary_language: str | None = None
    frameworks: list[FrameworkDetection] = Field(default_factory=list)
    dependencies: list[DependencyInfo] = Field(default_factory=list)
    infra_artifacts: list[InfraArtifact] = Field(default_factory=list)

    # Capabilities detected (used by Central Orchestrator to decide layer applicability)
    has_frontend: bool = False
    has_backend_api: bool = False
    has_database: bool = False
    has_auth: bool = False
    has_cache_or_cdn: bool = False
    has_containers_or_iac: bool = False
    has_cicd: bool = False
    has_git_repo: bool = False
    has_tests: bool = False
    has_docs: bool = False
    has_observability_config: bool = False

    doc_files: list[str] = Field(default_factory=list)
    test_files: list[str] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    top_level_directories: list[str] = Field(default_factory=list)


class ProjectStructureReport(BaseModel):
    """Complete output of Phase 1 Project Discovery & Understanding."""

    profile: ProjectProfile
    directory_summary: dict[str, int] = Field(
        default_factory=dict,
        description="Top-level directory to file count mapping.",
    )
    notable_files: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
