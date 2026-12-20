"""Project Discovery & Understanding engine (Phase 1)."""

from ontrack.discovery.ingest import ProjectWorkspace, open_project_source
from ontrack.discovery.scanner import ProjectDiscoveryEngine, discover_project

__all__ = [
    "ProjectDiscoveryEngine",
    "ProjectWorkspace",
    "discover_project",
    "open_project_source",
]
