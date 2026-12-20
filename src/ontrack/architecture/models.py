"""Pydantic models for Phase 5 System Design & System Architecture analysis."""

from __future__ import annotations

from pydantic import BaseModel, Field


class ModuleMetric(BaseModel):
    """Coupling and complexity metrics for an internal code module."""

    module: str
    file_path: str
    role: str = "general"  # api, service, database, auth, domain, config, cli, general
    afferent_coupling: int = 0  # Ca: incoming dependents
    efferent_coupling: int = 0  # Ce: outgoing dependencies
    instability: float = Field(ge=0.0, le=1.0, default=0.0)
    line_count: int = 0
    function_count: int = 0
    class_count: int = 0


class ArchitectureIssue(BaseModel):
    """Confirmed structural, coupling, or layering defect."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # cycle, layer_violation, coupling, god_module, spof
    title: str
    description: str
    file_path: str | None = None
    modules: list[str] = Field(default_factory=list)
    recommendation: str = ""


class ArchitectureAuditResult(BaseModel):
    """Output of deep dependency graph, coupling, and layering inspection (Layer 2)."""

    project_name: str
    detected_style: str = "modular_monolith"
    module_count: int = 0
    edge_count: int = 0
    cycles: list[list[str]] = Field(default_factory=list)
    modules: list[ModuleMetric] = Field(default_factory=list)
    issues: list[ArchitectureIssue] = Field(default_factory=list)
    mermaid_diagram: str = ""


class DesignRequirementCheck(BaseModel):
    """Traceability check comparing a documented requirement against implementation signals."""

    requirement_id: str
    capability: str
    documented_in: list[str] = Field(default_factory=list)
    implemented: bool = False
    implementation_evidence: list[str] = Field(default_factory=list)
    detail: str = ""


class DesignConsistencyResult(BaseModel):
    """Output of System Design requirements-vs-implementation consistency check (Layer 1)."""

    project_name: str
    docs_analyzed: list[str] = Field(default_factory=list)
    requirements_checked: list[DesignRequirementCheck] = Field(default_factory=list)
    missing_workflows: list[DesignRequirementCheck] = Field(default_factory=list)
    mermaid_dataflow: str = ""
