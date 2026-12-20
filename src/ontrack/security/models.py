"""Pydantic domain models for Phase 4 Security & Authentication auditing."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SecurityIssue(BaseModel):
    """Normalized static, config, or container security issue."""

    rule_id: str
    category: str  # sast, secret, dependency, container, kubernetes, terraform, env, dast, auth
    severity: str  # critical, high, medium, low, info
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    endpoint: str | None = None
    cwe: str | None = None
    tool: str = "ontrack"
    evidence_snippet: str = ""
    recommendation: str = ""


class SecretHit(BaseModel):
    """Detected hardcoded secret or high-entropy credential."""

    rule_id: str
    provider: str
    severity: str = "critical"
    file_path: str
    line: int
    redacted_match: str
    entropy: float | None = None
    tool: str = "ontrack.secret_scanner"


class DependencyVulnerability(BaseModel):
    """Known vulnerability or severe hygiene risk in a project dependency."""

    advisory_id: str
    package: str
    ecosystem: str
    declared_version: str
    vulnerable_spec: str
    fixed_version: str
    severity: str
    summary: str
    source_file: str
    tool: str = "ontrack.dependency_auditor"


class SastScanResult(BaseModel):
    """Aggregated SAST scan output."""

    files_scanned: int = 0
    external_tools_used: list[str] = Field(default_factory=list)
    external_tools_unavailable: list[str] = Field(default_factory=list)
    issues: list[SecurityIssue] = Field(default_factory=list)


class SecretScanResult(BaseModel):
    """Aggregated secret detection output (regex + entropy + optional Gitleaks)."""

    files_scanned: int = 0
    external_tools_used: list[str] = Field(default_factory=list)
    external_tools_unavailable: list[str] = Field(default_factory=list)
    hits: list[SecretHit] = Field(default_factory=list)


class DependencyAuditResult(BaseModel):
    """Aggregated dependency CVE & hygiene audit output."""

    dependencies_checked: int = 0
    external_tools_used: list[str] = Field(default_factory=list)
    external_tools_unavailable: list[str] = Field(default_factory=list)
    vulnerabilities: list[DependencyVulnerability] = Field(default_factory=list)


class ConfigAuditResult(BaseModel):
    """Container, Docker Compose, Kubernetes, Terraform, and .env configuration audit."""

    files_audited: int = 0
    external_tools_used: list[str] = Field(default_factory=list)
    external_tools_unavailable: list[str] = Field(default_factory=list)
    issues: list[SecurityIssue] = Field(default_factory=list)


class DastProbeResult(BaseModel):
    """Result of an individual dynamic security probe."""

    probe_id: str
    category: str  # headers, cors, xss, sqli, path_traversal, cookies, disclosure
    target_path: str
    method: str = "GET"
    passed: bool
    severity: str = "medium"
    status_code: int | None = None
    title: str
    detail: str
    recommendation: str = ""


class DastScanResult(BaseModel):
    """Aggregated Dynamic Application Security Testing (DAST) output."""

    target: str
    runtime_executed: bool = False
    skip_reason: str | None = None
    probes: list[DastProbeResult] = Field(default_factory=list)
    passed_count: int = 0
    failed_count: int = 0


class AuthScenarioResult(BaseModel):
    """Outcome of a single dynamic authentication or authorization test scenario."""

    scenario_id: str
    rule_id: str
    category: str  # login, jwt_tamper, jwt_alg_none, jwt_expired, rbac, idor, session_cookie
    endpoint: str
    method: str = "GET"
    passed: bool
    severity: str = "critical"
    actual_status_code: int | None = None
    title: str
    detail: str
    recommendation: str = ""


class AuthAuditResult(BaseModel):
    """Aggregated Authentication, JWT, RBAC, and Object-Level Authorization (IDOR) test report."""

    target: str
    runtime_executed: bool = False
    skip_reason: str | None = None
    mode: str = "auto_probe"  # auto_probe or policy_driven
    scenarios: list[AuthScenarioResult] = Field(default_factory=list)
    passed_count: int = 0
    failed_count: int = 0
