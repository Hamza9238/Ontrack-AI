"""Pydantic models for Phase 7 Hosting/Cloud (Layer 7) and CI/CD & Version Control (Layer 8)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class InfraIssue(BaseModel):
    """Confirmed infrastructure, deployment, IaC, env-var, or cloud defect."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # docker, env, kubernetes, terraform, rollback, cloud
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    recommendation: str = ""


class EnvVarAudit(BaseModel):
    """Cross-check of code-referenced environment variables vs declared templates/deployment configs."""

    referenced_in_code: list[str] = Field(default_factory=list)
    declared_in_configs: list[str] = Field(default_factory=list)
    undocumented_vars: list[str] = Field(default_factory=list)


class CloudSnapshot(BaseModel):
    """
    Authorized read-only cloud environment snapshot (AWS, GCP, or Azure).

    Local code analysis cannot prove remote cloud posture; callers must supply
    an authorized read-only snapshot or live provider integration to verify Layer 7 externally.
    """

    provider: str = "aws"  # aws, gcp, azure
    account_id: str = ""
    region: str = ""
    iam_wildcard_policies: list[str] = Field(default_factory=list)
    public_storage_buckets: list[str] = Field(default_factory=list)
    unencrypted_databases: list[str] = Field(default_factory=list)
    multi_az_enabled: bool = True
    automated_backups_enabled: bool = True
    secret_manager_used: bool = True
    health_checks_configured: bool = True


class CloudAuditResult(BaseModel):
    """Outcome of read-only cloud account configuration inspection."""

    connected: bool = False
    provider: str | None = None
    skip_reason: str | None = None
    issues: list[InfraIssue] = Field(default_factory=list)


class RollbackVerificationResult(BaseModel):
    """Outcome of deployment health-probe, restart simulation, and rollback readiness checks."""

    has_rollback_procedure: bool = False
    rollback_evidence: list[str] = Field(default_factory=list)
    restart_simulation_executed: bool = False
    restart_cycles_passed: int = 0
    health_endpoint: str | None = None
    skip_reason: str | None = None
    issues: list[InfraIssue] = Field(default_factory=list)


class HostingAuditResult(BaseModel):
    """Aggregated Layer 7 Hosting & Cloud audit output."""

    project_name: str
    files_audited: int = 0
    env_audit: EnvVarAudit = Field(default_factory=EnvVarAudit)
    rollback: RollbackVerificationResult = Field(default_factory=RollbackVerificationResult)
    cloud: CloudAuditResult = Field(default_factory=CloudAuditResult)
    external_tools_available: list[str] = Field(default_factory=list)
    external_tools_unavailable: list[str] = Field(default_factory=list)
    issues: list[InfraIssue] = Field(default_factory=list)


class CicdIssue(BaseModel):
    """Confirmed CI/CD pipeline, build reproducibility, or Git governance defect."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # workflow, supply_chain, permissions, injection, reproducibility, rollback, git_history, branch_protection
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    recommendation: str = ""


class GitRepoHygiene(BaseModel):
    """Local Git repository structure, ignore hygiene, and history secret-file audit."""

    is_git_repo: bool = False
    has_gitignore: bool = False
    has_codeowners: bool = False
    has_pr_template: bool = False
    commit_count: int = 0
    sensitive_files_in_history: list[str] = Field(default_factory=list)
    lockfiles_found: list[str] = Field(default_factory=list)


class GitHubGovernanceSnapshot(BaseModel):
    """Authorized read-only GitHub branch-protection & repository governance snapshot."""

    repository: str
    default_branch: str = "main"
    branch_protection_enabled: bool = True
    require_pull_request_reviews: bool = True
    required_approving_review_count: int = 1
    require_status_checks: bool = True
    allow_force_pushes: bool = False
    allow_deletions: bool = False
    production_environment_requires_approval: bool = True


class DevOpsAuditResult(BaseModel):
    """Aggregated Layer 8 CI/CD & Version Control audit output."""

    project_name: str
    workflows_audited: list[str] = Field(default_factory=list)
    git_hygiene: GitRepoHygiene = Field(default_factory=GitRepoHygiene)
    external_governance_verified: bool = False
    external_skip_reason: str | None = None
    external_tools_available: list[str] = Field(default_factory=list)
    external_tools_unavailable: list[str] = Field(default_factory=list)
    issues: list[CicdIssue] = Field(default_factory=list)
