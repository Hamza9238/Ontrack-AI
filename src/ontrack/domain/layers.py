"""Canonical definitions for the 14 engineering layers and specialized agents."""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field


class EngineeringLayer(str, Enum):
    """The 14 software engineering layers evaluated by OnTrack AI."""

    SYSTEM_DESIGN = "system_design"
    SYSTEM_ARCHITECTURE = "system_architecture"
    FRONTEND = "frontend"
    APIS_BACKEND = "apis_backend"
    DATABASES_STORAGE = "databases_storage"
    AUTH_PERMISSIONS = "auth_permissions"
    HOSTING_CLOUD = "hosting_cloud"
    CICD_VERSION_CONTROL = "cicd_version_control"
    SECURITY = "security"
    CACHING_CDN = "caching_cdn"
    ERROR_TRACKING_LOGS = "error_tracking_logs"
    MONITORING_ALERTS = "monitoring_alerts"
    TESTING = "testing"
    SCALING = "scaling"


class VerificationMode(str, Enum):
    """How a layer or check can actually be verified."""

    STATIC_ANALYSIS = "static_analysis"
    CONFIG_INSPECTION = "config_inspection"
    AUTOMATED_RUNTIME_TEST = "automated_runtime_test"
    DEPLOYMENT_SIMULATION = "deployment_simulation"
    EXTERNAL_INTEGRATION = "external_integration"
    ARCHITECTURAL_EVIDENCE = "architectural_evidence"
    HUMAN_APPROVAL = "human_approval"


class AgentRole(str, Enum):
    """Specialized agents defined in the OnTrack AI architecture."""

    ARCHITECTURE = "architecture_agent"
    FRONTEND = "frontend_agent"
    BACKEND = "backend_agent"
    DATABASE = "database_agent"
    IDENTITY = "identity_agent"
    INFRASTRUCTURE = "infrastructure_agent"
    DEVOPS = "devops_agent"
    SECURITY = "security_agent"
    PERFORMANCE = "performance_agent"
    OBSERVABILITY = "observability_agent"
    QA = "qa_agent"
    REVIEW = "review_agent"
    REMEDIATION = "remediation_agent"


class AgentDefinition(BaseModel):
    """Metadata describing a specialized platform agent."""

    role: AgentRole
    display_name: str
    responsibility: str
    layers: list[EngineeringLayer] = Field(default_factory=list)


class LayerDefinition(BaseModel):
    """Metadata describing one of the 14 engineering layers."""

    order: int
    layer: EngineeringLayer
    display_name: str
    evaluates: str
    agent: AgentRole
    required_for_full_pass: list[VerificationMode]
    default_tools: list[str]
    key_checks: list[str]
    requires_external_access_for_full_pass: bool = False
    is_release_critical: bool = False


AGENT_REGISTRY: dict[AgentRole, AgentDefinition] = {
    AgentRole.ARCHITECTURE: AgentDefinition(
        role=AgentRole.ARCHITECTURE,
        display_name="Architecture Agent",
        responsibility="System design and architecture",
        layers=[EngineeringLayer.SYSTEM_DESIGN, EngineeringLayer.SYSTEM_ARCHITECTURE],
    ),
    AgentRole.FRONTEND: AgentDefinition(
        role=AgentRole.FRONTEND,
        display_name="Frontend Agent",
        responsibility="UI, accessibility and browser testing",
        layers=[EngineeringLayer.FRONTEND],
    ),
    AgentRole.BACKEND: AgentDefinition(
        role=AgentRole.BACKEND,
        display_name="Backend Agent",
        responsibility="APIs and business logic",
        layers=[EngineeringLayer.APIS_BACKEND],
    ),
    AgentRole.DATABASE: AgentDefinition(
        role=AgentRole.DATABASE,
        display_name="Database Agent",
        responsibility="Database and storage",
        layers=[EngineeringLayer.DATABASES_STORAGE],
    ),
    AgentRole.IDENTITY: AgentDefinition(
        role=AgentRole.IDENTITY,
        display_name="Identity Agent",
        responsibility="Authentication and permissions",
        layers=[EngineeringLayer.AUTH_PERMISSIONS],
    ),
    AgentRole.INFRASTRUCTURE: AgentDefinition(
        role=AgentRole.INFRASTRUCTURE,
        display_name="Infrastructure Agent",
        responsibility="Hosting, cloud and deployment",
        layers=[EngineeringLayer.HOSTING_CLOUD],
    ),
    AgentRole.DEVOPS: AgentDefinition(
        role=AgentRole.DEVOPS,
        display_name="DevOps Agent",
        responsibility="CI/CD and version control",
        layers=[EngineeringLayer.CICD_VERSION_CONTROL],
    ),
    AgentRole.SECURITY: AgentDefinition(
        role=AgentRole.SECURITY,
        display_name="Security Agent",
        responsibility="Application and infrastructure security",
        layers=[EngineeringLayer.SECURITY],
    ),
    AgentRole.PERFORMANCE: AgentDefinition(
        role=AgentRole.PERFORMANCE,
        display_name="Performance Agent",
        responsibility="Caching, CDN and scaling",
        layers=[EngineeringLayer.CACHING_CDN, EngineeringLayer.SCALING],
    ),
    AgentRole.OBSERVABILITY: AgentDefinition(
        role=AgentRole.OBSERVABILITY,
        display_name="Observability Agent",
        responsibility="Logs, errors, monitoring and alerts",
        layers=[
            EngineeringLayer.ERROR_TRACKING_LOGS,
            EngineeringLayer.MONITORING_ALERTS,
        ],
    ),
    AgentRole.QA: AgentDefinition(
        role=AgentRole.QA,
        display_name="QA Agent",
        responsibility="Test coverage and test execution",
        layers=[EngineeringLayer.TESTING],
    ),
    AgentRole.REVIEW: AgentDefinition(
        role=AgentRole.REVIEW,
        display_name="Review Agent",
        responsibility="Reviews findings and checks evidence",
        layers=[],
    ),
    AgentRole.REMEDIATION: AgentDefinition(
        role=AgentRole.REMEDIATION,
        display_name="Remediation Agent",
        responsibility="Suggests and verifies fixes",
        layers=[],
    ),
}


LAYER_CATALOG: tuple[LayerDefinition, ...] = (
    LayerDefinition(
        order=1,
        layer=EngineeringLayer.SYSTEM_DESIGN,
        display_name="System Design",
        evaluates="Whether the software has been designed correctly to solve its intended problem.",
        agent=AgentRole.ARCHITECTURE,
        required_for_full_pass=[
            VerificationMode.ARCHITECTURAL_EVIDENCE,
            VerificationMode.STATIC_ANALYSIS,
            VerificationMode.HUMAN_APPROVAL,
        ],
        default_tools=["LLMs", "Pydantic", "Mermaid", "Static Analysis"],
        key_checks=[
            "Functional and non-functional requirements",
            "Business logic and workflows",
            "System boundaries and responsibilities",
            "User journeys and data flows",
            "Single points of failure and recovery requirements",
        ],
    ),
    LayerDefinition(
        order=2,
        layer=EngineeringLayer.SYSTEM_ARCHITECTURE,
        display_name="System Architecture",
        evaluates="Whether the technical structure of the application is appropriate, maintainable, and reliable.",
        agent=AgentRole.ARCHITECTURE,
        required_for_full_pass=[
            VerificationMode.STATIC_ANALYSIS,
            VerificationMode.ARCHITECTURAL_EVIDENCE,
        ],
        default_tools=["Python AST", "NetworkX", "import-linter", "Dependency Analyzers"],
        key_checks=[
            "Separation of concerns and modularization",
            "Dependency management and circular dependencies",
            "Database and service coupling",
            "Service-to-service communication and scalability",
        ],
    ),
    LayerDefinition(
        order=3,
        layer=EngineeringLayer.FRONTEND,
        display_name="Frontend",
        evaluates="Whether the user interface works correctly, performs well, and provides a consistent experience.",
        agent=AgentRole.FRONTEND,
        required_for_full_pass=[
            VerificationMode.AUTOMATED_RUNTIME_TEST,
            VerificationMode.STATIC_ANALYSIS,
        ],
        default_tools=["Playwright", "Lighthouse", "axe-core"],
        key_checks=[
            "Page rendering, navigation, and routing",
            "Forms, validation, and API integration",
            "Responsive layouts and accessibility",
            "Console errors and frontend performance",
        ],
    ),
    LayerDefinition(
        order=4,
        layer=EngineeringLayer.APIS_BACKEND,
        display_name="APIs & Backend Logic",
        evaluates="Whether backend services and API endpoints behave correctly.",
        agent=AgentRole.BACKEND,
        required_for_full_pass=[
            VerificationMode.AUTOMATED_RUNTIME_TEST,
            VerificationMode.STATIC_ANALYSIS,
        ],
        default_tools=["pytest", "HTTPX", "Schemathesis", "OWASP ZAP"],
        key_checks=[
            "Endpoint availability and HTTP status codes",
            "Request/response schemas and input validation",
            "Business logic, error handling, and rate limiting",
            "Authentication/authorization enforcement and concurrency",
        ],
        is_release_critical=True,
    ),
    LayerDefinition(
        order=5,
        layer=EngineeringLayer.DATABASES_STORAGE,
        display_name="Databases & Storage",
        evaluates="Whether data is stored securely, consistently, and efficiently.",
        agent=AgentRole.DATABASE,
        required_for_full_pass=[
            VerificationMode.STATIC_ANALYSIS,
            VerificationMode.AUTOMATED_RUNTIME_TEST,
            VerificationMode.DEPLOYMENT_SIMULATION,
        ],
        default_tools=["PostgreSQL", "SQLAlchemy", "Alembic", "EXPLAIN ANALYZE"],
        key_checks=[
            "Schema, keys, indexes, and constraints",
            "Query performance and N+1 queries",
            "Transactions, connection pooling, and migrations",
            "Backup/restore procedures and storage permissions",
        ],
        is_release_critical=True,
    ),
    LayerDefinition(
        order=6,
        layer=EngineeringLayer.AUTH_PERMISSIONS,
        display_name="Auth & Permissions",
        evaluates="Whether user identity, authentication, and access control are correctly implemented.",
        agent=AgentRole.IDENTITY,
        required_for_full_pass=[
            VerificationMode.STATIC_ANALYSIS,
            VerificationMode.AUTOMATED_RUNTIME_TEST,
        ],
        default_tools=["OWASP ZAP", "pytest", "HTTPX", "Semgrep"],
        key_checks=[
            "Registration, login, and password hashing",
            "Session/JWT validation, expiration, and refresh tokens",
            "RBAC/ABAC, object-level authorization, and privilege escalation",
            "Account recovery, MFA, and session invalidation",
        ],
        is_release_critical=True,
    ),
    LayerDefinition(
        order=7,
        layer=EngineeringLayer.HOSTING_CLOUD,
        display_name="Hosting & Cloud",
        evaluates="Whether deployment infrastructure is configured correctly.",
        agent=AgentRole.INFRASTRUCTURE,
        required_for_full_pass=[
            VerificationMode.CONFIG_INSPECTION,
            VerificationMode.DEPLOYMENT_SIMULATION,
            VerificationMode.EXTERNAL_INTEGRATION,
        ],
        default_tools=["Docker", "Trivy", "Checkov", "Terraform", "Kubernetes"],
        key_checks=[
            "Docker and container hardening (non-root, limits, health checks)",
            "Environment variables and secret management",
            "IaC, network, storage, and cloud permissions",
            "Redundancy and disaster recovery configuration",
        ],
        requires_external_access_for_full_pass=True,
    ),
    LayerDefinition(
        order=8,
        layer=EngineeringLayer.CICD_VERSION_CONTROL,
        display_name="CI/CD & Version Control",
        evaluates="Whether the project can be built, tested, versioned, and deployed reliably.",
        agent=AgentRole.DEVOPS,
        required_for_full_pass=[
            VerificationMode.CONFIG_INSPECTION,
            VerificationMode.AUTOMATED_RUNTIME_TEST,
            VerificationMode.EXTERNAL_INTEGRATION,
        ],
        default_tools=["Git", "GitHub Actions", "actionlint", "Trivy", "Gitleaks"],
        key_checks=[
            "Repository structure, branch protection, and PR workflows",
            "Build, automated test, and deployment pipelines",
            "Build reproducibility, secret hygiene, and rollback procedures",
        ],
    ),
    LayerDefinition(
        order=9,
        layer=EngineeringLayer.SECURITY,
        display_name="Security",
        evaluates="The overall security posture of the application and its infrastructure.",
        agent=AgentRole.SECURITY,
        required_for_full_pass=[
            VerificationMode.STATIC_ANALYSIS,
            VerificationMode.AUTOMATED_RUNTIME_TEST,
            VerificationMode.CONFIG_INSPECTION,
        ],
        default_tools=["Semgrep", "Bandit", "OWASP ZAP", "Trivy", "Gitleaks", "pip-audit"],
        key_checks=[
            "SAST, DAST, and dependency vulnerability scanning",
            "Secret exposure and sensitive data handling",
            "Injection, XSS, CSRF, SSRF, and security headers",
            "Container and permission misconfigurations",
        ],
        is_release_critical=True,
    ),
    LayerDefinition(
        order=10,
        layer=EngineeringLayer.CACHING_CDN,
        display_name="Caching & CDN",
        evaluates="Whether caching and content delivery improve performance without serving stale or private data.",
        agent=AgentRole.PERFORMANCE,
        required_for_full_pass=[
            VerificationMode.CONFIG_INSPECTION,
            VerificationMode.AUTOMATED_RUNTIME_TEST,
        ],
        default_tools=["Redis", "k6", "HTTPX"],
        key_checks=[
            "Cache configuration, TTL, and invalidation",
            "Cache key design and user-specific cache isolation",
            "HTTP cache headers, CDN config, and compression",
        ],
    ),
    LayerDefinition(
        order=11,
        layer=EngineeringLayer.ERROR_TRACKING_LOGS,
        display_name="Error Tracking & Logs",
        evaluates="Whether the application records useful diagnostic information without exposing sensitive data.",
        agent=AgentRole.OBSERVABILITY,
        required_for_full_pass=[
            VerificationMode.STATIC_ANALYSIS,
            VerificationMode.AUTOMATED_RUNTIME_TEST,
        ],
        default_tools=["Python logging", "structlog", "OpenTelemetry", "Sentry", "Loki"],
        key_checks=[
            "Structured logging, log levels, and request/trace correlation",
            "Exception handling (no swallowed errors)",
            "PII/secret scrubbing in logs",
            "Log rotation, retention, and error aggregation",
        ],
    ),
    LayerDefinition(
        order=12,
        layer=EngineeringLayer.MONITORING_ALERTS,
        display_name="Monitoring & Alerts",
        evaluates="Whether the system can detect operational problems and notify the appropriate people.",
        agent=AgentRole.OBSERVABILITY,
        required_for_full_pass=[
            VerificationMode.CONFIG_INSPECTION,
            VerificationMode.DEPLOYMENT_SIMULATION,
            VerificationMode.EXTERNAL_INTEGRATION,
        ],
        default_tools=["Prometheus", "Grafana", "Alertmanager", "OpenTelemetry"],
        key_checks=[
            "CPU, memory, disk, latency, error rate, and DB metrics",
            "Monitoring coverage and alert thresholds",
            "Alert delivery verification and missing/noisy alerts",
        ],
        requires_external_access_for_full_pass=True,
    ),
    LayerDefinition(
        order=13,
        layer=EngineeringLayer.TESTING,
        display_name="Testing",
        evaluates="The quality and completeness of the application's existing test strategy.",
        agent=AgentRole.QA,
        required_for_full_pass=[
            VerificationMode.STATIC_ANALYSIS,
            VerificationMode.AUTOMATED_RUNTIME_TEST,
        ],
        default_tools=["pytest", "pytest-cov", "Playwright", "Hypothesis", "Schemathesis"],
        key_checks=[
            "Unit, integration, API, E2E, and regression test suites",
            "Code coverage and critical workflow coverage",
            "Flaky test detection and execution time",
        ],
        is_release_critical=True,
    ),
    LayerDefinition(
        order=14,
        layer=EngineeringLayer.SCALING,
        display_name="Scaling",
        evaluates="Whether the application can handle increasing users, requests, data, and workloads.",
        agent=AgentRole.PERFORMANCE,
        required_for_full_pass=[
            VerificationMode.AUTOMATED_RUNTIME_TEST,
            VerificationMode.DEPLOYMENT_SIMULATION,
        ],
        default_tools=["k6", "Locust", "Docker", "Prometheus", "Grafana"],
        key_checks=[
            "Load, stress, spike, and soak test baselines",
            "DB connection pool and queue bottlenecks",
            "Horizontal/vertical scaling, autoscaling, and graceful degradation",
        ],
    ),
)

LAYER_BY_ID: dict[EngineeringLayer, LayerDefinition] = {
    defn.layer: defn for defn in LAYER_CATALOG
}
