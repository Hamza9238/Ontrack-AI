"""Canonical per-layer testing parameter catalog, auto/manual layer selection, and override parsing."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

from ontrack.domain.layers import LAYER_CATALOG, EngineeringLayer


class ParameterType(str, Enum):
    """Supported parameter value types for UI rendering and validation."""

    BOOL = "bool"
    INT = "int"
    FLOAT = "float"
    STRING = "string"
    ENUM = "enum"
    LIST = "list"


class ParameterSpec(BaseModel):
    """Schema describing one adjustable testing parameter on an engineering layer."""

    key: str
    label: str
    param_type: ParameterType
    default: Any
    description: str
    min_value: float | None = None
    max_value: float | None = None
    choices: list[str] = Field(default_factory=list)
    unit: str = ""


class AuditRunConfig(BaseModel):
    """User-configurable layer selection (auto vs manual) and per-layer testing parameters."""

    selection_mode: Literal["auto", "manual"] = "auto"
    selected_layers: list[EngineeringLayer] = Field(default_factory=list)
    layer_parameters: dict[EngineeringLayer, dict[str, Any]] = Field(default_factory=dict)

    def get_effective_parameters(self, layer: EngineeringLayer) -> dict[str, Any]:
        """Return validated effective parameters for a layer (defaults merged with user overrides)."""
        return merge_layer_parameters(layer, self.layer_parameters.get(layer))


class DetectedLayerSpec(BaseModel):
    """Auto-detected applicability and adjustable parameter schema for a single engineering layer."""

    order: int
    layer: EngineeringLayer
    display_name: str
    agent: str
    detected: bool
    detection_reason: str
    planned_checks: list[str] = Field(default_factory=list)
    parameter_specs: list[ParameterSpec] = Field(default_factory=list)
    effective_parameters: dict[str, Any] = Field(default_factory=dict)


class LayerDetectionReport(BaseModel):
    """Full project auto-detection report listing detected layers and editable test parameters."""

    project_name: str
    detected_layers: list[EngineeringLayer] = Field(default_factory=list)
    skipped_layers: list[EngineeringLayer] = Field(default_factory=list)
    layers: list[DetectedLayerSpec] = Field(default_factory=list)


LAYER_PARAMETER_CATALOG: dict[EngineeringLayer, list[ParameterSpec]] = {
    EngineeringLayer.SYSTEM_DESIGN: [
        ParameterSpec(
            key="require_readme",
            label="Require README Documentation",
            param_type=ParameterType.BOOL,
            default=True,
            description="Require a project README or specification file documenting system purpose and workflows.",
        ),
        ParameterSpec(
            key="require_architecture_docs",
            label="Require Architecture Docs",
            param_type=ParameterType.BOOL,
            default=True,
            description="Check for architecture specs or diagrams under docs/ or repository root.",
        ),
        ParameterSpec(
            key="min_doc_words",
            label="Minimum Documentation Words",
            param_type=ParameterType.INT,
            default=30,
            min_value=0,
            max_value=5000,
            unit="words",
            description="Minimum word count required for system design documentation to be considered substantive.",
        ),
        ParameterSpec(
            key="check_design_consistency",
            label="Check Requirements vs Implementation",
            param_type=ParameterType.BOOL,
            default=True,
            description="Verify documented capabilities (e.g. email verification, RBAC, audit logs) exist in code.",
        ),
    ],
    EngineeringLayer.SYSTEM_ARCHITECTURE: [
        ParameterSpec(
            key="max_efferent_coupling",
            label="Max Efferent Coupling (Ce)",
            param_type=ParameterType.INT,
            default=12,
            min_value=1,
            max_value=200,
            unit="imports",
            description="Maximum outgoing internal module dependencies allowed before flagging excessive coupling.",
        ),
        ParameterSpec(
            key="max_module_lines",
            label="Max Module Size",
            param_type=ParameterType.INT,
            default=600,
            min_value=50,
            max_value=10000,
            unit="lines",
            description="Maximum lines per source module before flagging a god-module maintainability warning.",
        ),
        ParameterSpec(
            key="fail_on_cycles",
            label="Fail on Circular Imports",
            param_type=ParameterType.BOOL,
            default=True,
            description="Emit a HIGH architectural finding whenever circular module dependencies are detected.",
        ),
        ParameterSpec(
            key="generate_mermaid",
            label="Generate Mermaid Dependency Graph",
            param_type=ParameterType.BOOL,
            default=True,
            description="Include a Mermaid dependency graph artifact in architecture audit evidence.",
        ),
    ],
    EngineeringLayer.FRONTEND: [
        ParameterSpec(
            key="frontend_url",
            label="Live Frontend URL",
            param_type=ParameterType.STRING,
            default="",
            description="Optional running frontend URL for Playwright E2E, console error, and responsive viewport tests.",
        ),
        ParameterSpec(
            key="run_playwright_e2e",
            label="Run Playwright Browser E2E",
            param_type=ParameterType.BOOL,
            default=False,
            description="Execute live Chromium E2E tests against frontend_url when Playwright is installed.",
        ),
        ParameterSpec(
            key="check_accessibility",
            label="Check HTML Accessibility & Forms",
            param_type=ParameterType.BOOL,
            default=True,
            description="Audit semantic landmarks, form labels, email validation, alt attributes, and viewport meta.",
        ),
        ParameterSpec(
            key="viewports",
            label="Responsive Viewports",
            param_type=ParameterType.LIST,
            default=["desktop", "mobile"],
            description="Screen viewport profiles tested during browser E2E checks.",
        ),
    ],
    EngineeringLayer.APIS_BACKEND: [
        ParameterSpec(
            key="api_url",
            label="Live API Base URL",
            param_type=ParameterType.STRING,
            default="",
            description="Optional live HTTP API base URL (e.g. http://127.0.0.1:8000) for dynamic endpoint probing.",
        ),
        ParameterSpec(
            key="asgi_app",
            label="ASGI App Target",
            param_type=ParameterType.STRING,
            default="",
            description="Optional Python ASGI target (e.g. app.main:app) probed in-process via HTTPX ASGITransport.",
        ),
        ParameterSpec(
            key="check_cors_wildcard",
            label="Flag Wildcard CORS + Credentials",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag permissive allow_origins=['*'] paired with allow_credentials=True.",
        ),
        ParameterSpec(
            key="request_timeout_sec",
            label="API Request Timeout",
            param_type=ParameterType.FLOAT,
            default=10.0,
            min_value=1.0,
            max_value=120.0,
            unit="s",
            description="Timeout in seconds for dynamic API contract and boundary probes.",
        ),
    ],
    EngineeringLayer.DATABASES_STORAGE: [
        ParameterSpec(
            key="check_migrations",
            label="Require Versioned Migrations",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag ORM models that have no Alembic/Django/Prisma/SQL migration scripts.",
        ),
        ParameterSpec(
            key="check_missing_indexes",
            label="Check Missing Indexes",
            param_type=ParameterType.BOOL,
            default=True,
            description="Inspect foreign keys and frequently queried columns for missing database indexes.",
        ),
        ParameterSpec(
            key="run_explain_benchmarks",
            label="Run EXPLAIN Query Benchmarks",
            param_type=ParameterType.BOOL,
            default=True,
            description="Create an isolated SQLite benchmark database and run EXPLAIN QUERY PLAN checks.",
        ),
        ParameterSpec(
            key="verify_backup_restore",
            label="Simulate Backup & Restore",
            param_type=ParameterType.BOOL,
            default=True,
            description="Execute an isolated backup/restore roundtrip integrity verification.",
        ),
        ParameterSpec(
            key="min_pool_size",
            label="Minimum DB Connection Pool Size",
            param_type=ParameterType.INT,
            default=5,
            min_value=1,
            max_value=200,
            unit="conns",
            description="Minimum expected connection pool size for concurrent service workloads.",
        ),
    ],
    EngineeringLayer.AUTH_PERMISSIONS: [
        ParameterSpec(
            key="allow_weak_hashes",
            label="Allow Legacy MD5/SHA1 Hashes",
            param_type=ParameterType.BOOL,
            default=False,
            description="When false (recommended), flags MD5/SHA1 usage in password contexts as CRITICAL.",
        ),
        ParameterSpec(
            key="require_jwt_signature_verify",
            label="Require JWT Signature Verification",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag jwt.decode(..., verify_signature=False) and test alg=none / tampered tokens.",
        ),
        ParameterSpec(
            key="require_admin_auth_guards",
            label="Require Admin Route Auth Guards",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag /admin/* routes missing authentication/RBAC dependencies.",
        ),
        ParameterSpec(
            key="test_rbac_idor",
            label="Run Dynamic RBAC & IDOR Probes",
            param_type=ParameterType.BOOL,
            default=True,
            description="Attempt unauthorized admin access and cross-user object reads against ASGI/live APIs.",
        ),
    ],
    EngineeringLayer.HOSTING_CLOUD: [
        ParameterSpec(
            key="disallow_root_container",
            label="Disallow Root Container User",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag Dockerfiles that do not switch to a non-root USER.",
        ),
        ParameterSpec(
            key="require_healthcheck",
            label="Require Container HEALTHCHECK",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag Dockerfiles lacking a HEALTHCHECK probe.",
        ),
        ParameterSpec(
            key="disallow_latest_tag",
            label="Disallow Unpinned :latest Images",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag FROM statements using :latest or unpinned base tags.",
        ),
        ParameterSpec(
            key="require_resource_limits",
            label="Require CPU/Memory Resource Limits",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag Compose/Kubernetes services without CPU and memory limits.",
        ),
        ParameterSpec(
            key="cloud_provider",
            label="Read-Only Cloud Provider",
            param_type=ParameterType.ENUM,
            default="none",
            choices=["none", "aws", "gcp", "azure", "file"],
            description="Authorized read-only cloud connector to verify remote cloud posture.",
        ),
    ],
    EngineeringLayer.CICD_VERSION_CONTROL: [
        ParameterSpec(
            key="require_tests_before_deploy",
            label="Require Tests Before Deploy",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag deployment workflows that ship without running an automated test gate.",
        ),
        ParameterSpec(
            key="require_lockfile",
            label="Require Dependency Lockfile",
            param_type=ParameterType.BOOL,
            default=True,
            description="Verify reproducible builds via uv.lock, poetry.lock, package-lock.json, or pnpm-lock.yaml.",
        ),
        ParameterSpec(
            key="scan_git_history_secrets",
            label="Audit Git History for Secret Files",
            param_type=ParameterType.BOOL,
            default=True,
            description="Inspect Git commit history for accidentally committed .env, .pem, or key files.",
        ),
        ParameterSpec(
            key="min_pr_approvals",
            label="Minimum Required PR Approvals",
            param_type=ParameterType.INT,
            default=1,
            min_value=0,
            max_value=10,
            unit="reviews",
            description="Minimum approving reviews checked when a read-only GitHub governance snapshot is supplied.",
        ),
    ],
    EngineeringLayer.SECURITY: [
        ParameterSpec(
            key="run_sast",
            label="Run AST Static Security Analysis",
            param_type=ParameterType.BOOL,
            default=True,
            description="Scan source AST for SQL injection, eval/exec, unsafe YAML/pickle, shell=True, and verify=False.",
        ),
        ParameterSpec(
            key="run_secret_scan",
            label="Scan Hardcoded Secrets & Entropy",
            param_type=ParameterType.BOOL,
            default=True,
            description="Detect API keys, tokens, hardcoded passwords, and high-entropy secret literals.",
        ),
        ParameterSpec(
            key="entropy_threshold",
            label="Shannon Entropy Threshold",
            param_type=ParameterType.FLOAT,
            default=4.2,
            min_value=3.0,
            max_value=6.0,
            unit="bits",
            description="Minimum Shannon entropy score for flagging suspicious unlabelled secret strings.",
        ),
        ParameterSpec(
            key="run_dependency_audit",
            label="Run Dependency CVE Audit",
            param_type=ParameterType.BOOL,
            default=True,
            description="Audit declared dependencies against known vulnerabilities and optional pip-audit/trivy.",
        ),
        ParameterSpec(
            key="run_dast",
            label="Run Dynamic Security Probes (DAST)",
            param_type=ParameterType.BOOL,
            default=True,
            description="Probe live/ASGI endpoints for missing security headers, reflected XSS, and SQLi errors.",
        ),
    ],
    EngineeringLayer.CACHING_CDN: [
        ParameterSpec(
            key="require_cache_ttl",
            label="Require Explicit Cache TTL",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag Redis/cache writes missing an expiration TTL (`ex`, `px`, `ttl`).",
        ),
        ParameterSpec(
            key="test_cross_user_isolation",
            label="Check Cross-User Cache Key Isolation",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag private user/account cache keys that omit a user/tenant identifier.",
        ),
        ParameterSpec(
            key="require_compression",
            label="Require HTTP Compression (gzip/brotli)",
            param_type=ParameterType.BOOL,
            default=True,
            description="Verify CDN/Nginx configs and HTTP responses enable gzip or brotli compression.",
        ),
        ParameterSpec(
            key="public_endpoint",
            label="Cache Probe Public Endpoint",
            param_type=ParameterType.STRING,
            default="/health",
            description="Endpoint path probed for Cache-Control, ETag, and compression headers.",
        ),
    ],
    EngineeringLayer.ERROR_TRACKING_LOGS: [
        ParameterSpec(
            key="detect_swallowed_exceptions",
            label="Flag Swallowed Exceptions",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag `except ...: pass` blocks that silently hide runtime failures without logging.",
        ),
        ParameterSpec(
            key="detect_pii_in_logs",
            label="Detect PII/Secrets in Logs",
            param_type=ParameterType.BOOL,
            default=True,
            description="Scan logging calls for passwords, bearer tokens, credit cards, or PII fields.",
        ),
        ParameterSpec(
            key="require_structured_logging",
            label="Require Structured JSON Logging",
            param_type=ParameterType.BOOL,
            default=True,
            description="Check for structured logging libraries (structlog, python-json-logger, JSON formatters).",
        ),
        ParameterSpec(
            key="require_request_correlation",
            label="Require Request / Trace IDs",
            param_type=ParameterType.BOOL,
            default=True,
            description="Verify X-Request-ID / trace correlation propagation across requests and error logs.",
        ),
    ],
    EngineeringLayer.MONITORING_ALERTS: [
        ParameterSpec(
            key="require_alert_rules",
            label="Require Alert Rules Alongside Metrics",
            param_type=ParameterType.BOOL,
            default=True,
            description="Flag Prometheus/monitoring configs that collect metrics without alert rules.",
        ),
        ParameterSpec(
            key="simulate_alert_rules",
            label="Simulate Alert Threshold Breaches",
            param_type=ParameterType.BOOL,
            default=True,
            description="Evaluate parsed PromQL alert rules against normal vs breach metrics to verify firing.",
        ),
        ParameterSpec(
            key="required_golden_signals",
            label="Minimum Golden Signals Covered",
            param_type=ParameterType.INT,
            default=3,
            min_value=1,
            max_value=4,
            unit="signals",
            description="Minimum golden signals (latency, traffic, errors, saturation) expected in alert coverage.",
        ),
        ParameterSpec(
            key="require_distributed_tracing",
            label="Require OpenTelemetry Tracing",
            param_type=ParameterType.BOOL,
            default=False,
            description="Flag services lacking OpenTelemetry distributed tracing instrumentation.",
        ),
    ],
    EngineeringLayer.TESTING: [
        ParameterSpec(
            key="min_coverage_pct",
            label="Minimum Code Coverage",
            param_type=ParameterType.FLOAT,
            default=60.0,
            min_value=0.0,
            max_value=100.0,
            unit="%",
            description="Minimum line coverage percentage required for the test suite check to pass.",
        ),
        ParameterSpec(
            key="flakiness_runs",
            label="Flakiness Repeat Runs",
            param_type=ParameterType.INT,
            default=1,
            min_value=1,
            max_value=10,
            unit="runs",
            description="Number of repeated test-suite executions to detect nondeterministic flaky tests.",
        ),
        ParameterSpec(
            key="run_test_suite",
            label="Execute Automated Test Suite",
            param_type=ParameterType.BOOL,
            default=True,
            description="Execute discovered pytest suites during Phase 3 functional verification.",
        ),
        ParameterSpec(
            key="timeout_seconds",
            label="Test Suite Timeout",
            param_type=ParameterType.INT,
            default=120,
            min_value=10,
            max_value=1800,
            unit="s",
            description="Maximum wall-clock time allowed for executing the project's test suite.",
        ),
    ],
    EngineeringLayer.SCALING: [
        ParameterSpec(
            key="base_concurrency",
            label="Base Load Concurrency",
            param_type=ParameterType.INT,
            default=4,
            min_value=1,
            max_value=128,
            unit="workers",
            description="Concurrent worker count for baseline/load stages (stress & spike scale up automatically).",
        ),
        ParameterSpec(
            key="requests_per_stage",
            label="Requests Per Workload Stage",
            param_type=ParameterType.INT,
            default=20,
            min_value=5,
            max_value=5000,
            unit="reqs",
            description="Number of HTTP requests dispatched per stage (baseline, load, stress, spike, soak).",
        ),
        ParameterSpec(
            key="max_p95_latency_ms",
            label="Max p95 Latency Threshold",
            param_type=ParameterType.FLOAT,
            default=500.0,
            min_value=10.0,
            max_value=30000.0,
            unit="ms",
            description="p95 latency ceiling above which a performance bottleneck finding is raised.",
        ),
        ParameterSpec(
            key="max_error_rate_pct",
            label="Max Error Rate Under Load",
            param_type=ParameterType.FLOAT,
            default=1.0,
            min_value=0.0,
            max_value=100.0,
            unit="%",
            description="Maximum tolerated 5xx/connection error percentage during load/stress stages.",
        ),
        ParameterSpec(
            key="max_memory_growth_kb",
            label="Max Soak Memory Growth",
            param_type=ParameterType.FLOAT,
            default=10240.0,
            min_value=64.0,
            max_value=1048576.0,
            unit="KB",
            description="Memory delta ceiling during soak testing before flagging potential memory leaks.",
        ),
    ],
}


def get_parameter_specs(layer: EngineeringLayer) -> list[ParameterSpec]:
    """Return the canonical parameter specifications for one engineering layer."""
    return list(LAYER_PARAMETER_CATALOG.get(layer, []))


def get_default_parameters(layer: EngineeringLayer) -> dict[str, Any]:
    """Return default parameter dictionary for one engineering layer."""
    return {spec.key: spec.default for spec in LAYER_PARAMETER_CATALOG.get(layer, [])}


def _coerce_value(spec: ParameterSpec, value: Any) -> Any:
    if spec.param_type == ParameterType.BOOL:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            low = value.strip().lower()
            if low in {"true", "1", "yes", "on"}:
                return True
            if low in {"false", "0", "no", "off"}:
                return False
        raise ValueError(f"Parameter '{spec.key}' expects a boolean, got {value!r}.")
    if spec.param_type == ParameterType.INT:
        coerced = int(value)
        if spec.min_value is not None and coerced < spec.min_value:
            raise ValueError(f"Parameter '{spec.key}' must be >= {spec.min_value}, got {coerced}.")
        if spec.max_value is not None and coerced > spec.max_value:
            raise ValueError(f"Parameter '{spec.key}' must be <= {spec.max_value}, got {coerced}.")
        return coerced
    if spec.param_type == ParameterType.FLOAT:
        coerced_f = float(value)
        if spec.min_value is not None and coerced_f < spec.min_value:
            raise ValueError(f"Parameter '{spec.key}' must be >= {spec.min_value}, got {coerced_f}.")
        if spec.max_value is not None and coerced_f > spec.max_value:
            raise ValueError(f"Parameter '{spec.key}' must be <= {spec.max_value}, got {coerced_f}.")
        return coerced_f
    if spec.param_type == ParameterType.ENUM:
        sval = str(value).strip()
        if spec.choices and sval not in spec.choices:
            raise ValueError(f"Parameter '{spec.key}' must be one of {spec.choices}, got {sval!r}.")
        return sval
    if spec.param_type == ParameterType.LIST:
        if isinstance(value, list):
            return [str(v).strip() for v in value if str(v).strip()]
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        raise ValueError(f"Parameter '{spec.key}' expects a list or comma-separated string.")
    return str(value)


def merge_layer_parameters(
    layer: EngineeringLayer,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge and validate user parameter overrides onto canonical layer defaults."""
    specs = {s.key: s for s in LAYER_PARAMETER_CATALOG.get(layer, [])}
    merged = {k: s.default for k, s in specs.items()}
    if not overrides:
        return merged
    for key, raw_val in overrides.items():
        if key not in specs:
            raise ValueError(
                f"Unknown parameter '{key}' for layer '{layer.value}'. "
                f"Valid keys: {', '.join(sorted(specs))}"
            )
        merged[key] = _coerce_value(specs[key], raw_val)
    return merged


def parse_param_overrides(raw_pairs: list[str]) -> dict[EngineeringLayer, dict[str, Any]]:
    """Parse CLI/config `layer.param=value` strings into validated per-layer overrides."""
    parsed: dict[EngineeringLayer, dict[str, Any]] = {}
    for item in raw_pairs:
        if "=" not in item or "." not in item.split("=", 1)[0]:
            raise ValueError(
                f"Invalid --param '{item}'. Expected format: '<layer>.<key>=<value>' "
                f"(e.g. 'testing.min_coverage_pct=80')."
            )
        lhs, raw_val = item.split("=", 1)
        layer_key, param_key = lhs.split(".", 1)
        try:
            layer = EngineeringLayer(layer_key.strip().lower())
        except ValueError as exc:
            valid = ", ".join(d.layer.value for d in LAYER_CATALOG)
            raise ValueError(f"Unknown layer '{layer_key}'. Valid layers: {valid}") from exc
        parsed.setdefault(layer, {})[param_key.strip()] = raw_val.strip()

    # Validate each layer's overrides immediately
    validated: dict[EngineeringLayer, dict[str, Any]] = {}
    for layer, overrides in parsed.items():
        merged = merge_layer_parameters(layer, overrides)
        validated[layer] = {k: merged[k] for k in overrides}
    return validated


def export_parameter_catalog() -> list[dict[str, Any]]:
    """Serialize all 14 layers and their parameter schemas for Web API, MCP, and IDE Extension UIs."""
    return [
        {
            "order": defn.order,
            "layer": defn.layer.value,
            "display_name": defn.display_name,
            "agent": defn.agent.value,
            "evaluates": defn.evaluates,
            "parameters": [spec.model_dump(mode="json") for spec in get_parameter_specs(defn.layer)],
        }
        for defn in LAYER_CATALOG
    ]
