"""Pydantic domain models for Phase 3 Functional Testing."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class TestCategory(str, Enum):
    """Test pyramid classification."""

    __test__ = False

    UNIT = "unit"
    INTEGRATION = "integration"
    API = "api"
    E2E = "e2e"
    UNKNOWN = "unknown"


class TestCaseOutcome(str, Enum):
    """Result of an individual test case."""

    __test__ = False

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"


class TestCaseResult(BaseModel):
    """Normalized test case result parsed from JUnit XML or test runner."""

    __test__ = False

    node_id: str
    name: str
    classname: str = ""
    category: TestCategory = TestCategory.UNIT
    outcome: TestCaseOutcome
    duration_seconds: float = 0.0
    message: str = ""


class CoverageFileStat(BaseModel):
    """Per-file line coverage metrics."""

    file_path: str
    statements: int = 0
    covered: int = 0
    line_rate: float = Field(ge=0.0, le=100.0, default=0.0)


class CoverageReport(BaseModel):
    """Aggregated code coverage metrics parsed from Cobertura XML or stdlib trace."""

    tool: str
    measured: bool = True
    total_statements: int = 0
    covered_statements: int = 0
    line_coverage_pct: float = Field(ge=0.0, le=100.0, default=0.0)
    branch_coverage_pct: float | None = None
    files: list[CoverageFileStat] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class FlakyTestEntry(BaseModel):
    """A test whose outcome varied across repeated runs."""

    node_id: str
    outcomes: list[TestCaseOutcome]
    pass_count: int
    fail_count: int


class FlakyTestReport(BaseModel):
    """Flakiness analysis over N repeated suite executions."""

    runs_executed: int
    flaky_tests: list[FlakyTestEntry] = Field(default_factory=list)
    consistently_failing: list[str] = Field(default_factory=list)

    @property
    def has_flaky_tests(self) -> bool:
        return bool(self.flaky_tests)


class TestSuiteRun(BaseModel):
    """Complete functional test execution summary for a repository."""

    __test__ = False

    project_name: str
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    command: list[str] = Field(default_factory=list)
    exit_code: int = 0
    duration_seconds: float = 0.0
    total_tests: int = 0
    passed: int = 0
    failed: int = 0
    errors: int = 0
    skipped: int = 0
    category_counts: dict[str, int] = Field(default_factory=dict)
    cases: list[TestCaseResult] = Field(default_factory=list)
    coverage: CoverageReport | None = None
    flakiness: FlakyTestReport | None = None
    stdout: str = ""
    stderr: str = ""


class RegressionDiff(BaseModel):
    """Comparison between a baseline test run and the current test run."""

    baseline_timestamp: datetime | None = None
    current_timestamp: datetime | None = None
    newly_failing_tests: list[str] = Field(default_factory=list)
    newly_passing_tests: list[str] = Field(default_factory=list)
    still_failing_tests: list[str] = Field(default_factory=list)
    added_tests: list[str] = Field(default_factory=list)
    removed_tests: list[str] = Field(default_factory=list)
    coverage_delta_pct: float | None = None
    has_regressions: bool = False
    summary: str = ""


# --- Layer 4: API Testing Models ---


class ApiEndpointSpec(BaseModel):
    """Discovered API endpoint from OpenAPI spec or route introspection."""

    method: str
    path: str
    operation_id: str = ""
    summary: str = ""
    requires_auth: bool = False
    path_params: list[str] = Field(default_factory=list)
    query_params: list[str] = Field(default_factory=list)
    request_schema: dict[str, Any] = Field(default_factory=dict)
    response_schemas: dict[str, dict[str, Any]] = Field(default_factory=dict)


class ApiTestCase(BaseModel):
    """Auto-generated functional/contract/boundary/authz API test case."""

    case_id: str
    kind: str  # happy_path, invalid_payload, boundary_probe, unauthorized_access, method_not_allowed
    method: str
    path: str
    resolved_path: str
    expected_status_codes: list[int] = Field(default_factory=list)
    payload: Any = None
    headers: dict[str, str] = Field(default_factory=dict)
    query_params: dict[str, str] = Field(default_factory=dict)
    description: str = ""


class ApiTestResult(BaseModel):
    """Execution result for a single API test case."""

    case: ApiTestCase
    passed: bool
    actual_status_code: int | None = None
    duration_ms: float = 0.0
    schema_errors: list[str] = Field(default_factory=list)
    failure_reason: str = ""
    response_preview: str = ""


class ApiAuditSummary(BaseModel):
    """Summary of automated API discovery & testing (Layer 4)."""

    target: str
    openapi_source: str = ""
    endpoints_discovered: list[ApiEndpointSpec] = Field(default_factory=list)
    results: list[ApiTestResult] = Field(default_factory=list)
    passed_count: int = 0
    failed_count: int = 0
    server_error_count: int = 0
    unauthorized_exposure_count: int = 0
    schema_violation_count: int = 0
    runtime_executed: bool = False
    skip_reason: str | None = None


# --- Layer 3: Frontend E2E & Accessibility Models ---


class FrontendCheckIssue(BaseModel):
    """UI, form validation, broken asset, console error, or accessibility defect."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # form_validation, accessibility, console_error, broken_asset, responsive, routing
    title: str
    detail: str
    file_or_url: str
    line: int | None = None


class FrontendViewportResult(BaseModel):
    """Browser E2E probe result at a specific viewport size."""

    viewport_name: str
    width: int
    height: int
    url: str
    http_status: int | None = None
    load_time_ms: float = 0.0
    title: str = ""
    console_errors: list[str] = Field(default_factory=list)
    page_errors: list[str] = Field(default_factory=list)
    broken_images: list[str] = Field(default_factory=list)
    horizontal_overflow: bool = False
    screenshot_path: str | None = None


class FrontendAuditSummary(BaseModel):
    """Summary of Frontend static + Playwright browser E2E checks (Layer 3)."""

    files_scanned: int = 0
    runtime_executed: bool = False
    playwright_available: bool = False
    target_url: str | None = None
    skip_reason: str | None = None
    viewports: list[FrontendViewportResult] = Field(default_factory=list)
    issues: list[FrontendCheckIssue] = Field(default_factory=list)
