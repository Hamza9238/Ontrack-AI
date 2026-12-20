"""Phase 3 Functional Testing Engine: unit/integration/coverage/flakiness/regression, API testing, and Frontend E2E."""

from ontrack.testing.api_engine import ApiTestingEngine
from ontrack.testing.frontend_engine import FrontendTestingEngine
from ontrack.testing.models import (
    ApiAuditSummary,
    ApiEndpointSpec,
    ApiTestCase,
    ApiTestResult,
    CoverageFileStat,
    CoverageReport,
    FlakyTestReport,
    FrontendAuditSummary,
    FrontendCheckIssue,
    FrontendViewportResult,
    RegressionDiff,
    TestCaseOutcome,
    TestCaseResult,
    TestCategory,
    TestSuiteRun,
)
from ontrack.testing.runner import (
    FunctionalTestRunner,
    compare_regression,
    parse_cobertura_xml,
    parse_junit_xml,
)

__all__ = [
    "ApiAuditSummary",
    "ApiEndpointSpec",
    "ApiTestCase",
    "ApiTestResult",
    "ApiTestingEngine",
    "CoverageFileStat",
    "CoverageReport",
    "FlakyTestReport",
    "FrontendAuditSummary",
    "FrontendCheckIssue",
    "FrontendTestingEngine",
    "FrontendViewportResult",
    "FunctionalTestRunner",
    "RegressionDiff",
    "TestCaseOutcome",
    "TestCaseResult",
    "TestCategory",
    "TestSuiteRun",
    "compare_regression",
    "parse_cobertura_xml",
    "parse_junit_xml",
]
