"""Phase 3 Functional Testing Engine: unit/integration/coverage/flakiness/regression, API testing, and Frontend E2E."""

from ontrack.testing.api_engine import ApiTestingEngine
from ontrack.testing.checks import (
    ApiFunctionalCheck,
    FrontendE2ECheck,
    FrontendStaticCheck,
    TestExecutionAndCoverageCheck,
    get_functional_checks,
)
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
    "ApiFunctionalCheck",
    "ApiTestCase",
    "ApiTestResult",
    "ApiTestingEngine",
    "CoverageFileStat",
    "CoverageReport",
    "FlakyTestReport",
    "FrontendAuditSummary",
    "FrontendCheckIssue",
    "FrontendE2ECheck",
    "FrontendStaticCheck",
    "FrontendTestingEngine",
    "FrontendViewportResult",
    "FunctionalTestRunner",
    "RegressionDiff",
    "TestCaseOutcome",
    "TestCaseResult",
    "TestCategory",
    "TestExecutionAndCoverageCheck",
    "TestSuiteRun",
    "compare_regression",
    "get_functional_checks",
    "parse_cobertura_xml",
    "parse_junit_xml",
]
