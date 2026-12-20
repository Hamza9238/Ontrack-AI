"""Phase 3 Functional Testing LayerCheck implementations for Layers 3, 4, and 13."""

from __future__ import annotations

from pathlib import Path

from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import (
    AffectedLocation,
    EvidenceRecord,
    Finding,
    Severity,
)
from ontrack.orchestrator.checks.base import CheckContext, CheckResult
from ontrack.testing.api_engine import ApiTestingEngine
from ontrack.testing.frontend_engine import FrontendTestingEngine
from ontrack.testing.runner import FunctionalTestRunner

_SEV_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class FrontendStaticCheck:
    """Layer 3 (Static Analysis): HTML/JSX/TSX form validation, broken asset, and accessibility checks."""

    check_id = "frontend.static_ui_audit"
    name = "Frontend Static Form Validation & Accessibility Audit"
    layer = EngineeringLayer.FRONTEND
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_frontend

    def run(self, ctx: CheckContext) -> CheckResult:
        engine = FrontendTestingEngine()
        files_scanned, issues = engine.scan_static_frontend(ctx.root_path)
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.frontend_static",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=f"Scanned {files_scanned} frontend template/component file(s); found {len(issues)} issue(s).",
            raw_output="\n".join(
                f"[{i.rule_id}] {i.file_or_url}:{i.line or 1} - {i.title}"
                for i in issues
            )
            or "No static frontend issues detected.",
            structured_data={
                "files_scanned": files_scanned,
                "issue_count": len(issues),
                "issues": [i.model_dump() for i in issues],
            },
        )

        findings: list[Finding] = []
        for iss in issues:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id=iss.rule_id,
                    layer=self.layer,
                    title=iss.title,
                    severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                    description=iss.detail,
                    evidence_ids=[ev_id],
                    affected_locations=[
                        AffectedLocation(file_path=iss.file_or_url, line_start=iss.line)
                    ],
                    reproduction_steps=[
                        f"Inspect {iss.file_or_url}" + (f" at line {iss.line}." if iss.line else ".")
                    ],
                    recommendation=(
                        "Add proper input validation/error feedback, accessible labels and alt text, "
                        "and verify in an automated Playwright browser test."
                    ),
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class FrontendE2ECheck:
    """Layer 3 (Automated Runtime Test): Multi-viewport Playwright browser E2E check."""

    check_id = "frontend.playwright_e2e"
    name = "Frontend Playwright Multi-Viewport E2E Check"
    layer = EngineeringLayer.FRONTEND
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(self, target_url: str | None = None) -> None:
        self._target_url = target_url

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_frontend

    def run(self, ctx: CheckContext) -> CheckResult:
        engine = FrontendTestingEngine()
        if not self._target_url:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason="No --frontend-url provided for Playwright E2E browser testing.",
            )

        shots_dir: Path | None = None
        if ctx.artifact_store is not None:
            step_dir, _ = ctx.artifact_store.prepare_step_dirs(ctx.run_id, "frontend_e2e")
            shots_dir = step_dir / "screenshots"

        viewports, issues, skip_reason = engine.run_playwright_e2e(
            self._target_url, screenshots_dir=shots_dir
        )
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.playwright_e2e",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Playwright E2E tested {len(viewports)} viewport(s) at {self._target_url}; "
                f"found {len(issues)} runtime issue(s)."
                if skip_reason is None
                else f"Playwright E2E skipped: {skip_reason}"
            ),
            raw_output=skip_reason
            or "\n".join(
                f"{vp.viewport_name} ({vp.width}x{vp.height}): status={vp.http_status}, "
                f"load={vp.load_time_ms}ms, console_errors={len(vp.console_errors)}, "
                f"broken_images={len(vp.broken_images)}, overflow={vp.horizontal_overflow}"
                for vp in viewports
            ),
            structured_data={
                "target_url": self._target_url,
                "viewports": [v.model_dump() for v in viewports],
                "skip_reason": skip_reason,
            },
            artifact_path=str(shots_dir) if shots_dir else None,
        )

        if skip_reason is not None:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=skip_reason,
                evidence=[evidence],
            )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                description=iss.detail,
                evidence_ids=[ev_id],
                affected_locations=[AffectedLocation(endpoint=iss.file_or_url)],
                reproduction_steps=[f"Open {self._target_url} in headless Chromium across desktop & mobile viewports."],
                recommendation="Resolve console/runtime errors, broken assets, or layout overflows and re-run E2E checks.",
            )
            for iss in issues
        ]

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class ApiFunctionalCheck:
    """Layer 4 (Automated Runtime Test): OpenAPI discovery + contract, boundary, and authz testing."""

    check_id = "backend.api_functional_tests"
    name = "Automated API Contract, Boundary & AuthZ Test Suite"
    layer = EngineeringLayer.APIS_BACKEND
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(
        self,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
    ) -> None:
        self._api_url = api_url
        self._asgi_app = asgi_app

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_backend_api

    def run(self, ctx: CheckContext) -> CheckResult:
        engine = ApiTestingEngine()
        if self._api_url:
            summary = engine.test_live_url(self._api_url)
        else:
            summary = engine.test_project_asgi(ctx.root_path, asgi_target=self._asgi_app)

        ev_id = ctx.next_evidence_id()
        raw_lines = [
            f"Target: {summary.target} (openapi={summary.openapi_source or 'none'})",
            f"Endpoints discovered: {len(summary.endpoints_discovered)}",
            f"Cases executed: {len(summary.results)} (passed={summary.passed_count}, failed={summary.failed_count})",
        ]
        if summary.skip_reason:
            raw_lines.append(f"Skip reason: {summary.skip_reason}")
        for r in summary.results:
            mark = "PASS" if r.passed else "FAIL"
            raw_lines.append(
                f"  [{mark}] {r.case.case_id} ({r.case.kind}) {r.case.method} {r.case.resolved_path} "
                f"-> HTTP {r.actual_status_code} ({r.duration_ms}ms) {r.failure_reason}"
            )

        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.api_testing_engine",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Executed {len(summary.results)} generated API test(s) across "
                f"{len(summary.endpoints_discovered)} endpoint(s): {summary.passed_count} passed, {summary.failed_count} failed."
                if summary.runtime_executed
                else f"API runtime testing skipped: {summary.skip_reason}"
            ),
            raw_output="\n".join(raw_lines),
            structured_data=summary.model_dump(mode="json"),
        )

        if not summary.runtime_executed:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=summary.skip_reason or "API runtime target unavailable.",
                evidence=[evidence],
            )

        findings: list[Finding] = []
        for res in summary.results:
            if res.passed:
                continue
            if res.case.kind == "unauthorized_access" and (res.actual_status_code or 500) < 400:
                findings.append(
                    Finding(
                        finding_id=ctx.next_finding_id(),
                        rule_id="API-002",
                        layer=self.layer,
                        title=f"Protected endpoint {res.case.method} {res.case.path} accessible without authentication",
                        severity=Severity.CRITICAL,
                        description=res.failure_reason,
                        evidence_ids=[ev_id],
                        affected_locations=[AffectedLocation(endpoint=f"{res.case.method} {res.case.path}")],
                        reproduction_steps=[
                            f"Send an unauthenticated {res.case.method} request to {res.case.resolved_path}.",
                            f"Observe HTTP {res.actual_status_code} response instead of 401/403.",
                        ],
                        recommendation="Enforce authentication and role/object-level authorization before returning data.",
                    )
                )
            elif (res.actual_status_code or 0) >= 500:
                findings.append(
                    Finding(
                        finding_id=ctx.next_finding_id(),
                        rule_id="API-003",
                        layer=self.layer,
                        title=f"Unhandled HTTP {res.actual_status_code} on {res.case.method} {res.case.path} ({res.case.kind})",
                        severity=Severity.HIGH,
                        description=res.failure_reason,
                        evidence_ids=[ev_id],
                        affected_locations=[AffectedLocation(endpoint=f"{res.case.method} {res.case.path}")],
                        reproduction_steps=[
                            f"Send {res.case.method} {res.case.resolved_path} (case {res.case.case_id}: {res.case.kind})."
                        ],
                        recommendation="Validate inputs gracefully and return structured 4xx errors instead of unhandled 5xx crashes.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        finding_id=ctx.next_finding_id(),
                        rule_id="API-004",
                        layer=self.layer,
                        title=f"API contract/validation failure on {res.case.method} {res.case.path}",
                        severity=Severity.MEDIUM,
                        description=res.failure_reason,
                        evidence_ids=[ev_id],
                        affected_locations=[AffectedLocation(endpoint=f"{res.case.method} {res.case.path}")],
                        reproduction_steps=[
                            f"Execute {res.case.method} {res.case.resolved_path} ({res.case.kind})."
                        ],
                        recommendation="Ensure request validation rejects malformed payloads with 400/422 and responses match OpenAPI schemas.",
                    )
                )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class TestExecutionAndCoverageCheck:
    """Layer 13 (Automated Runtime Test): Execute pytest, measure coverage, and detect flaky tests."""

    __test__ = False

    check_id = "testing.functional_suite_and_coverage"
    name = "Automated Test Suite Execution, Coverage & Flakiness Check"
    layer = EngineeringLayer.TESTING
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(
        self,
        *,
        measure_coverage: bool = True,
        flakiness_runs: int = 1,
        min_coverage_pct: float = 60.0,
        timeout_seconds: int = 120,
    ) -> None:
        self._measure_coverage = measure_coverage
        self._flakiness_runs = max(1, flakiness_runs)
        self._min_coverage_pct = min_coverage_pct
        self._timeout_seconds = timeout_seconds

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(f.lower().endswith(".py") for f in profile.test_files)

    def run(self, ctx: CheckContext) -> CheckResult:
        runner = FunctionalTestRunner()
        suite = runner.run_suite(
            ctx.root_path,
            measure_coverage=self._measure_coverage,
            flakiness_runs=self._flakiness_runs,
            timeout_seconds=self._timeout_seconds,
        )

        ev_id = ctx.next_evidence_id()
        cov_str = (
            f", line_coverage={suite.coverage.line_coverage_pct:.1f}% ({suite.coverage.tool})"
            if suite.coverage and suite.coverage.measured
            else ""
        )
        flaky_str = (
            f", flaky_tests={len(suite.flakiness.flaky_tests)}/{suite.flakiness.runs_executed} runs"
            if suite.flakiness
            else ""
        )
        summary = (
            f"Executed {suite.total_tests} test(s) in {suite.duration_seconds:.2f}s: "
            f"{suite.passed} passed, {suite.failed} failed, {suite.errors} errors, {suite.skipped} skipped"
            f"{cov_str}{flaky_str}."
        )
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.functional_test_runner",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=summary,
            raw_output=(suite.stdout + "\n" + suite.stderr).strip()[:6000],
            structured_data=suite.model_dump(mode="json", exclude={"stdout", "stderr"}),
        )

        findings: list[Finding] = []
        if suite.exit_code != 0 or suite.failed > 0 or suite.errors > 0:
            failed_ids = [
                c.node_id for c in suite.cases if c.outcome.value in {"failed", "error"}
            ]
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="TEST-002",
                    layer=self.layer,
                    title=f"Automated test suite failed ({suite.failed} failed, {suite.errors} errors)",
                    severity=Severity.HIGH,
                    description=(
                        f"pytest exited with code {suite.exit_code}. Failing tests: "
                        + (", ".join(failed_ids[:10]) if failed_ids else "see test output")
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=["Run `python -m pytest -v` from the project root."],
                    recommendation="Investigate and resolve all failing tests before release.",
                )
            )

        if suite.flakiness and suite.flakiness.has_flaky_tests:
            flaky_names = [ft.node_id for ft in suite.flakiness.flaky_tests]
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="TEST-004",
                    layer=self.layer,
                    title=f"{len(flaky_names)} flaky (non-deterministic) test(s) detected",
                    severity=Severity.MEDIUM,
                    description=(
                        f"Repeated execution ({suite.flakiness.runs_executed} runs) detected intermittent "
                        f"pass/fail behavior in: {', '.join(flaky_names[:10])}."
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=[
                        f"Run `ontrack test suite <project> --flakiness-runs {suite.flakiness.runs_executed}`."
                    ],
                    recommendation="Eliminate shared mutable state, timing races, randomness, or external dependencies in flaky tests.",
                )
            )

        if (
            suite.coverage
            and suite.coverage.measured
            and suite.coverage.total_statements > 0
            and suite.coverage.line_coverage_pct < self._min_coverage_pct
        ):
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="TEST-005",
                    layer=self.layer,
                    title=f"Line code coverage ({suite.coverage.line_coverage_pct:.1f}%) below {self._min_coverage_pct:.0f}% threshold",
                    severity=Severity.MEDIUM,
                    description=(
                        f"Only {suite.coverage.covered_statements}/{suite.coverage.total_statements} "
                        f"executable statements ({suite.coverage.line_coverage_pct:.1f}%) were exercised "
                        f"during test execution ({suite.coverage.tool})."
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=["Run `ontrack test suite <project> --coverage`."],
                    recommendation="Add unit and integration tests covering uncovered business logic and error paths.",
                )
            )

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


def get_functional_checks(
    *,
    api_url: str | None = None,
    asgi_app: str | None = None,
    frontend_url: str | None = None,
    flakiness_runs: int = 1,
    min_coverage_pct: float = 60.0,
) -> list:
    """Return the Phase 3 functional testing checks across Layers 3, 4, and 13."""
    return [
        FrontendStaticCheck(),
        FrontendE2ECheck(target_url=frontend_url),
        ApiFunctionalCheck(api_url=api_url, asgi_app=asgi_app),
        TestExecutionAndCoverageCheck(
            flakiness_runs=flakiness_runs,
            min_coverage_pct=min_coverage_pct,
        ),
    ]
