"""Tests for Phase 3 Functional Testing Engine (unit/integration/coverage, flakiness, regression, API, Frontend)."""

from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus, ReadinessVerdict
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.testing.api_engine import ApiTestingEngine, validate_json_against_schema
from ontrack.testing.frontend_engine import FrontendTestingEngine
from ontrack.testing.models import (
    CoverageReport,
    TestCaseOutcome,
    TestCaseResult,
    TestSuiteRun,
)
from ontrack.testing.runner import (
    FunctionalTestRunner,
    compare_regression,
    parse_cobertura_xml,
)

BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_functional_runner_measures_categories_and_coverage(tmp_path: Path) -> None:
    proj = tmp_path / "calc_app"
    (proj / "src" / "calc").mkdir(parents=True)
    (proj / "tests").mkdir(parents=True)
    (proj / "src" / "calc" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "src" / "calc" / "math_ops.py").write_text(
        "def add(a: int, b: int) -> int:\n"
        "    return a + b\n\n"
        "def unused_branch(x: int) -> int:\n"
        "    y = x * 2\n"
        "    return y + 1\n",
        encoding="utf-8",
    )
    (proj / "tests" / "test_unit_math.py").write_text(
        "from calc.math_ops import add\n\n"
        "def test_add():\n"
        "    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    (proj / "tests" / "test_integration_workflow.py").write_text(
        "from calc.math_ops import add\n\n"
        "def test_integration_chain():\n"
        "    assert add(add(1, 2), 3) == 6\n",
        encoding="utf-8",
    )

    runner = FunctionalTestRunner()
    suite = runner.run_suite(proj, measure_coverage=True)

    assert suite.exit_code == 0
    assert suite.total_tests == 2
    assert suite.passed == 2
    assert suite.failed == 0
    assert suite.category_counts.get("unit", 0) == 1
    assert suite.category_counts.get("integration", 0) == 1
    assert suite.coverage is not None
    assert suite.coverage.measured is True
    assert suite.coverage.total_statements > 0
    assert 0.0 < suite.coverage.line_coverage_pct < 100.0


def test_parse_cobertura_xml(tmp_path: Path) -> None:
    xml_file = tmp_path / "coverage.xml"
    xml_file.write_text(
        """<?xml version="1.0" ?>
        <coverage lines-valid="4" lines-covered="3" line-rate="0.75" branch-rate="0.5">
          <packages><package name="app"><classes>
            <class filename="app/service.py">
              <lines>
                <line number="1" hits="1"/>
                <line number="2" hits="1"/>
                <line number="3" hits="1"/>
                <line number="4" hits="0"/>
              </lines>
            </class>
          </classes></package></packages>
        </coverage>
        """,
        encoding="utf-8",
    )
    cov = parse_cobertura_xml(xml_file)
    assert cov is not None
    assert cov.line_coverage_pct == 75.0
    assert cov.branch_coverage_pct == 50.0
    assert len(cov.files) == 1
    assert cov.files[0].file_path == "app/service.py"


def test_flaky_test_detection_catches_nondeterministic_test(tmp_path: Path) -> None:
    proj = tmp_path / "flaky_proj"
    (proj / "tests").mkdir(parents=True)
    counter_file = proj / "state.txt"
    (proj / "tests" / "test_flaky.py").write_text(
        f"from pathlib import Path\n\n"
        f"def test_intermittent():\n"
        f"    p = Path({str(counter_file)!r})\n"
        f"    n = int(p.read_text()) if p.exists() else 0\n"
        f"    p.write_text(str(n + 1))\n"
        f"    assert n % 2 == 0\n\n"
        f"def test_stable():\n"
        f"    assert True\n",
        encoding="utf-8",
    )

    runner = FunctionalTestRunner()
    suite = runner.run_suite(proj, measure_coverage=False, flakiness_runs=3)

    assert suite.flakiness is not None
    assert suite.flakiness.runs_executed == 3
    assert suite.flakiness.has_flaky_tests is True
    assert len(suite.flakiness.flaky_tests) == 1
    assert "test_intermittent" in suite.flakiness.flaky_tests[0].node_id
    assert suite.flakiness.flaky_tests[0].pass_count == 2
    assert suite.flakiness.flaky_tests[0].fail_count == 1


def test_regression_comparator_identifies_new_failures_and_coverage_drop() -> None:
    baseline = TestSuiteRun(
        project_name="demo",
        cases=[
            TestCaseResult(node_id="tests/test_a.py::test_one", name="test_one", outcome=TestCaseOutcome.PASSED),
            TestCaseResult(node_id="tests/test_a.py::test_two", name="test_two", outcome=TestCaseOutcome.FAILED),
        ],
        coverage=CoverageReport(tool="stdlib.trace", line_coverage_pct=85.0),
    )
    current = TestSuiteRun(
        project_name="demo",
        cases=[
            TestCaseResult(node_id="tests/test_a.py::test_one", name="test_one", outcome=TestCaseOutcome.FAILED),
            TestCaseResult(node_id="tests/test_a.py::test_two", name="test_two", outcome=TestCaseOutcome.PASSED),
            TestCaseResult(node_id="tests/test_a.py::test_three", name="test_three", outcome=TestCaseOutcome.PASSED),
        ],
        coverage=CoverageReport(tool="stdlib.trace", line_coverage_pct=70.0),
    )

    diff = compare_regression(baseline, current)
    assert diff.has_regressions is True
    assert diff.newly_failing_tests == ["tests/test_a.py::test_one"]
    assert diff.newly_passing_tests == ["tests/test_a.py::test_two"]
    assert diff.added_tests == ["tests/test_a.py::test_three"]
    assert diff.coverage_delta_pct == -15.0


def test_api_engine_detects_unauthenticated_admin_on_vulnerable_shop() -> None:
    engine = ApiTestingEngine()
    summary = engine.test_project_asgi(BENCHMARK_DIR)

    assert summary.runtime_executed is True
    assert len(summary.endpoints_discovered) >= 3
    assert summary.unauthorized_exposure_count >= 1
    assert any(
        (not r.passed) and r.case.kind == "unauthorized_access" and "/admin/users" in r.case.path
        for r in summary.results
    )


class _SampleItemIn(BaseModel):
    name: str
    price: float


class _SampleHealthOut(BaseModel):
    status: str


def test_api_engine_passes_well_designed_fastapi_and_validates_schemas() -> None:
    api = FastAPI()

    def require_auth() -> None:
        raise HTTPException(status_code=401, detail="Unauthorized")

    @api.get("/health", response_model=_SampleHealthOut)
    def health() -> _SampleHealthOut:
        return _SampleHealthOut(status="ok")

    @api.post("/items")
    def create_item(item: _SampleItemIn) -> dict:
        return {"created": item.name}

    @api.get("/admin/metrics", dependencies=[Depends(require_auth)])
    def admin_metrics() -> dict:
        return {"cpu": 10}

    summary = ApiTestingEngine().test_asgi_app(api)
    assert summary.runtime_executed is True
    assert summary.failed_count == 0
    assert summary.passed_count >= 3

    # Verify JSON Schema validator flags bad types & missing required fields
    errs = validate_json_against_schema(
        {"status": 123},
        {"type": "object", "required": ["status", "version"], "properties": {"status": {"type": "string"}}},
        {},
    )
    assert any("version" in e for e in errs)
    assert any("expected string" in e for e in errs)


def test_frontend_engine_detects_registration_form_and_a11y_defects(tmp_path: Path) -> None:
    fe = tmp_path / "web_app"
    fe.mkdir()
    (fe / "index.html").write_text(
        """<html>
        <body>
          <form novalidate>
            <input name="email" type="text" placeholder="Email" />
            <button type="submit">Register</button>
          </form>
          <img src="banner.png" />
          <a href="">Broken link</a>
        </body>
        </html>""",
        encoding="utf-8",
    )

    summary = FrontendTestingEngine().audit_frontend(fe)
    rule_ids = {i.rule_id for i in summary.issues}

    assert summary.files_scanned == 1
    assert summary.runtime_executed is False
    assert {"FE-001", "FE-002", "FE-003", "FE-004", "FE-005"}.issubset(rule_ids)


def test_orchestrator_functional_mode_upgrades_api_and_testing_to_pass(tmp_path: Path) -> None:
    proj = tmp_path / "clean_api"
    (proj / "app").mkdir(parents=True)
    (proj / "tests").mkdir(parents=True)
    (proj / "README.md").write_text("# Clean API\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("fastapi>=0.110\n", encoding="utf-8")
    (proj / "app" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "app" / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "from pydantic import BaseModel\n\n"
        "app = FastAPI()\n\n"
        "class PingOut(BaseModel):\n"
        "    ok: bool\n\n"
        "@app.get('/ping', response_model=PingOut)\n"
        "def ping() -> PingOut:\n"
        "    return PingOut(ok=True)\n",
        encoding="utf-8",
    )
    (proj / "tests" / "test_ping.py").write_text(
        "from fastapi.testclient import TestClient\n"
        "from app.main import app\n\n"
        "def test_ping():\n"
        "    r = TestClient(app).get('/ping')\n"
        "    assert r.status_code == 200\n"
        "    assert r.json() == {'ok': True}\n",
        encoding="utf-8",
    )

    report = AuditOrchestrator(enable_functional=True, min_coverage_pct=50.0).audit_workspace_path(proj)
    by_layer = {la.layer: la for la in report.layer_assessments}

    assert by_layer[EngineeringLayer.APIS_BACKEND].status == LayerStatus.PASS
    assert by_layer[EngineeringLayer.TESTING].status == LayerStatus.PASS
    assert report.release_decision.verdict != ReadinessVerdict.BLOCKED
