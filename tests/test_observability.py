"""Tests for Phase 8 Observability Engine (Error Tracking/Logs, Metrics, Alert Simulation, Delivery, Tracing)."""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse

from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus
from ontrack.observability.logs import LogObservabilityAnalyzer, RuntimeLogVerifier
from ontrack.observability.models import AlertDeliverySnapshot, AlertRuleSpec
from ontrack.observability.monitoring import (
    MonitoringAlertsAnalyzer,
    parse_prometheus_metrics_text,
    simulate_alert_rule,
)
from ontrack.orchestrator.engine import AuditOrchestrator

BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_log_static_analyzer_catches_pii_print_unlogged_except_structured_and_correlation(tmp_path: Path) -> None:
    proj = tmp_path / "bad_logs"
    proj.mkdir()
    (proj / "main.py").write_text(
        "import logging\n"
        "from fastapi import FastAPI\n"
        "logger = logging.getLogger(__name__)\n"
        "app = FastAPI()\n\n"
        "@app.post('/login')\n"
        "def login(user_password: str):\n"
        "    print('attempting login')\n"
        "    logger.info(f'Login attempt with {user_password}')\n"
        "    try:\n"
        "        return {'ok': True}\n"
        "    except Exception:\n"
        "        return {'error': 'internal'}\n",
        encoding="utf-8",
    )

    res = LogObservabilityAnalyzer().analyze_static(proj)
    rules = {i.rule_id for i in res.issues}
    assert {"OBS-002", "OBS-003", "OBS-004", "OBS-005", "OBS-006"}.issubset(rules)


def test_runtime_log_verifier_catches_stack_leak_unlogged_500_and_secret_log_and_passes_clean() -> None:
    bad_app = FastAPI()
    test_logger = logging.getLogger("ontrack.test.bad_app")

    @bad_app.get("/health")
    def health() -> dict:
        test_logger.info("auth header password=my_leaked_secret_val")
        return {"ok": True}

    @bad_app.get("/fail")
    def fail() -> PlainTextResponse:
        # Returns 500 with raw traceback text and logs nothing server-side
        return PlainTextResponse(
            "Traceback (most recent call last):\n  File 'app.py', line 1\nRuntimeError: boom",
            status_code=500,
        )

    bad_res = RuntimeLogVerifier().probe_asgi_app(bad_app, error_endpoint="/fail")
    bad_rules = {i.rule_id for i in bad_res.issues}
    assert bad_res.executed is True
    assert bad_res.client_stack_trace_leaked is True
    assert bad_res.error_logged_with_context is False
    assert {"OBS-002", "OBS-007", "OBS-008"}.issubset(bad_rules)

    # Clean app: echoes X-Request-ID, logs exception server-side, hides traceback from client
    good_app = FastAPI()
    good_logger = logging.getLogger("ontrack.test.good_app")

    @good_app.middleware("http")
    async def corr_mw(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID", "generated")
        resp = await call_next(request)
        resp.headers["X-Request-ID"] = req_id
        return resp

    @good_app.get("/health")
    def ok_health() -> dict:
        return {"status": "ok"}

    @good_app.get("/fail")
    def ok_fail() -> JSONResponse:
        try:
            raise ValueError("controlled failure")
        except ValueError:
            good_logger.exception("Controlled error handled")
            return JSONResponse({"error": "internal_server_error"}, status_code=500)

    good_res = RuntimeLogVerifier().probe_asgi_app(good_app, error_endpoint="/fail")
    assert good_res.executed is True
    assert good_res.request_id_echoed is True
    assert good_res.error_logged_with_context is True
    assert good_res.client_stack_trace_leaked is False
    assert good_res.issues == []


def test_monitoring_analyzer_catches_missing_golden_signals_noisy_alert_empty_receiver_and_tracing(tmp_path: Path) -> None:
    proj = tmp_path / "weak_mon"
    proj.mkdir()
    (proj / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef h(): return {'ok': True}\n",
        encoding="utf-8",
    )
    (proj / "prometheus.yml").write_text(
        "scrape_configs:\n  - job_name: api\n    static_configs: [{targets: ['api:8000']}]\n",
        encoding="utf-8",
    )
    (proj / "alerts.yml").write_text(
        "groups:\n"
        "  - name: cpu\n"
        "    rules:\n"
        "      - alert: HighCPU\n"
        "        expr: cpu_usage_percent > 85\n",
        encoding="utf-8",
    )
    (proj / "alertmanager.yml").write_text(
        "receivers:\n  - name: blackhole\n",
        encoding="utf-8",
    )

    bad_delivery = AlertDeliverySnapshot(
        provider="alertmanager",
        channels_configured=[],
        test_alert_delivered=False,
    )
    res = MonitoringAlertsAnalyzer().audit(proj, delivery_snapshot=bad_delivery)
    rules = {i.rule_id for i in res.issues}

    assert {"MON-002", "MON-003", "MON-004", "MON-005", "MON-006", "MON-008"}.issubset(rules)
    assert "cpu_memory" in res.golden_signals_covered
    assert "error_rate" in res.golden_signals_missing
    assert len(res.alert_simulations) == 1
    assert res.alert_simulations[0].passed is True


def test_prometheus_parser_and_alert_simulation_operators() -> None:
    sample_metrics = (
        "# HELP http_requests_total Total HTTP requests\n"
        "# TYPE http_requests_total counter\n"
        'http_requests_total{method="GET",status="200"} 42\n'
        "process_cpu_seconds_total 1.25\n"
    )
    names = parse_prometheus_metrics_text(sample_metrics)
    assert names == ["http_requests_total", "process_cpu_seconds_total"]

    for expr in ("cpu_usage > 80", "free_disk_pct < 15", "up == 0"):
        sim = simulate_alert_rule(AlertRuleSpec(alert_name="TestAlert", expr=expr))
        assert sim is not None
        assert sim.passed is True
        assert sim.fired_on_normal is False
        assert sim.fired_on_failure is True


def test_orchestrator_phase8_honest_without_delivery_and_upgrades_with_snapshot(tmp_path: Path) -> None:
    proj = tmp_path / "observable_app"
    (proj / "app").mkdir(parents=True)
    (proj / "README.md").write_text("# Observable Service\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("fastapi>=0.115.0\nstructlog>=24.0\n", encoding="utf-8")
    (proj / "prometheus.yml").write_text(
        "rule_files:\n  - alerts.yml\n"
        "alerting:\n  alertmanagers:\n    - static_configs: [{targets: ['alertmanager:9093']}]\n"
        "scrape_configs:\n  - job_name: api\n    static_configs: [{targets: ['api:8000']}]\n",
        encoding="utf-8",
    )
    (proj / "alerts.yml").write_text(
        "groups:\n"
        "  - name: golden_signals\n"
        "    rules:\n"
        "      - alert: HighCPU\n"
        "        expr: cpu_usage_percent > 85\n"
        "        for: 5m\n"
        "        labels: {severity: warning}\n"
        "        annotations: {summary: 'CPU high'}\n"
        "      - alert: High5xxErrors\n"
        "        expr: http_errors_total > 5\n"
        "        for: 2m\n"
        "        labels: {severity: critical}\n"
        "        annotations: {summary: '5xx spike'}\n"
        "      - alert: HighLatencyP95\n"
        "        expr: request_latency_p95 > 0.5\n"
        "        for: 5m\n"
        "        labels: {severity: warning}\n"
        "        annotations: {summary: 'Latency high'}\n"
        "      - alert: ServiceDown\n"
        "        expr: up == 0\n"
        "        for: 1m\n"
        "        labels: {severity: critical}\n"
        "        annotations: {summary: 'Service unreachable'}\n",
        encoding="utf-8",
    )
    (proj / "alertmanager.yml").write_text(
        "receivers:\n"
        "  - name: oncall\n"
        "    slack_configs:\n"
        "      - channel: '#alerts'\n",
        encoding="utf-8",
    )
    (proj / "app" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "app" / "main.py").write_text(
        "import json, logging\n"
        "from fastapi import FastAPI, Request\n"
        "from fastapi.responses import PlainTextResponse\n"
        "# Structured JSON logging & OpenTelemetry traceparent support\n"
        "TRACE_HEADER = 'traceparent'\n"
        "STRUCTURED_LOG_MODE = 'structlog'\n"
        "app = FastAPI()\n\n"
        "@app.middleware('http')\n"
        "async def request_id_mw(request: Request, call_next):\n"
        "    req_id = request.headers.get('X-Request-ID', 'auto')\n"
        "    resp = await call_next(request)\n"
        "    resp.headers['X-Request-ID'] = req_id\n"
        "    return resp\n\n"
        "@app.get('/health')\n"
        "def health() -> dict:\n"
        "    return {'ok': True}\n\n"
        "@app.get('/metrics')\n"
        "def metrics() -> PlainTextResponse:\n"
        "    return PlainTextResponse('http_requests_total 10\\nprocess_cpu_seconds_total 0.5\\n')\n",
        encoding="utf-8",
    )

    # 1. Without AlertDeliverySnapshot: Layer 11 PASS, Layer 12 PARTIAL (external delivery unverified)
    rep_local = AuditOrchestrator(enable_observability=True).audit_workspace_path(proj)
    by_local = {la.layer: la for la in rep_local.layer_assessments}
    assert by_local[EngineeringLayer.ERROR_TRACKING_LOGS].status == LayerStatus.PASS
    assert by_local[EngineeringLayer.MONITORING_ALERTS].status == LayerStatus.PARTIAL

    # 2. With verified AlertDeliverySnapshot: BOTH Layer 11 & Layer 12 upgrade honestly to PASS!
    rep_full = AuditOrchestrator(
        enable_observability=True,
        alert_delivery_snapshot=AlertDeliverySnapshot(
            provider="alertmanager",
            channels_configured=["slack:#alerts", "pagerduty:oncall"],
            test_alert_delivered=True,
        ),
    ).audit_workspace_path(proj)
    by_full = {la.layer: la for la in rep_full.layer_assessments}
    assert by_full[EngineeringLayer.ERROR_TRACKING_LOGS].status == LayerStatus.PASS
    assert by_full[EngineeringLayer.MONITORING_ALERTS].status == LayerStatus.PASS
