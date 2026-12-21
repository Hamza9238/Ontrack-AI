"""Phase 8 Monitoring, Alert Rules, Metrics Exposition, Alert Simulation, and Distributed Tracing Analyzer (Layer 12)."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
import re
import sys
from typing import Any

import httpx
import yaml

from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.observability.models import (
    AlertDeliverySnapshot,
    AlertRuleSpec,
    AlertSimulationResult,
    MonitoringAuditResult,
    MonitoringIssue,
)
from ontrack.testing.api_engine import _discover_fastapi_asgi_target

_GOLDEN_SIGNAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "cpu_memory": re.compile(r"\b(?:cpu|memory|mem_|rss|oom|container_cpu|process_resident_memory)\b", re.IGNORECASE),
    "error_rate": re.compile(r"(?:5xx|5\.\.|status\s*=~\s*[\"']5|http_.*error|error_rate|errors_total)", re.IGNORECASE),
    "latency": re.compile(r"\b(?:latency|duration|histogram_quantile|p95|p99|response_time)\b", re.IGNORECASE),
    "availability": re.compile(r"(?:\bup\s*==\s*0\b|\bdown\b|\bdatabase\b|\bpostgres\b|\bredis\b|\bhealth\b|\bavailability\b)", re.IGNORECASE),
}

_PROMQL_CMP_RE = re.compile(r"(==|!=|>=|<=|>|<)\s*(-?\d+(?:\.\d+)?)\s*$")
_PROM_METRIC_LINE_RE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^}]*\})?\s+[-+]?\d")
_RECEIVER_CHANNEL_KEYS = frozenset(
    {
        "webhook_configs",
        "slack_configs",
        "pagerduty_configs",
        "email_configs",
        "opsgenie_configs",
        "victorops_configs",
        "pushover_configs",
        "wechat_configs",
        "telegram_configs",
        "msteams_configs",
    }
)


def _eval_op(val: float, op: str, threshold: float) -> bool:
    if op == ">":
        return val > threshold
    if op == ">=":
        return val >= threshold
    if op == "<":
        return val < threshold
    if op == "<=":
        return val <= threshold
    if op == "==":
        return val == threshold
    if op == "!=":
        return val != threshold
    return False


def simulate_alert_rule(rule: AlertRuleSpec) -> AlertSimulationResult | None:
    """
    Evaluate a PromQL threshold comparison expression against simulated normal vs. failure values
    to verify the alert stays silent at baseline and fires under breach.
    """
    m = _PROMQL_CMP_RE.search(rule.expr.strip())
    if not m:
        return None
    op, thresh_str = m.group(1), m.group(2)
    threshold = float(thresh_str)

    if op in {">", ">="}:
        normal_val = threshold * 0.5 if threshold > 0 else threshold - 1.0
        failure_val = threshold * 1.5 if threshold > 0 else threshold + 1.0
        if failure_val == threshold:
            failure_val = threshold + 1.0
    elif op in {"<", "<="}:
        normal_val = threshold + 10.0
        failure_val = threshold - 1.0
    elif op == "==":
        # e.g., `up == 0` -> normal=1, failure=0
        normal_val = 1.0 if threshold == 0.0 else threshold + 1.0
        failure_val = threshold
    else:  # !=
        normal_val = threshold
        failure_val = threshold + 1.0

    fired_normal = _eval_op(normal_val, op, threshold)
    fired_failure = _eval_op(failure_val, op, threshold)
    passed = (not fired_normal) and fired_failure
    return AlertSimulationResult(
        alert_name=rule.alert_name,
        expr=rule.expr,
        normal_value=round(normal_val, 3),
        failure_value=round(failure_val, 3),
        fired_on_normal=fired_normal,
        fired_on_failure=fired_failure,
        passed=passed,
        detail=(
            f"Threshold `{op} {threshold}`: normal({normal_val:.2f})->silent, failure({failure_val:.2f})->FIRING."
            if passed
            else f"Alert expression `{rule.expr}` behaved unexpectedly (normal={fired_normal}, failure={fired_failure})."
        ),
    )


def parse_prometheus_metrics_text(body: str) -> list[str]:
    """Extract unique metric names exposed in Prometheus text exposition format."""
    names: set[str] = set()
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _PROM_METRIC_LINE_RE.match(stripped)
        if m:
            names.add(m.group(1))
    return sorted(names)


class MonitoringAlertsAnalyzer:
    """Audits Prometheus configs, alert rules, Alertmanager receivers, /metrics exposition, and OpenTelemetry tracing."""

    def analyze_static(self, project_root: Path) -> tuple[int, bool, bool, list[AlertRuleSpec], list[MonitoringIssue]]:
        root = project_root.resolve()
        files_audited = 0
        has_metrics = False
        has_tracing = False
        is_backend_service = False
        alert_rules: list[AlertRuleSpec] = []
        issues: list[MonitoringIssue] = []

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                lower = fname.lower()
                if any(seg in rel.lower().split("/") for seg in ("tests", "test", "benchmarks")):
                    continue

                try:
                    if fpath.stat().st_size > 400_000:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

                if fpath.suffix.lower() in {".py", ".js", ".ts", ".go", ".rs"}:
                    txt_l = text.lower()
                    if any(k in text for k in ("FastAPI(", "APIRouter(", "Flask(", "express()")):
                        is_backend_service = True
                    if any(
                        k in txt_l
                        for k in (
                            "prometheus_client",
                            "prometheus_fastapi_instrumentator",
                            "opentelemetry.metrics",
                            "/metrics",
                            "prom-client",
                        )
                    ):
                        has_metrics = True
                    if any(
                        k in txt_l
                        for k in (
                            "opentelemetry",
                            "ddtrace",
                            "sentry_sdk",
                            "traceparent",
                            "jaeger",
                            "otlp",
                        )
                    ):
                        has_tracing = True
                    continue

                if fpath.suffix.lower() not in {".yml", ".yaml"}:
                    continue

                if any(tok in lower for tok in ("prometheus", "alert", "rules", "monitor")):
                    files_audited += 1
                    try:
                        docs = list(yaml.safe_load_all(text))
                    except Exception:
                        continue

                    for doc in docs:
                        if not isinstance(doc, dict):
                            continue

                        if "scrape_configs" in doc:
                            has_metrics = True

                        # Prometheus Alert Rules (`groups: [{ rules: [...] }]`)
                        groups = doc.get("groups")
                        if isinstance(groups, list):
                            for grp in groups:
                                if not isinstance(grp, dict):
                                    continue
                                for rule in grp.get("rules", []) or []:
                                    if not isinstance(rule, dict) or not rule.get("alert"):
                                        continue
                                    alert_name = str(rule["alert"])
                                    expr = str(rule.get("expr", "")).strip()
                                    for_dur = str(rule.get("for", "")).strip()
                                    labels = rule.get("labels", {}) if isinstance(rule.get("labels"), dict) else {}
                                    ann = rule.get("annotations", {}) if isinstance(rule.get("annotations"), dict) else {}
                                    spec = AlertRuleSpec(
                                        alert_name=alert_name,
                                        expr=expr,
                                        for_duration=for_dur,
                                        severity_label=str(labels.get("severity", "")),
                                        summary_annotation=str(ann.get("summary", ann.get("description", ""))),
                                        source_file=rel,
                                    )
                                    alert_rules.append(spec)

                                    if not for_dur or for_dur in {"0s", "0m"}:
                                        issues.append(
                                            MonitoringIssue(
                                                rule_id="MON-003",
                                                severity="medium",
                                                category="alert_quality",
                                                title=f"Alert rule '{alert_name}' has no `for:` hold duration in {rel}",
                                                description="Alerts without a `for:` duration fire on transient single-scrape spikes, causing noisy false-positive pages.",
                                                file_path=rel,
                                                recommendation="Add a stabilization window (e.g., `for: 5m`) plus `severity` label and `summary` annotation.",
                                            )
                                        )
                                    if not spec.severity_label or not spec.summary_annotation:
                                        issues.append(
                                            MonitoringIssue(
                                                rule_id="MON-003",
                                                severity="low",
                                                category="alert_quality",
                                                title=f"Alert rule '{alert_name}' missing `severity` label or `summary` annotation in {rel}",
                                                description="Missing severity/summary metadata slows incident triage and routing.",
                                                file_path=rel,
                                                recommendation="Add `labels.severity` (critical/warning) and `annotations.summary` with runbook link.",
                                            )
                                        )

                        # Alertmanager configuration (`receivers: [...]`)
                        receivers = doc.get("receivers")
                        if isinstance(receivers, list):
                            configured_channels = [
                                r
                                for r in receivers
                                if isinstance(r, dict) and bool(set(r.keys()) & _RECEIVER_CHANNEL_KEYS)
                            ]
                            if not configured_channels:
                                issues.append(
                                    MonitoringIssue(
                                        rule_id="MON-004",
                                        severity="high",
                                        category="alert_delivery",
                                        title=f"Alertmanager config '{rel}' has no active notification receivers",
                                        description="Receivers are defined without Slack, PagerDuty, email, Opsgenie, or webhook channels, so alerts will never reach operators.",
                                        file_path=rel,
                                        recommendation="Configure at least one verified notification receiver (PagerDuty, Opsgenie, Slack, or webhook).",
                                    )
                                )

        # Evaluate golden-signal alert coverage when monitoring/alerting exists
        if has_metrics or alert_rules:
            covered: list[str] = []
            missing: list[str] = []
            combined_rules_text = "\n".join(f"{r.alert_name} {r.expr}" for r in alert_rules)
            for sig_name, pat in _GOLDEN_SIGNAL_PATTERNS.items():
                if pat.search(combined_rules_text):
                    covered.append(sig_name)
                else:
                    missing.append(sig_name)

            if missing:
                issues.append(
                    MonitoringIssue(
                        rule_id="MON-002",
                        severity="high",
                        category="golden_signals",
                        title=f"Missing golden-signal alert rules: {', '.join(missing)}",
                        description=(
                            f"Alerting covers {covered or ['none']}, but lacks alert rules for: {', '.join(missing)}."
                        ),
                        recommendation="Define Prometheus alert rules covering CPU/memory saturation, 5xx error rates, p95/p99 latency, and service/DB availability.",
                    )
                )

        if is_backend_service and not has_tracing:
            issues.append(
                MonitoringIssue(
                    rule_id="MON-005",
                    severity="medium",
                    category="tracing",
                    title="No distributed tracing instrumentation (OpenTelemetry/Sentry/Datadog) detected",
                    description="Networked backend service has no distributed tracing SDK or trace-context propagation configured.",
                    recommendation="Instrument services with OpenTelemetry (`opentelemetry-instrumentation-fastapi`) exporting traces via OTLP.",
                )
            )

        return files_audited, has_metrics, has_tracing, alert_rules, issues

    def probe_metrics_endpoint(
        self,
        project_root: Path,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
    ) -> tuple[bool, list[str], str | None]:
        """Probe `/metrics` for Prometheus text exposition metrics."""
        if api_url:
            try:
                with httpx.Client(base_url=api_url, timeout=8.0) as client:
                    r = client.get("/metrics")
                    if r.status_code == 200:
                        return True, parse_prometheus_metrics_text(r.text), None
                    return False, [], f"GET {api_url}/metrics returned HTTP {r.status_code}."
            except Exception as exc:
                return False, [], f"Failed to probe {api_url}/metrics: {exc}"

        root = project_root.resolve()
        target = asgi_app or _discover_fastapi_asgi_target(root)
        if not target or ":" not in target:
            return False, [], "No --api-url or FastAPI ASGI app found to probe /metrics."

        mod_name, attr_name = target.split(":", 1)
        search_paths = [str(root)]
        if (root / "src").is_dir():
            search_paths.insert(0, str(root / "src"))
        saved_path = list(sys.path)
        saved_modules = dict(sys.modules)
        try:
            for sp in reversed(search_paths):
                if sp not in sys.path:
                    sys.path.insert(0, sp)
            top_pkg = mod_name.split(".")[0]
            for loaded in list(sys.modules):
                if loaded == top_pkg or loaded.startswith(f"{top_pkg}."):
                    del sys.modules[loaded]
            mod = importlib.import_module(mod_name)
            from fastapi.testclient import TestClient

            with TestClient(getattr(mod, attr_name), raise_server_exceptions=False) as client:
                r = client.get("/metrics")
                if r.status_code == 200:
                    return True, parse_prometheus_metrics_text(r.text), None
                return False, [], f"ASGI GET /metrics returned HTTP {r.status_code}."
        except Exception as exc:
            return False, [], f"Failed to probe ASGI /metrics: {exc}"
        finally:
            sys.path[:] = saved_path
            for loaded in list(sys.modules):
                if loaded not in saved_modules:
                    del sys.modules[loaded]

    def verify_external_delivery(
        self,
        snapshot: AlertDeliverySnapshot | None = None,
    ) -> tuple[bool, str | None, list[MonitoringIssue]]:
        if snapshot is None:
            return (
                False,
                "No authorized AlertDeliverySnapshot or live Alertmanager/PagerDuty integration provided.",
                [],
            )

        issues: list[MonitoringIssue] = []
        if not snapshot.channels_configured:
            issues.append(
                MonitoringIssue(
                    rule_id="MON-008",
                    severity="high",
                    category="alert_delivery",
                    title=f"No notification channels configured on {snapshot.provider}",
                    description="External alert provider has zero active escalation channels.",
                    recommendation="Configure on-call escalation channels (PagerDuty/Slack/Email) and verify delivery.",
                )
            )
        if not snapshot.test_alert_delivered:
            issues.append(
                MonitoringIssue(
                    rule_id="MON-008",
                    severity="high",
                    category="alert_delivery",
                    title=f"Simulated test alert failed delivery via {snapshot.provider}",
                    description="End-to-end alert notification delivery failed verification.",
                    recommendation="Check Alertmanager routing rules, webhook credentials, and receiver endpoints.",
                )
            )
        return True, None, issues

    def audit(
        self,
        project_root: Path,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        delivery_snapshot: AlertDeliverySnapshot | None = None,
    ) -> MonitoringAuditResult:
        files_audited, has_metrics, has_tracing, alert_rules, issues = self.analyze_static(project_root)

        # Simulate alert threshold conditions
        sims: list[AlertSimulationResult] = []
        for rule in alert_rules:
            sim = simulate_alert_rule(rule)
            if sim is not None:
                sims.append(sim)
                if not sim.passed:
                    issues.append(
                        MonitoringIssue(
                            rule_id="MON-007",
                            severity="high",
                            category="alert_quality",
                            title=f"Alert rule '{rule.alert_name}' failed threshold simulation",
                            description=sim.detail,
                            file_path=rule.source_file or None,
                            recommendation="Fix the PromQL threshold condition so normal baseline stays silent and breach values trigger the alert.",
                        )
                    )

        metrics_live, metrics_exposed, metrics_note = self.probe_metrics_endpoint(
            project_root, api_url=api_url, asgi_app=asgi_app
        )
        if not metrics_live and metrics_note and "HTTP 404" in metrics_note:
            issues.append(
                MonitoringIssue(
                    rule_id="MON-006",
                    severity="medium",
                    category="metrics",
                    title="Service does not expose a Prometheus `/metrics` endpoint",
                    description=f"Probing `/metrics` failed ({metrics_note}), preventing scrape-based operational monitoring.",
                    recommendation="Expose Prometheus metrics via `prometheus_client` / `prometheus-fastapi-instrumentator` (or export OTLP metrics).",
                )
            )

        ext_ok, ext_skip, ext_issues = self.verify_external_delivery(delivery_snapshot)

        combined_rules_text = "\n".join(f"{r.alert_name} {r.expr}" for r in alert_rules)
        covered = [k for k, p in _GOLDEN_SIGNAL_PATTERNS.items() if p.search(combined_rules_text)]
        missing = [k for k in _GOLDEN_SIGNAL_PATTERNS if k not in covered]

        return MonitoringAuditResult(
            project_name=project_root.resolve().name,
            files_audited=files_audited,
            has_metrics_instrumentation=has_metrics or metrics_live,
            has_distributed_tracing=has_tracing,
            metrics_endpoint_live=metrics_live,
            metrics_exposed=metrics_exposed,
            alert_rules=alert_rules,
            alert_simulations=sims,
            golden_signals_covered=covered,
            golden_signals_missing=missing,
            external_delivery_verified=ext_ok,
            external_skip_reason=ext_skip,
            issues=issues + ext_issues,
        )
