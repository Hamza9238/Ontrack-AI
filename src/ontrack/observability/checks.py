"""Phase 8 LayerCheck plugins for Layer 11 (Error Tracking & Logs) and Layer 12 (Monitoring & Alerts)."""

from __future__ import annotations

from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import (
    AffectedLocation,
    EvidenceRecord,
    Finding,
    Severity,
)
from ontrack.observability.logs import LogObservabilityAnalyzer, RuntimeLogVerifier
from ontrack.observability.models import AlertDeliverySnapshot
from ontrack.observability.monitoring import MonitoringAlertsAnalyzer, simulate_alert_rule
from ontrack.orchestrator.checks.base import CheckContext, CheckResult

_SEV_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class LogDeepStaticCheck:
    """Layer 11 (Static Analysis): Structured logging, PII/secret scrubbing, exception diagnostics, correlation IDs."""

    check_id = "observability.deep_logging_static"
    name = "Structured Logging, PII Scrubbing & Correlation Static Audit"
    layer = EngineeringLayer.ERROR_TRACKING_LOGS
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(stat.language == "Python" for stat in profile.languages)

    def run(self, ctx: CheckContext) -> CheckResult:
        res = LogObservabilityAnalyzer().analyze_static(ctx.root_path)
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.log_analyzer",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Scanned {res.files_scanned} file(s) (structured={res.has_structured_logging}, "
                f"correlation={res.has_request_correlation}, error_agg={res.has_error_aggregation}); "
                f"found {len(res.issues)} issue(s)."
            ),
            raw_output="\n".join(
                f"[{i.rule_id}] {i.title} ({i.file_path or 'service'})" for i in res.issues
            )
            or "No static logging/error-tracking issues detected.",
            structured_data=res.model_dump(),
        )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                description=iss.description,
                evidence_ids=[ev_id],
                affected_locations=(
                    [AffectedLocation(file_path=iss.file_path, line_start=iss.line)]
                    if iss.file_path
                    else []
                ),
                reproduction_steps=[f"Run `ontrack obs logs <project>` and inspect {iss.file_path or 'logging config'}."],
                recommendation=iss.recommendation,
            )
            for iss in res.issues
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class LogRuntimeVerificationCheck:
    """Layer 11 (Automated Runtime Test): Live/ASGI request-ID propagation, error logging, and runtime secret scrubbing."""

    check_id = "observability.runtime_log_probe"
    name = "Runtime Error Logging, Request Correlation & Log Scrubbing Probe"
    layer = EngineeringLayer.ERROR_TRACKING_LOGS
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(
        self,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        error_endpoint: str | None = None,
    ) -> None:
        self._api_url = api_url
        self._asgi_app = asgi_app
        self._error_endpoint = error_endpoint

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_backend_api or bool(self._api_url or self._asgi_app)

    def run(self, ctx: CheckContext) -> CheckResult:
        rt = RuntimeLogVerifier().probe_project(
            ctx.root_path,
            api_url=self._api_url,
            asgi_app=self._asgi_app,
            error_endpoint=self._error_endpoint,
        )
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.runtime_log_verifier",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Runtime log probe on {rt.target}: request_id_echoed={rt.request_id_echoed}, "
                f"captured_logs={rt.captured_log_count}, stack_leaked={rt.client_stack_trace_leaked}, "
                f"issues={len(rt.issues)}."
                if rt.executed
                else f"Runtime log probe skipped: {rt.skip_reason}"
            ),
            raw_output=rt.skip_reason
            or "\n".join(f"[{i.rule_id}] {i.title}" for i in rt.issues)
            or "Runtime log verification completed with zero issues.",
            structured_data=rt.model_dump(),
        )
        if not rt.executed:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=rt.skip_reason,
                evidence=[evidence],
            )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.HIGH),
                description=iss.description,
                evidence_ids=[ev_id],
                affected_locations=(
                    [AffectedLocation(endpoint=iss.endpoint)] if iss.endpoint else []
                ),
                reproduction_steps=[f"Run `ontrack obs logs <project>` against {rt.target}."],
                recommendation=iss.recommendation,
            )
            for iss in rt.issues
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class MonitoringAlertsConfigCheck:
    """Layer 12 (Config Inspection): Golden-signal alert rules, Alertmanager receivers, and OpenTelemetry tracing."""

    check_id = "monitoring.alerts_and_tracing_config"
    name = "Golden-Signal Alert Rules, Receivers & Distributed Tracing Audit"
    layer = EngineeringLayer.MONITORING_ALERTS
    verification_mode = VerificationMode.CONFIG_INSPECTION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_observability_config or profile.has_backend_api or profile.has_containers_or_iac

    def run(self, ctx: CheckContext) -> CheckResult:
        files_audited, has_metrics, has_tracing, alert_rules, issues = (
            MonitoringAlertsAnalyzer().analyze_static(ctx.root_path)
        )
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.monitoring_analyzer",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Audited {files_audited} monitoring config(s), {len(alert_rules)} alert rule(s) "
                f"(metrics={has_metrics}, tracing={has_tracing}); found {len(issues)} issue(s)."
            ),
            raw_output="\n".join(
                f"[{i.rule_id}] {i.title} ({i.file_path or 'monitoring'})" for i in issues
            )
            or "Monitoring, golden-signal alert rules, and distributed tracing configs passed.",
            structured_data={
                "files_audited": files_audited,
                "has_metrics": has_metrics,
                "has_tracing": has_tracing,
                "alert_rule_count": len(alert_rules),
                "issues": [i.model_dump() for i in issues],
            },
        )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                description=iss.description,
                evidence_ids=[ev_id],
                affected_locations=(
                    [AffectedLocation(file_path=iss.file_path, line_start=iss.line)]
                    if iss.file_path
                    else []
                ),
                reproduction_steps=[f"Run `ontrack obs monitoring <project>` and inspect {iss.file_path or 'alerts'}."],
                recommendation=iss.recommendation,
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


class MonitoringMetricsAlertSimCheck:
    """Layer 12 (Deployment Simulation): Live/ASGI /metrics exposition check & PromQL alert threshold simulation."""

    check_id = "monitoring.metrics_and_alert_simulation"
    name = "Metrics Endpoint Probe & Alert Threshold Simulation"
    layer = EngineeringLayer.MONITORING_ALERTS
    verification_mode = VerificationMode.DEPLOYMENT_SIMULATION

    def __init__(self, *, api_url: str | None = None, asgi_app: str | None = None) -> None:
        self._api_url = api_url
        self._asgi_app = asgi_app

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_observability_config or profile.has_backend_api or profile.has_containers_or_iac

    def run(self, ctx: CheckContext) -> CheckResult:
        analyzer = MonitoringAlertsAnalyzer()
        _, _, _, alert_rules, _ = analyzer.analyze_static(ctx.root_path)
        sims = [s for s in (simulate_alert_rule(r) for r in alert_rules) if s is not None]
        metrics_live, metrics_exposed, metrics_note = analyzer.probe_metrics_endpoint(
            ctx.root_path, api_url=self._api_url, asgi_app=self._asgi_app
        )

        findings: list[Finding] = []
        ev_id = ctx.next_evidence_id()
        for s in sims:
            if not s.passed:
                findings.append(
                    Finding(
                        finding_id=ctx.next_finding_id(),
                        rule_id="MON-007",
                        layer=self.layer,
                        title=f"Alert rule '{s.alert_name}' failed threshold simulation",
                        severity=Severity.HIGH,
                        description=s.detail,
                        evidence_ids=[ev_id],
                        reproduction_steps=["Run `ontrack obs monitoring <project>` to replay alert simulation."],
                        recommendation="Verify PromQL comparison operator and threshold against normal and failure values.",
                    )
                )

        if not metrics_live and metrics_note and "HTTP 404" in metrics_note:
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="MON-006",
                    layer=self.layer,
                    title="Service does not expose a Prometheus `/metrics` endpoint",
                    severity=Severity.MEDIUM,
                    description=f"Probing `/metrics` failed ({metrics_note}).",
                    evidence_ids=[ev_id],
                    reproduction_steps=["Send GET /metrics to the service."],
                    recommendation="Expose Prometheus metrics on `/metrics` or configure OTLP metric push.",
                )
            )

        executed = bool(sims) or metrics_live or bool(findings)
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.metrics_alert_simulator",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Simulated {len(sims)} alert rule(s); /metrics live={metrics_live} "
                f"({len(metrics_exposed)} metric(s) exposed); findings={len(findings)}."
            ),
            raw_output="\n".join(
                [f"SIM {s.alert_name}: {s.detail}" for s in sims]
                + [f"/metrics live={metrics_live} ({metrics_note or f'{len(metrics_exposed)} metrics'})"]
            ),
            structured_data={
                "metrics_live": metrics_live,
                "metrics_exposed": metrics_exposed,
                "simulations": [s.model_dump() for s in sims],
            },
        )
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=executed,
            skip_reason=None if executed else (metrics_note or "No alert rules or /metrics target to simulate."),
            evidence=[evidence],
            findings=findings,
        )


class MonitoringAlertDeliveryCheck:
    """Layer 12 (External Integration): Authorized end-to-end alert notification delivery verification."""

    check_id = "monitoring.alert_delivery_verification"
    name = "External Alert Delivery Verification"
    layer = EngineeringLayer.MONITORING_ALERTS
    verification_mode = VerificationMode.EXTERNAL_INTEGRATION

    def __init__(self, *, delivery_snapshot: AlertDeliverySnapshot | None = None) -> None:
        self._snapshot = delivery_snapshot

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return (
            profile.has_observability_config
            or profile.has_backend_api
            or profile.has_containers_or_iac
            or self._snapshot is not None
        )

    def run(self, ctx: CheckContext) -> CheckResult:
        verified, skip_reason, issues = MonitoringAlertsAnalyzer().verify_external_delivery(
            self._snapshot
        )
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.alert_delivery_verifier",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Verified external alert delivery ({len(issues)} issue(s))."
                if verified
                else f"External alert delivery verification skipped: {skip_reason}"
            ),
            raw_output=skip_reason
            or "\n".join(f"[{i.rule_id}] {i.title}" for i in issues)
            or "Simulated alert delivery confirmed.",
            structured_data={
                "verified": verified,
                "skip_reason": skip_reason,
                "issues": [i.model_dump() for i in issues],
            },
        )
        if not verified:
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
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.HIGH),
                description=iss.description,
                evidence_ids=[ev_id],
                reproduction_steps=["Trigger a test alert through Alertmanager/PagerDuty and confirm receipt."],
                recommendation=iss.recommendation,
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


def get_phase8_checks(
    *,
    api_url: str | None = None,
    asgi_app: str | None = None,
    error_endpoint: str | None = None,
    delivery_snapshot: AlertDeliverySnapshot | None = None,
) -> list:
    """Return Phase 8 observability checks for Layers 11 and 12."""
    return [
        LogDeepStaticCheck(),
        LogRuntimeVerificationCheck(
            api_url=api_url,
            asgi_app=asgi_app,
            error_endpoint=error_endpoint,
        ),
        MonitoringAlertsConfigCheck(),
        MonitoringMetricsAlertSimCheck(api_url=api_url, asgi_app=asgi_app),
        MonitoringAlertDeliveryCheck(delivery_snapshot=delivery_snapshot),
    ]
