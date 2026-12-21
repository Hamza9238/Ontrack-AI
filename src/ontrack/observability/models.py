"""Pydantic models for Phase 8 Observability: Error Tracking, Logs, Metrics, Alerts, and Tracing."""

from __future__ import annotations

from pydantic import BaseModel, Field


class LogIssue(BaseModel):
    """Confirmed logging, exception diagnostic, PII leakage, or correlation defect."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # pii_leak, structured_logging, exception_handling, correlation, stack_leak
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    endpoint: str | None = None
    recommendation: str = ""


class RuntimeLogProbeResult(BaseModel):
    """Outcome of runtime logging, request-ID correlation, and controlled error probing."""

    executed: bool = False
    target: str = ""
    skip_reason: str | None = None
    request_id_echoed: bool = False
    trace_header_echoed: bool = False
    captured_log_count: int = 0
    error_endpoint_tested: str | None = None
    error_logged_with_context: bool | None = None
    client_stack_trace_leaked: bool = False
    sensitive_data_in_logs: list[str] = Field(default_factory=list)
    issues: list[LogIssue] = Field(default_factory=list)


class LogAuditResult(BaseModel):
    """Aggregated Layer 11 Error Tracking & Logs audit output."""

    project_name: str
    files_scanned: int = 0
    has_structured_logging: bool = False
    has_error_aggregation: bool = False
    has_request_correlation: bool = False
    runtime: RuntimeLogProbeResult = Field(default_factory=RuntimeLogProbeResult)
    issues: list[LogIssue] = Field(default_factory=list)


class AlertRuleSpec(BaseModel):
    """Parsed Prometheus / alerting rule definition."""

    alert_name: str
    expr: str
    for_duration: str = ""
    severity_label: str = ""
    summary_annotation: str = ""
    source_file: str = ""


class AlertSimulationResult(BaseModel):
    """Result of simulating normal vs. failure metric values against an alert rule."""

    alert_name: str
    expr: str
    normal_value: float
    failure_value: float
    fired_on_normal: bool
    fired_on_failure: bool
    passed: bool
    detail: str = ""


class AlertDeliverySnapshot(BaseModel):
    """
    Authorized external alert-delivery verification snapshot.

    Proves whether Alertmanager/PagerDuty/Slack/Opsgenie actually delivered
    a simulated alert notification to on-call responders.
    """

    provider: str = "alertmanager"  # alertmanager, pagerduty, slack, opsgenie, datadog
    channels_configured: list[str] = Field(default_factory=list)
    test_alert_delivered: bool = True
    delivery_latency_seconds: float = 2.0
    dead_man_switch_enabled: bool = True


class MonitoringIssue(BaseModel):
    """Confirmed metrics, monitoring coverage, alert rule, delivery, or tracing defect."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # metrics, golden_signals, alert_quality, alert_delivery, tracing
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    recommendation: str = ""


class MonitoringAuditResult(BaseModel):
    """Aggregated Layer 12 Monitoring, Alerts & Distributed Tracing audit output."""

    project_name: str
    files_audited: int = 0
    has_metrics_instrumentation: bool = False
    has_distributed_tracing: bool = False
    metrics_endpoint_live: bool = False
    metrics_exposed: list[str] = Field(default_factory=list)
    alert_rules: list[AlertRuleSpec] = Field(default_factory=list)
    alert_simulations: list[AlertSimulationResult] = Field(default_factory=list)
    golden_signals_covered: list[str] = Field(default_factory=list)
    golden_signals_missing: list[str] = Field(default_factory=list)
    external_delivery_verified: bool = False
    external_skip_reason: str | None = None
    issues: list[MonitoringIssue] = Field(default_factory=list)
