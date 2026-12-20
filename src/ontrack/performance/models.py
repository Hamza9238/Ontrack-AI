"""Pydantic models for Phase 6 Caching/CDN Analysis and Load/Stress/Spike/Soak Scaling Tests."""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field


class WorkloadProfile(str, Enum):
    """Canonical performance and scaling test workload profiles."""

    BASELINE = "baseline"
    LOAD = "load"
    STRESS = "stress"
    SPIKE = "spike"
    SOAK = "soak"


class CacheIssue(BaseModel):
    """Static or dynamic caching/CDN misconfiguration or data-leak defect."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # ttl, key_isolation, invalidation, stampede, http_headers, cdn, compression
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    endpoint: str | None = None
    recommendation: str = ""


class CacheProbeResult(BaseModel):
    """Dynamic HTTP caching, compression, or user-isolation probe outcome."""

    probe_id: str
    endpoint: str
    passed: bool
    severity: str = "medium"
    title: str
    detail: str
    cold_ms: float | None = None
    warm_ms: float | None = None
    cache_control: str = ""
    content_encoding: str = ""


class CacheAuditResult(BaseModel):
    """Combined static + dynamic Caching & CDN audit output (Layer 10)."""

    project_name: str
    files_scanned: int = 0
    runtime_executed: bool = False
    skip_reason: str | None = None
    probes: list[CacheProbeResult] = Field(default_factory=list)
    issues: list[CacheIssue] = Field(default_factory=list)


class ResourceTelemetry(BaseModel):
    """Process CPU and memory telemetry captured during a load/soak stage."""

    cpu_time_seconds: float = 0.0
    memory_current_kb: float = 0.0
    memory_peak_kb: float = 0.0
    memory_delta_kb: float = 0.0


class WorkloadStageMetrics(BaseModel):
    """Measured latency percentiles, throughput, error rate, and resources for one workload stage."""

    profile: WorkloadProfile
    concurrency: int
    total_requests: int
    succeeded: int
    failed: int
    error_rate_pct: float = 0.0
    duration_seconds: float = 0.0
    requests_per_second: float = 0.0
    latency_min_ms: float = 0.0
    latency_p50_ms: float = 0.0
    latency_p95_ms: float = 0.0
    latency_p99_ms: float = 0.0
    latency_max_ms: float = 0.0
    telemetry: ResourceTelemetry = Field(default_factory=ResourceTelemetry)


class ScalingBottleneck(BaseModel):
    """Identified performance or scaling bottleneck backed by telemetry or static evidence."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # latency_degradation, error_spike, memory_growth, blocking_io, db_pool, autoscaling
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    recommendation: str = ""


class LoadTestReport(BaseModel):
    """Aggregated load, stress, spike, and soak benchmark report (Layer 14)."""

    target: str
    endpoint: str
    runtime_executed: bool = False
    skip_reason: str | None = None
    external_tools_available: list[str] = Field(default_factory=list)
    external_tools_unavailable: list[str] = Field(default_factory=list)
    stages: list[WorkloadStageMetrics] = Field(default_factory=list)
    bottlenecks: list[ScalingBottleneck] = Field(default_factory=list)
    recovered_after_spike: bool | None = None


class ScalingConfigAuditResult(BaseModel):
    """Static and deployment scaling readiness audit (blocking I/O, DB pools, autoscaling)."""

    project_name: str
    files_scanned: int = 0
    has_autoscaling_or_replicas: bool = False
    has_rate_limiting: bool = False
    bottlenecks: list[ScalingBottleneck] = Field(default_factory=list)
