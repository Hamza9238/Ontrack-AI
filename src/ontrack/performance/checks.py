"""Phase 6 LayerCheck plugins for Layer 10 (Caching & CDN) and Layer 14 (Scaling)."""

from __future__ import annotations

from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import (
    AffectedLocation,
    EvidenceRecord,
    Finding,
    Severity,
)
from ontrack.orchestrator.checks.base import CheckContext, CheckResult
from ontrack.performance.cache_cdn import CacheCdnAnalyzer
from ontrack.performance.load_engine import LoadTestEngine, ScalingConfigAnalyzer
from ontrack.performance.models import WorkloadProfile

_SEV_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class CacheConfigCheck:
    """Layer 10 (Config Inspection): Static Redis/cache TTL, key isolation, invalidation, and CDN/Nginx checks."""

    check_id = "performance.cache_cdn_config"
    name = "Caching TTL, Key Isolation, Invalidation & CDN Config Audit"
    layer = EngineeringLayer.CACHING_CDN
    verification_mode = VerificationMode.CONFIG_INSPECTION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_cache_or_cdn

    def run(self, ctx: CheckContext) -> CheckResult:
        files_scanned, issues = CacheCdnAnalyzer().analyze_static(ctx.root_path)
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.cache_cdn_static",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=f"Inspected {files_scanned} cache/CDN file(s); found {len(issues)} issue(s).",
            raw_output="\n".join(
                f"[{i.rule_id}] {i.file_path}:{i.line or 1} - {i.title}" for i in issues
            )
            or f"Inspected {files_scanned} cache/CDN file(s); no static misconfigurations found.",
            structured_data={
                "files_scanned": files_scanned,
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
                reproduction_steps=[f"Run `ontrack perf cache <project>` and inspect {iss.file_path or iss.endpoint}."],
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


class CacheRuntimeCheck:
    """Layer 10 (Automated Runtime Test): Live/ASGI HTTP caching, compression, and user-isolation probes."""

    check_id = "performance.cache_runtime_probes"
    name = "Runtime HTTP Caching, Compression & Cross-User Isolation Probes"
    layer = EngineeringLayer.CACHING_CDN
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(
        self,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        public_endpoint: str = "/health",
        private_endpoint: str | None = None,
        user_a_token: str | None = None,
        user_b_token: str | None = None,
    ) -> None:
        self._api_url = api_url
        self._asgi_app = asgi_app
        self._public_endpoint = public_endpoint
        self._private_endpoint = private_endpoint
        self._user_a_token = user_a_token
        self._user_b_token = user_b_token

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_cache_or_cdn

    def run(self, ctx: CheckContext) -> CheckResult:
        res = CacheCdnAnalyzer().audit_project(
            ctx.root_path,
            api_url=self._api_url,
            asgi_app=self._asgi_app,
            public_endpoint=self._public_endpoint,
            private_endpoint=self._private_endpoint,
            user_a_token=self._user_a_token,
            user_b_token=self._user_b_token,
        )
        # Keep only dynamic issues (static issues are emitted by CacheConfigCheck)
        dyn_issues = [i for i in res.issues if i.rule_id in {"CACHE-005", "CACHE-006"}]
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.cache_runtime_prober",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Executed {len(res.probes)} runtime cache probe(s); found {len(dyn_issues)} issue(s)."
                if res.runtime_executed
                else f"Runtime cache probing skipped: {res.skip_reason}"
            ),
            raw_output=res.skip_reason
            or "\n".join(
                f"[{'PASS' if p.passed else 'FAIL'}] {p.probe_id} {p.endpoint}: {p.detail}"
                for p in res.probes
            ),
            structured_data={"probes": [p.model_dump() for p in res.probes]},
        )

        if not res.runtime_executed:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=res.skip_reason or "No runtime target for cache probing.",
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
                reproduction_steps=[f"Probe {iss.endpoint} with distinct user tokens / Accept-Encoding headers."],
                recommendation=iss.recommendation,
            )
            for iss in dyn_issues
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class ScalingLoadBenchmarkCheck:
    """Layer 14 (Automated Runtime Test): Baseline, load, stress, spike (+ recovery), and soak benchmarks."""

    check_id = "scaling.load_stress_spike_soak"
    name = "Load, Stress, Spike & Soak Performance Benchmark"
    layer = EngineeringLayer.SCALING
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def __init__(
        self,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        endpoint: str | None = None,
        base_concurrency: int = 4,
        base_requests: int = 20,
    ) -> None:
        self._api_url = api_url
        self._asgi_app = asgi_app
        self._endpoint = endpoint
        self._base_concurrency = base_concurrency
        self._base_requests = base_requests

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_backend_api or profile.has_containers_or_iac

    def run(self, ctx: CheckContext) -> CheckResult:
        base_conc = int(ctx.get_param(self.layer, "base_concurrency", self._base_concurrency))
        base_reqs = int(ctx.get_param(self.layer, "requests_per_stage", self._base_requests))
        engine = LoadTestEngine()
        profiles = [
            WorkloadProfile.BASELINE,
            WorkloadProfile.LOAD,
            WorkloadProfile.STRESS,
            WorkloadProfile.SPIKE,
            WorkloadProfile.SOAK,
        ]
        if self._api_url:
            report = engine.benchmark_live_url(
                self._api_url,
                endpoint=self._endpoint or "/health",
                profiles=profiles,
                base_concurrency=base_conc,
                base_requests=base_reqs,
            )
        else:
            report = engine.benchmark_project_asgi(
                ctx.root_path,
                asgi_target=self._asgi_app,
                endpoint=self._endpoint,
                profiles=profiles,
                base_concurrency=base_conc,
                base_requests=base_reqs,
            )

        ev_id = ctx.next_evidence_id()
        stage_lines = [
            f"{s.profile.value}: conc={s.concurrency} reqs={s.total_requests} rps={s.requests_per_second} "
            f"p50={s.latency_p50_ms}ms p95={s.latency_p95_ms}ms err={s.error_rate_pct}% mem_delta={s.telemetry.memory_delta_kb}KB"
            for s in report.stages
        ]
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.load_test_engine",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Executed {len(report.stages)} workload stage(s) on {report.target}{report.endpoint}; "
                f"detected {len(report.bottlenecks)} runtime bottleneck(s)."
                if report.runtime_executed
                else f"Load benchmarking skipped: {report.skip_reason}"
            ),
            raw_output=report.skip_reason or "\n".join(stage_lines),
            structured_data=report.model_dump(),
        )

        if not report.runtime_executed:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason=report.skip_reason or "No runtime target available for load testing.",
                evidence=[evidence],
            )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=b.rule_id,
                layer=self.layer,
                title=b.title,
                severity=_SEV_MAP.get(b.severity.lower(), Severity.HIGH),
                description=b.description,
                evidence_ids=[ev_id],
                affected_locations=[AffectedLocation(endpoint=report.endpoint)],
                reproduction_steps=[f"Run `ontrack perf load <project> --endpoint {report.endpoint}`."],
                recommendation=b.recommendation,
            )
            for b in report.bottlenecks
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class ScalingDeploymentConfigCheck:
    """Layer 14 (Deployment Simulation): Blocking I/O, DB pool sizing, and horizontal scaling/HPA readiness."""

    check_id = "scaling.bottlenecks_and_capacity_config"
    name = "Scaling Bottleneck & Horizontal Capacity Readiness Check"
    layer = EngineeringLayer.SCALING
    verification_mode = VerificationMode.DEPLOYMENT_SIMULATION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_backend_api or profile.has_containers_or_iac

    def run(self, ctx: CheckContext) -> CheckResult:
        res = ScalingConfigAnalyzer().analyze(ctx.root_path)
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.scaling_config_analyzer",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Audited {res.files_scanned} file(s) for scaling bottlenecks "
                f"(autoscaling/replicas={res.has_autoscaling_or_replicas}, rate_limiting={res.has_rate_limiting}); "
                f"found {len(res.bottlenecks)} issue(s)."
            ),
            raw_output="\n".join(
                f"[{b.rule_id}] {b.title} ({b.file_path or 'deployment'})" for b in res.bottlenecks
            )
            or "No static scaling bottlenecks detected.",
            structured_data=res.model_dump(),
        )
        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=b.rule_id,
                layer=self.layer,
                title=b.title,
                severity=_SEV_MAP.get(b.severity.lower(), Severity.MEDIUM),
                description=b.description,
                evidence_ids=[ev_id],
                affected_locations=(
                    [AffectedLocation(file_path=b.file_path, line_start=b.line)]
                    if b.file_path
                    else []
                ),
                reproduction_steps=[f"Run `ontrack perf load <project>` and inspect {b.file_path or 'deployment config'}."],
                recommendation=b.recommendation,
            )
            for b in res.bottlenecks
        ]
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


def get_phase6_checks(
    *,
    api_url: str | None = None,
    asgi_app: str | None = None,
    endpoint: str | None = None,
) -> list:
    """Return Phase 6 caching, CDN, and scaling checks for Layers 10 and 14."""
    return [
        CacheConfigCheck(),
        CacheRuntimeCheck(api_url=api_url, asgi_app=asgi_app),
        ScalingLoadBenchmarkCheck(api_url=api_url, asgi_app=asgi_app, endpoint=endpoint),
        ScalingDeploymentConfigCheck(),
    ]
