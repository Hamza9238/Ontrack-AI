"""Phase 6 Load, Stress, Spike & Soak Benchmarking Engine + Scaling Bottleneck Analyzer (Layer 14)."""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
import importlib
import math
import os
from pathlib import Path
import shutil
import sys
import time
import tracemalloc
from typing import Any, Callable

import httpx
import yaml

from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.performance.models import (
    LoadTestReport,
    ResourceTelemetry,
    ScalingBottleneck,
    ScalingConfigAuditResult,
    WorkloadProfile,
    WorkloadStageMetrics,
)
from ontrack.testing.api_engine import (
    _discover_fastapi_asgi_target,
    parse_openapi_endpoints,
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(sorted_vals[int(k)], 3)
    return round(sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f), 3)


def _is_test_rel(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "spec", "benchmarks"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py")


class LoadTestEngine:
    """Runs baseline, load, stress, spike (+ recovery), and soak benchmarks over ASGI or live HTTPX."""

    def _run_stage(
        self,
        profile: WorkloadProfile,
        concurrency: int,
        total_requests: int,
        request_fn: Callable[[], int],
    ) -> WorkloadStageMetrics:
        latencies_ms: list[float] = []
        succeeded = 0
        failed = 0

        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        mem_before, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        cpu_before = time.process_time()
        t_stage_start = time.perf_counter()

        def worker() -> tuple[bool, float]:
            t0 = time.perf_counter()
            try:
                status = request_fn()
                ok = 200 <= status < 400
            except Exception:
                ok = False
            elapsed = (time.perf_counter() - t0) * 1000.0
            return ok, elapsed

        with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
            futures = [pool.submit(worker) for _ in range(max(1, total_requests))]
            for fut in as_completed(futures):
                ok, lat = fut.result()
                latencies_ms.append(lat)
                if ok:
                    succeeded += 1
                else:
                    failed += 1

        duration = max(time.perf_counter() - t_stage_start, 0.0001)
        cpu_delta = round(max(time.process_time() - cpu_before, 0.0), 4)
        mem_after, mem_peak = tracemalloc.get_traced_memory()
        if not was_tracing:
            tracemalloc.stop()

        latencies_ms.sort()
        err_pct = round((failed / len(latencies_ms)) * 100.0, 2) if latencies_ms else 0.0
        rps = round(len(latencies_ms) / duration, 2)

        return WorkloadStageMetrics(
            profile=profile,
            concurrency=concurrency,
            total_requests=len(latencies_ms),
            succeeded=succeeded,
            failed=failed,
            error_rate_pct=err_pct,
            duration_seconds=round(duration, 3),
            requests_per_second=rps,
            latency_min_ms=round(latencies_ms[0], 3) if latencies_ms else 0.0,
            latency_p50_ms=_percentile(latencies_ms, 50),
            latency_p95_ms=_percentile(latencies_ms, 95),
            latency_p99_ms=_percentile(latencies_ms, 99),
            latency_max_ms=round(latencies_ms[-1], 3) if latencies_ms else 0.0,
            telemetry=ResourceTelemetry(
                cpu_time_seconds=cpu_delta,
                memory_current_kb=round(mem_after / 1024.0, 2),
                memory_peak_kb=round(mem_peak / 1024.0, 2),
                memory_delta_kb=round((mem_after - mem_before) / 1024.0, 2),
            ),
        )

    def _run_suite(
        self,
        *,
        target_label: str,
        endpoint: str,
        request_fn: Callable[[], int],
        profiles: list[WorkloadProfile] | None = None,
        base_concurrency: int = 4,
        base_requests: int = 20,
        max_error_rate_pct: float = 5.0,
        soak_memory_limit_kb: float = 4096.0,
    ) -> LoadTestReport:
        ext_avail = [t for t in ("k6", "locust") if shutil.which(t)]
        ext_unavail = [t for t in ("k6", "locust") if t not in ext_avail]

        selected = profiles or [
            WorkloadProfile.BASELINE,
            WorkloadProfile.LOAD,
            WorkloadProfile.STRESS,
            WorkloadProfile.SPIKE,
            WorkloadProfile.SOAK,
        ]

        stages: list[WorkloadStageMetrics] = []
        bottlenecks: list[ScalingBottleneck] = []
        recovered_after_spike: bool | None = None

        stage_plan: dict[WorkloadProfile, tuple[int, int]] = {
            WorkloadProfile.BASELINE: (1, max(5, base_requests // 2)),
            WorkloadProfile.LOAD: (base_concurrency, base_requests),
            WorkloadProfile.STRESS: (base_concurrency * 3, base_requests * 2),
            WorkloadProfile.SPIKE: (base_concurrency * 5, base_requests * 2),
            WorkloadProfile.SOAK: (base_concurrency, base_requests * 3),
        }

        baseline_p95: float | None = None
        for prof in selected:
            conc, reqs = stage_plan[prof]
            metrics = self._run_stage(prof, conc, reqs, request_fn)
            stages.append(metrics)

            if prof == WorkloadProfile.BASELINE:
                baseline_p95 = metrics.latency_p95_ms

            if metrics.error_rate_pct > max_error_rate_pct:
                bottlenecks.append(
                    ScalingBottleneck(
                        rule_id="SCALE-001",
                        severity="high",
                        category="error_spike",
                        title=f"High error rate ({metrics.error_rate_pct:.1f}%) under {prof.value} workload (concurrency={conc})",
                        description=(
                            f"{metrics.failed}/{metrics.total_requests} requests to '{endpoint}' failed "
                            f"during {prof.value} testing (p95={metrics.latency_p95_ms:.1f}ms)."
                        ),
                        recommendation="Inspect concurrency locks, database connection pools, worker limits, and error logs.",
                    )
                )

            if prof in {WorkloadProfile.STRESS, WorkloadProfile.SPIKE} and baseline_p95 is not None:
                threshold_ms = max(baseline_p95 * 6.0, 250.0)
                if metrics.latency_p95_ms > threshold_ms:
                    bottlenecks.append(
                        ScalingBottleneck(
                            rule_id="SCALE-002",
                            severity="high",
                            category="latency_degradation",
                            title=f"Severe p95 latency degradation under {prof.value} ({metrics.latency_p95_ms:.1f}ms vs {baseline_p95:.1f}ms baseline)",
                            description=(
                                f"p95 latency rose from {baseline_p95:.1f}ms (baseline) to "
                                f"{metrics.latency_p95_ms:.1f}ms at concurrency={conc} on '{endpoint}'."
                            ),
                            recommendation="Profile blocking I/O, slow database queries, and connection pool contention.",
                        )
                    )

            if prof == WorkloadProfile.SPIKE:
                # Verify graceful recovery immediately after burst spike
                rec_stage = self._run_stage(WorkloadProfile.BASELINE, 1, 5, request_fn)
                recovered_after_spike = rec_stage.error_rate_pct <= max_error_rate_pct
                if not recovered_after_spike:
                    bottlenecks.append(
                        ScalingBottleneck(
                            rule_id="SCALE-002",
                            severity="high",
                            category="latency_degradation",
                            title="Service failed to recover cleanly after traffic spike",
                            description=(
                                f"Post-spike baseline probe still experienced {rec_stage.error_rate_pct:.1f}% errors."
                            ),
                            recommendation="Add circuit breakers, bounded queues, and backpressure/rate limiting for graceful degradation.",
                        )
                    )

            if prof == WorkloadProfile.SOAK and metrics.telemetry.memory_delta_kb > soak_memory_limit_kb:
                bottlenecks.append(
                    ScalingBottleneck(
                        rule_id="SCALE-003",
                        severity="high",
                        category="memory_growth",
                        title=f"Sustained memory growth (+{metrics.telemetry.memory_delta_kb:.1f} KB) during soak test",
                        description=(
                            f"Memory grew by {metrics.telemetry.memory_delta_kb:.1f} KB over {metrics.total_requests} "
                            f"soak requests to '{endpoint}' (peak={metrics.telemetry.memory_peak_kb:.1f} KB)."
                        ),
                        recommendation="Inspect unbounded in-memory caches, unclosed connections/sessions, and retained request objects.",
                    )
                )

        return LoadTestReport(
            target=target_label,
            endpoint=endpoint,
            runtime_executed=True,
            external_tools_available=ext_avail,
            external_tools_unavailable=ext_unavail,
            stages=stages,
            bottlenecks=bottlenecks,
            recovered_after_spike=recovered_after_spike,
        )

    def benchmark_asgi_app(
        self,
        asgi_app: Any,
        *,
        endpoint: str | None = None,
        profiles: list[WorkloadProfile] | None = None,
        base_concurrency: int = 4,
        base_requests: int = 20,
        target_label: str = "in-process-asgi",
        soak_memory_limit_kb: float = 4096.0,
    ) -> LoadTestReport:
        from fastapi.testclient import TestClient

        with TestClient(asgi_app, raise_server_exceptions=False) as client:
            chosen = endpoint
            if not chosen and hasattr(asgi_app, "openapi"):
                eps = parse_openapi_endpoints(asgi_app.openapi())
                simple_gets = [ep.path for ep in eps if ep.method == "GET" and not ep.path_params and not ep.requires_auth]
                chosen = simple_gets[0] if simple_gets else "/"
            chosen = chosen or "/"

            return self._run_suite(
                target_label=target_label,
                endpoint=chosen,
                request_fn=lambda: client.get(chosen).status_code,
                profiles=profiles,
                base_concurrency=base_concurrency,
                base_requests=base_requests,
                soak_memory_limit_kb=soak_memory_limit_kb,
            )

    def benchmark_project_asgi(
        self,
        project_root: Path,
        *,
        asgi_target: str | None = None,
        endpoint: str | None = None,
        profiles: list[WorkloadProfile] | None = None,
        base_concurrency: int = 4,
        base_requests: int = 20,
    ) -> LoadTestReport:
        root = project_root.resolve()
        target = asgi_target or _discover_fastapi_asgi_target(root)
        if not target or ":" not in target:
            return LoadTestReport(
                target=str(root),
                endpoint=endpoint or "/",
                runtime_executed=False,
                skip_reason="No --api-url or auto-detected FastAPI ASGI app available for load testing.",
            )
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
            return self.benchmark_asgi_app(
                getattr(mod, attr_name),
                endpoint=endpoint,
                profiles=profiles,
                base_concurrency=base_concurrency,
                base_requests=base_requests,
                target_label=f"asgi://{target}",
            )
        except Exception as exc:
            return LoadTestReport(
                target=f"asgi://{target}",
                endpoint=endpoint or "/",
                runtime_executed=False,
                skip_reason=f"Failed to load ASGI target '{target}' for load testing: {exc}",
            )
        finally:
            sys.path[:] = saved_path
            for loaded in list(sys.modules):
                if loaded not in saved_modules:
                    del sys.modules[loaded]

    def benchmark_live_url(
        self,
        base_url: str,
        *,
        endpoint: str = "/health",
        profiles: list[WorkloadProfile] | None = None,
        base_concurrency: int = 4,
        base_requests: int = 20,
        timeout_seconds: float = 10.0,
    ) -> LoadTestReport:
        limits = httpx.Limits(
            max_connections=max(50, base_concurrency * 6),
            max_keepalive_connections=max(20, base_concurrency * 3),
        )
        try:
            with httpx.Client(base_url=base_url, timeout=timeout_seconds, limits=limits) as client:
                # Quick connectivity check first
                client.get(endpoint)
                return self._run_suite(
                    target_label=base_url,
                    endpoint=endpoint,
                    request_fn=lambda: client.get(endpoint).status_code,
                    profiles=profiles,
                    base_concurrency=base_concurrency,
                    base_requests=base_requests,
                )
        except Exception as exc:
            return LoadTestReport(
                target=base_url,
                endpoint=endpoint,
                runtime_executed=False,
                skip_reason=f"Could not connect to '{base_url}{endpoint}' for load testing: {exc}",
            )


class ScalingConfigAnalyzer:
    """Static & deployment scaling bottleneck inspector (async blocking I/O, tiny DB pools, HPA/replicas)."""

    def analyze(self, project_root: Path) -> ScalingConfigAuditResult:
        root = project_root.resolve()
        files_scanned = 0
        bottlenecks: list[ScalingBottleneck] = []
        has_autoscaling_or_replicas = False
        has_rate_limiting = False
        has_deploy_config = False

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                if _is_test_rel(rel):
                    continue
                lower = fname.lower()

                try:
                    if fpath.stat().st_size > 500_000:
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

                if any(tok in content.lower() for tok in ("slowapi", "ratelimiter", "rate_limit", "limit_req_zone")):
                    has_rate_limiting = True

                # 1. Python AST checks: blocking I/O inside `async def`, small DB pool_size
                if fpath.suffix.lower() == ".py":
                    files_scanned += 1
                    try:
                        tree = ast.parse(content, filename=rel)
                    except SyntaxError:
                        continue

                    for node in ast.walk(tree):
                        # Blocking call inside async def
                        if isinstance(node, ast.AsyncFunctionDef):
                            for inner in ast.walk(node):
                                if not isinstance(inner, ast.Call) or not isinstance(inner.func, ast.Attribute):
                                    continue
                                owner = inner.func.value.id if isinstance(inner.func.value, ast.Name) else ""
                                attr = inner.func.attr
                                if (owner == "time" and attr == "sleep") or (
                                    owner == "requests" and attr in {"get", "post", "put", "patch", "delete", "request"}
                                ):
                                    ln = getattr(inner, "lineno", node.lineno)
                                    bottlenecks.append(
                                        ScalingBottleneck(
                                            rule_id="SCALE-004",
                                            severity="high",
                                            category="blocking_io",
                                            title=f"Blocking synchronous `{owner}.{attr}()` inside async handler `{node.name}`",
                                            description=(
                                                f"`{owner}.{attr}()` at {rel}:{ln} blocks the asyncio event loop, "
                                                "severely degrading concurrent throughput."
                                            ),
                                            file_path=rel,
                                            line=ln,
                                            recommendation="Replace with async equivalents (`await asyncio.sleep(...)` or `httpx.AsyncClient`).",
                                        )
                                    )

                        # Small DB connection pool size
                        if isinstance(node, ast.Call):
                            fn = (
                                node.func.id
                                if isinstance(node.func, ast.Name)
                                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
                            )
                            if fn in {"create_engine", "create_async_engine"}:
                                for kw in node.keywords:
                                    if (
                                        kw.arg == "pool_size"
                                        and isinstance(kw.value, ast.Constant)
                                        and isinstance(kw.value.value, int)
                                        and kw.value.value <= 5
                                    ):
                                        bottlenecks.append(
                                            ScalingBottleneck(
                                                rule_id="SCALE-005",
                                                severity="medium",
                                                category="db_pool",
                                                title=f"Restrictive database connection pool_size={kw.value.value} at {rel}:{node.lineno}",
                                                description=(
                                                    f"`{fn}(..., pool_size={kw.value.value})` in {rel}:{node.lineno} "
                                                    "will queue or fail concurrent database requests under load."
                                                ),
                                                file_path=rel,
                                                line=node.lineno,
                                                recommendation="Size `pool_size` and `max_overflow` to match worker concurrency and database capacity (or use PgBouncer).",
                                            )
                                        )

                # 2. Deployment / K8s / Compose scaling config inspection
                elif lower in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
                    files_scanned += 1
                    has_deploy_config = True
                    try:
                        doc = yaml.safe_load(content) or {}
                    except Exception:
                        continue
                    services = doc.get("services", {}) if isinstance(doc, dict) else {}
                    if isinstance(services, dict):
                        for svc_cfg in services.values():
                            if isinstance(svc_cfg, dict):
                                replicas = (
                                    svc_cfg.get("deploy", {}).get("replicas")
                                    if isinstance(svc_cfg.get("deploy"), dict)
                                    else None
                                )
                                if isinstance(replicas, int) and replicas > 1:
                                    has_autoscaling_or_replicas = True

                elif fpath.suffix.lower() in {".yml", ".yaml"} and any(
                    seg in rel.lower().split("/") for seg in ("k8s", "kubernetes", "manifests", "helm")
                ):
                    files_scanned += 1
                    has_deploy_config = True
                    if "HorizontalPodAutoscaler" in content:
                        has_autoscaling_or_replicas = True
                    else:
                        try:
                            for doc in yaml.safe_load_all(content):
                                if isinstance(doc, dict) and isinstance(doc.get("spec"), dict):
                                    reps = doc["spec"].get("replicas")
                                    if isinstance(reps, int) and reps > 1:
                                        has_autoscaling_or_replicas = True
                        except Exception:
                            pass

                elif lower == "dockerfile":
                    files_scanned += 1
                    has_deploy_config = True
                    if "--workers" in content or "gunicorn" in content.lower():
                        has_autoscaling_or_replicas = True

        if has_deploy_config and not has_autoscaling_or_replicas:
            bottlenecks.append(
                ScalingBottleneck(
                    rule_id="SCALE-006",
                    severity="medium",
                    category="autoscaling",
                    title="No horizontal scaling, multi-worker concurrency, or autoscaling configuration detected",
                    description=(
                        "Deployment artifacts exist, but no multi-replica setting, HorizontalPodAutoscaler, "
                        "or multi-worker ASGI/WSGI server configuration was found."
                    ),
                    recommendation="Configure horizontal replicas/HPA (or multi-worker ASGI processes) and validate load balancing.",
                )
            )

        return ScalingConfigAuditResult(
            project_name=root.name,
            files_scanned=files_scanned,
            has_autoscaling_or_replicas=has_autoscaling_or_replicas,
            has_rate_limiting=has_rate_limiting,
            bottlenecks=bottlenecks,
        )
