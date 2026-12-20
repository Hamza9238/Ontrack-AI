"""Tests for Phase 6 Performance & Scaling Engine (Caching/CDN isolation, Load/Stress/Spike/Soak, Bottlenecks)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Header, Response

from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.performance.cache_cdn import CacheCdnAnalyzer
from ontrack.performance.load_engine import LoadTestEngine, ScalingConfigAnalyzer
from ontrack.performance.models import WorkloadProfile

BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_cache_static_analyzer_catches_missing_ttl_unscoped_key_invalidation_and_nginx(tmp_path: Path) -> None:
    proj = tmp_path / "cache_bad"
    proj.mkdir()
    (proj / "cache_service.py").write_text(
        "def save_account(redis_client, data):\n"
        "    redis_client.set('account_info', data)\n"
        "    return redis_client.get('account_info')\n",
        encoding="utf-8",
    )
    (proj / "nginx.conf").write_text(
        "server {\n  listen 80;\n  location / { proxy_pass http://api:8000; }\n}\n",
        encoding="utf-8",
    )

    scanned, issues = CacheCdnAnalyzer().analyze_static(proj)
    rules = {i.rule_id for i in issues}
    assert scanned == 2
    assert {"CACHE-001", "CACHE-002", "CACHE-003", "CACHE-004"}.issubset(rules)


def test_cache_runtime_detects_cross_user_leak_and_uncompressed_payload_and_passes_isolated() -> None:
    # 1. Broken shared cache serving User A's data to User B + large uncompressed payload
    leaky_app = FastAPI()
    shared_cache: dict[str, dict] = {}

    @leaky_app.get("/big")
    def big_payload() -> dict:
        return {"data": "A" * 5000}

    @leaky_app.get("/account")
    def account(authorization: str | None = Header(default=None)) -> dict:
        if "account" not in shared_cache:
            shared_cache["account"] = {"owner": authorization, "balance": 9999}
        return shared_cache["account"]

    res_bad = CacheCdnAnalyzer().audit_asgi_app(
        leaky_app,
        public_endpoint="/big",
        private_endpoint="/account",
        user_a_token="token-alice",
        user_b_token="token-bob",
    )
    bad_rules = {i.rule_id for i in res_bad.issues}
    assert res_bad.runtime_executed is True
    assert "CACHE-005" in bad_rules  # Cross-user cache leak
    assert "CACHE-006" in bad_rules  # Large response uncompressed

    # 2. Properly isolated per-user cache with private Cache-Control
    safe_app = FastAPI()

    @safe_app.get("/health")
    def health() -> dict:
        return {"ok": True}

    @safe_app.get("/account")
    def safe_account(response: Response, authorization: str | None = Header(default=None)) -> dict:
        response.headers["Cache-Control"] = "private, no-store"
        return {"owner": authorization}

    res_ok = CacheCdnAnalyzer().audit_asgi_app(
        safe_app,
        public_endpoint="/health",
        private_endpoint="/account",
        user_a_token="token-alice",
        user_b_token="token-bob",
    )
    assert res_ok.runtime_executed is True
    assert res_ok.issues == []


def test_load_engine_executes_all_five_profiles_and_detects_errors_and_memory_leak() -> None:
    # 1. All 5 profiles on benchmark FastAPI app
    report = LoadTestEngine().benchmark_project_asgi(
        BENCHMARK_DIR,
        endpoint="/health",
        base_concurrency=2,
        base_requests=6,
    )
    assert report.runtime_executed is True
    assert len(report.stages) == 5
    assert [s.profile for s in report.stages] == [
        WorkloadProfile.BASELINE,
        WorkloadProfile.LOAD,
        WorkloadProfile.STRESS,
        WorkloadProfile.SPIKE,
        WorkloadProfile.SOAK,
    ]
    assert report.recovered_after_spike is True
    assert all(s.requests_per_second > 0 for s in report.stages)

    # 2. Endpoint with high error rate triggers SCALE-001
    failing_app = FastAPI()

    @failing_app.get("/boom")
    def boom() -> dict:
        raise RuntimeError("database pool exhausted")

    err_report = LoadTestEngine().benchmark_asgi_app(
        failing_app,
        endpoint="/boom",
        profiles=[WorkloadProfile.BASELINE, WorkloadProfile.LOAD],
        base_concurrency=2,
        base_requests=6,
    )
    assert any(b.rule_id == "SCALE-001" for b in err_report.bottlenecks)

    # 3. Deliberately leaking endpoint triggers SCALE-003 during soak test
    leaking_app = FastAPI()
    retained: list[bytes] = []

    @leaking_app.get("/leak")
    def leak() -> dict:
        retained.append(b"X" * 100_000)
        return {"leaked_chunks": len(retained)}

    soak_report = LoadTestEngine().benchmark_asgi_app(
        leaking_app,
        endpoint="/leak",
        profiles=[WorkloadProfile.SOAK],
        base_concurrency=2,
        base_requests=8,
        soak_memory_limit_kb=512.0,
    )
    retained.clear()
    assert any(b.rule_id == "SCALE-003" for b in soak_report.bottlenecks)


def test_scaling_config_analyzer_catches_blocking_async_io_small_pool_and_single_replica(tmp_path: Path) -> None:
    proj = tmp_path / "scale_bad"
    proj.mkdir()
    (proj / "api.py").write_text(
        "import time, requests\n"
        "from sqlalchemy import create_engine\n\n"
        "engine = create_engine('postgresql://localhost/db', pool_size=2)\n\n"
        "async def slow_handler():\n"
        "    time.sleep(0.1)\n"
        "    return requests.get('https://example.com')\n",
        encoding="utf-8",
    )
    (proj / "Dockerfile").write_text("FROM python:3.13-slim\nCMD ['uvicorn', 'api:app']\n", encoding="utf-8")

    res = ScalingConfigAnalyzer().analyze(proj)
    rules = {b.rule_id for b in res.bottlenecks}
    assert {"SCALE-004", "SCALE-005", "SCALE-006"}.issubset(rules)


def test_orchestrator_phase6_upgrades_caching_and_scaling_layers_to_pass(tmp_path: Path) -> None:
    proj = tmp_path / "scalable_app"
    (proj / "app").mkdir(parents=True)
    (proj / "README.md").write_text("# Scalable App\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("fastapi>=0.115.0\nredis>=5.0.0\n", encoding="utf-8")
    (proj / "Dockerfile").write_text(
        "FROM python:3.13-slim\n"
        "USER appuser\n"
        "HEALTHCHECK CMD curl -f http://localhost:8000/health || exit 1\n"
        "CMD [\"uvicorn\", \"app.main:app\", \"--workers\", \"4\"]\n",
        encoding="utf-8",
    )
    (proj / "app" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "app" / "cache.py").write_text(
        "def set_user_profile(redis_client, user_id: str, payload: str) -> None:\n"
        "    redis_client.set(f'profile:{user_id}', payload, ex=300)\n\n"
        "def invalidate_user_profile(redis_client, user_id: str) -> None:\n"
        "    redis_client.delete(f'profile:{user_id}')\n",
        encoding="utf-8",
    )
    (proj / "app" / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/health')\n"
        "def health() -> dict:\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )

    report = AuditOrchestrator(enable_performance=True).audit_workspace_path(proj)
    by_layer = {la.layer: la for la in report.layer_assessments}

    assert by_layer[EngineeringLayer.CACHING_CDN].status == LayerStatus.PASS
    assert by_layer[EngineeringLayer.SCALING].status == LayerStatus.PASS
