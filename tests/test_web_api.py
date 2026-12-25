"""Phase 11 tests: FastAPI Auth/RBAC/IDOR, 14-layer scan persistence, evidence/AI separation, and Remediation API."""

from __future__ import annotations

from pathlib import Path
import shutil

from fastapi.testclient import TestClient

from ontrack.security.scanners import ContainerConfigAuditor
from ontrack.web.app import create_app
from ontrack.web.config import WebSettings

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_DIR = REPO_ROOT / "benchmarks" / "vulnerable_shop"


def _make_client(tmp_path: Path) -> TestClient:
    db_file = (tmp_path / "ontrack_test.db").as_posix()
    settings = WebSettings(
        database_url=f"sqlite:///{db_file}",
        artifact_dir=tmp_path / "artifacts",
        jwt_secret="test-signing-key-with-sufficient-entropy-1234567890",
        allowed_origins=["http://localhost:3000"],
        celery_enabled=False,
    )
    app = create_app(settings)
    return TestClient(app)


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health_metrics_catalog_and_security_headers(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    home = client.get("/")
    assert home.status_code == 200
    assert "OnTrack AI" in home.text
    assert '<html lang="en">' in home.text

    health = client.get("/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["X-Request-ID"].startswith("req-")

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "ontrack_http_requests_total" in metrics.text
    assert "ontrack_scans_total" in metrics.text

    layers = client.get("/api/v1/catalog/layers")
    assert layers.status_code == 200
    assert len(layers.json()) == 14

    agents = client.get("/api/v1/catalog/agents")
    assert agents.status_code == 200
    assert len(agents.json()) == 13


def test_auth_lifecycle_jwt_refresh_logout_and_rbac(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    # First user can bootstrap as admin
    admin_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin@ontrack.dev",
            "password": "AdminPassword123!",
            "full_name": "Platform Admin",
            "role": "admin",
        },
    )
    assert admin_reg.status_code == 201
    admin_tokens = admin_reg.json()
    assert admin_tokens["user"]["role"] == "admin"

    # Duplicate email rejected
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin@ontrack.dev",
            "password": "AnotherPassword123!",
            "full_name": "Dup",
        },
    )
    assert dup.status_code == 409

    # Self-registering a second admin must be blocked (privilege escalation defense)
    escalate = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker@ontrack.dev",
            "password": "AttackerPassword123!",
            "full_name": "Attacker",
            "role": "admin",
        },
    )
    assert escalate.status_code == 403

    # Register member and viewer
    member_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "member@ontrack.dev",
            "password": "MemberPassword123!",
            "full_name": "Dev Member",
            "role": "member",
        },
    )
    assert member_reg.status_code == 201
    member_tokens = member_reg.json()

    viewer_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "viewer@ontrack.dev",
            "password": "ViewerPassword123!",
            "full_name": "Audit Viewer",
            "role": "viewer",
        },
    )
    assert viewer_reg.status_code == 201
    viewer_tokens = viewer_reg.json()

    # Invalid login rejected
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "member@ontrack.dev", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    # Valid login + /me
    good_login = client.post(
        "/api/v1/auth/login",
        json={"email": "member@ontrack.dev", "password": "MemberPassword123!"},
    )
    assert good_login.status_code == 200
    me = client.get("/api/v1/auth/me", headers=_auth_headers(good_login.json()["access_token"]))
    assert me.status_code == 200
    assert me.json()["email"] == "member@ontrack.dev"

    # RBAC: admin overview allowed for admin, forbidden for member & viewer
    assert client.get("/api/v1/admin/overview", headers=_auth_headers(admin_tokens["access_token"])).status_code == 200
    assert client.get("/api/v1/admin/overview", headers=_auth_headers(member_tokens["access_token"])).status_code == 403
    assert client.get("/api/v1/admin/overview", headers=_auth_headers(viewer_tokens["access_token"])).status_code == 403

    # Refresh token rotation revokes consumed refresh token
    old_refresh = member_tokens["refresh_token"]
    refreshed = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert refreshed.status_code == 200
    replay_refresh = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert replay_refresh.status_code == 401

    # Logout invalidates active access token immediately
    new_access = refreshed.json()["access_token"]
    out = client.post("/api/v1/auth/logout", headers=_auth_headers(new_access))
    assert out.status_code == 200
    after_logout = client.get("/api/v1/auth/me", headers=_auth_headers(new_access))
    assert after_logout.status_code == 401


def test_project_crud_and_idor_protection(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    admin_tok = client.post(
        "/api/v1/auth/register",
        json={"email": "a@dev.io", "password": "Password123!", "full_name": "Admin", "role": "admin"},
    ).json()["access_token"]
    alice_tok = client.post(
        "/api/v1/auth/register",
        json={"email": "alice@dev.io", "password": "Password123!", "full_name": "Alice", "role": "member"},
    ).json()["access_token"]
    bob_tok = client.post(
        "/api/v1/auth/register",
        json={"email": "bob@dev.io", "password": "Password123!", "full_name": "Bob", "role": "member"},
    ).json()["access_token"]
    viewer_tok = client.post(
        "/api/v1/auth/register",
        json={"email": "view@dev.io", "password": "Password123!", "full_name": "Viewer", "role": "viewer"},
    ).json()["access_token"]

    # Viewer cannot create projects
    v_create = client.post(
        "/api/v1/projects",
        headers=_auth_headers(viewer_tok),
        json={"name": "Nope", "source_type": "local", "source_uri": str(BENCHMARK_DIR)},
    )
    assert v_create.status_code == 403

    # Alice creates a project
    created = client.post(
        "/api/v1/projects",
        headers=_auth_headers(alice_tok),
        json={"name": "Alice Shop", "source_type": "local", "source_uri": str(BENCHMARK_DIR)},
    )
    assert created.status_code == 201
    proj_id = created.json()["id"]

    # Bob cannot read, update, scan, or delete Alice's project (IDOR defense)
    assert client.get(f"/api/v1/projects/{proj_id}", headers=_auth_headers(bob_tok)).status_code == 403
    assert (
        client.patch(
            f"/api/v1/projects/{proj_id}",
            headers=_auth_headers(bob_tok),
            json={"name": "Hijacked"},
        ).status_code
        == 403
    )
    assert (
        client.post(f"/api/v1/projects/{proj_id}/scans", headers=_auth_headers(bob_tok), json={}).status_code
        == 403
    )
    assert client.delete(f"/api/v1/projects/{proj_id}", headers=_auth_headers(bob_tok)).status_code == 403
    assert client.get("/api/v1/projects", headers=_auth_headers(bob_tok)).json() == []

    # Admin can see all projects
    admin_list = client.get("/api/v1/projects", headers=_auth_headers(admin_tok)).json()
    assert len(admin_list) == 1 and admin_list[0]["id"] == proj_id

    # Alice updates and deletes her project
    upd = client.patch(
        f"/api/v1/projects/{proj_id}",
        headers=_auth_headers(alice_tok),
        json={"name": "Alice Shop v2"},
    )
    assert upd.status_code == 200
    assert upd.json()["name"] == "Alice Shop v2"

    deleted = client.delete(f"/api/v1/projects/{proj_id}", headers=_auth_headers(alice_tok))
    assert deleted.status_code == 204
    assert client.get(f"/api/v1/projects/{proj_id}", headers=_auth_headers(alice_tok)).status_code == 404


def test_14_layer_scan_multi_agent_and_evidence_separation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    tok = client.post(
        "/api/v1/auth/register",
        json={"email": "lead@dev.io", "password": "Password123!", "full_name": "Lead"},
    ).json()["access_token"]
    headers = _auth_headers(tok)

    proj = client.post(
        "/api/v1/projects",
        headers=headers,
        json={"name": "Vulnerable Shop", "source_type": "local", "source_uri": str(BENCHMARK_DIR)},
    ).json()
    proj_id = proj["id"]

    # 1. Standard 14-layer deterministic scan
    s1 = client.post(
        f"/api/v1/projects/{proj_id}/scans",
        headers=headers,
        json={"mode": "standard", "run_async": False},
    )
    assert s1.status_code == 201
    s1_data = s1.json()
    assert s1_data["status"] == "completed"
    assert s1_data["verdict"] == "BLOCKED"
    assert s1_data["findings_total"] == 16

    detail = client.get(f"/api/v1/scans/{s1_data['id']}", headers=headers).json()
    assert len(detail["layers"]) == 14
    assert len(detail["findings"]) == 16
    assert detail["evidence_count"] > 0
    assert detail["ai_interpretation_count"] == 0
    assert detail["has_markdown_artifact"] is True
    assert detail["has_json_artifact"] is True

    # Filtered query by layer + severity
    sec_crit = client.get(
        f"/api/v1/scans/{s1_data['id']}?layer=security&severity=critical",
        headers=headers,
    ).json()
    assert len(sec_crit["findings"]) == 2
    assert all(f["layer"] == "security" and f["severity"] == "critical" for f in sec_crit["findings"])

    # Strictly deterministic evidence endpoint with SHA-256 digests
    ev_list = client.get(f"/api/v1/scans/{s1_data['id']}/evidence", headers=headers).json()
    assert len(ev_list) == detail["evidence_count"]
    assert all(len(e["sha256_digest"]) == 64 for e in ev_list)

    # AI interpretations endpoint is empty for non-AI deterministic scan
    ai_empty = client.get(f"/api/v1/scans/{s1_data['id']}/ai-interpretations", headers=headers).json()
    assert ai_empty == []

    # Artifacts downloadable
    md = client.get(f"/api/v1/scans/{s1_data['id']}/artifacts/markdown", headers=headers)
    assert md.status_code == 200
    assert "OnTrack AI" in md.text
    raw_json = client.get(f"/api/v1/scans/{s1_data['id']}/artifacts/json", headers=headers)
    assert raw_json.status_code == 200
    assert raw_json.json()["release_decision"]["verdict"] == "BLOCKED"

    # 2. Multi-agent LangGraph scan populates separate ai_interpretations + hallucination metrics
    s2 = client.post(
        f"/api/v1/projects/{proj_id}/scans",
        headers=headers,
        json={"mode": "multi_agent", "run_async": False},
    )
    assert s2.status_code == 201
    s2_data = s2.json()
    assert s2_data["status"] == "completed"
    assert s2_data["hallucination_passed"] is True
    assert s2_data["grounding_rate_pct"] == 100.0

    ai_rows = client.get(f"/api/v1/scans/{s2_data['id']}/ai-interpretations", headers=headers).json()
    assert len(ai_rows) >= 10
    assert any(r["agent"] == "security_agent" for r in ai_rows)

    history = client.get(f"/api/v1/projects/{proj_id}/scans", headers=headers).json()
    assert len(history) == 2


def test_remediation_api_and_scan_diff(tmp_path: Path) -> None:
    shop = tmp_path / "shop_rem"
    shutil.copytree(BENCHMARK_DIR, shop)
    client = _make_client(tmp_path)
    tok = client.post(
        "/api/v1/auth/register",
        json={"email": "eng@dev.io", "password": "Password123!", "full_name": "Engineer"},
    ).json()["access_token"]
    headers = _auth_headers(tok)

    proj_id = client.post(
        "/api/v1/projects",
        headers=headers,
        json={"name": "Remediable Shop", "source_type": "local", "source_uri": str(shop)},
    ).json()["id"]

    before_scan = client.post(
        f"/api/v1/projects/{proj_id}/scans", headers=headers, json={"mode": "standard"}
    ).json()

    # Dry-run plan does not modify disk
    plan = client.post(f"/api/v1/projects/{proj_id}/remediation/plan", headers=headers, json={})
    assert plan.status_code == 200
    plan_data = plan.json()
    assert plan_data["dry_run"] is True
    assert plan_data["patches_proposed"] == 11

    # Apply 2 explicitly approved rules
    applied = client.post(
        f"/api/v1/projects/{proj_id}/remediation/apply",
        headers=headers,
        json={"approved_rules": ["SEC-004", "INFRA-001"], "run_regression_tests": False},
    )
    assert applied.status_code == 200
    app_data = applied.json()
    assert app_data["dry_run"] is False
    assert app_data["patches_approved"] == 2
    assert app_data["patches_verified_fixed"] == 2
    assert app_data["patch_success_rate_pct"] == 100.0

    rem_hist = client.get(f"/api/v1/projects/{proj_id}/remediation", headers=headers).json()
    assert len(rem_hist) == 2

    # Post-remediation scan + diff verifies both defects disappeared
    after_scan = client.post(
        f"/api/v1/projects/{proj_id}/scans", headers=headers, json={"mode": "standard"}
    ).json()
    assert after_scan["findings_total"] == before_scan["findings_total"] - 2

    diff = client.get(
        f"/api/v1/scans/{before_scan['id']}/diff/{after_scan['id']}", headers=headers
    ).json()
    assert len(diff["new_findings"]) == 0
    assert any(item.startswith("SEC-004:") for item in diff["resolved_findings"])
    assert any(item.startswith("INFRA-001:") for item in diff["resolved_findings"])


def test_nextjs_frontend_and_platform_docker_stack_security() -> None:
    expected_web_files = [
        REPO_ROOT / "web" / "package.json",
        REPO_ROOT / "web" / "tsconfig.json",
        REPO_ROOT / "web" / "next.config.ts",
        REPO_ROOT / "web" / "src" / "types" / "ontrack.ts",
        REPO_ROOT / "web" / "src" / "lib" / "api.ts",
        REPO_ROOT / "web" / "src" / "components" / "LayerMatrix.tsx",
        REPO_ROOT / "web" / "src" / "components" / "FindingsInspector.tsx",
        REPO_ROOT / "web" / "src" / "components" / "RemediationReviewPanel.tsx",
        REPO_ROOT / "web" / "src" / "app" / "page.tsx",
        REPO_ROOT / "web" / "src" / "app" / "projects" / "[id]" / "page.tsx",
        REPO_ROOT / "Dockerfile.api",
        REPO_ROOT / "docker-compose.platform.yml",
    ]
    for path in expected_web_files:
        assert path.is_file(), f"Missing Phase 11 web artifact: {path}"

    # Dogfood OnTrack AI's own ContainerConfigAuditor on our Phase 11 Dockerfiles & Compose stack
    audit = ContainerConfigAuditor().audit(REPO_ROOT / "web")
    high_or_crit = [i for i in audit.issues if i.severity in {"critical", "high"}]
    assert high_or_crit == [], f"Unexpected container issues in web/: {high_or_crit}"


def test_phase12_webhooks_schedules_notifications_and_fleet_api(tmp_path: Path) -> None:
    import hashlib
    import hmac
    import json

    db_file = (tmp_path / "phase12_web.db").as_posix()
    webhook_secret = "phase12-gh-secret"
    app = create_app(
        WebSettings(
            database_url=f"sqlite:///{db_file}",
            artifact_dir=tmp_path / "artifacts",
            jwt_secret="phase12-jwt-secret-key-with-high-entropy-987654321",
            github_webhook_secret=webhook_secret,
            celery_enabled=False,
        )
    )
    client = TestClient(app)

    tok = client.post(
        "/api/v1/auth/register",
        json={"email": "ops@acme.io", "password": "Password123!", "full_name": "Ops Lead"},
    ).json()["access_token"]
    headers = _auth_headers(tok)

    # Register project named to match incoming GitHub repository webhook
    proj = client.post(
        "/api/v1/projects",
        headers=headers,
        json={
            "name": "acme/vulnerable-shop",
            "source_type": "local",
            "source_uri": str(BENCHMARK_DIR),
        },
    ).json()
    proj_id = proj["id"]

    # 1. GitHub Webhook rejects invalid signature and accepts valid HMAC-SHA256 payload
    payload_bytes = json.dumps(
        {
            "ref": "refs/heads/main",
            "after": "deadbeef1234",
            "repository": {"full_name": "acme/vulnerable-shop", "default_branch": "main"},
            "sender": {"login": "ci-bot"},
        }
    ).encode("utf-8")
    bad_wh = client.post(
        "/api/v1/webhooks/github",
        content=payload_bytes,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-Hub-Signature-256": "sha256=invalid",
        },
    )
    assert bad_wh.status_code == 401

    good_sig = "sha256=" + hmac.new(webhook_secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    good_wh = client.post(
        "/api/v1/webhooks/github",
        content=payload_bytes,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-Hub-Signature-256": good_sig,
        },
    )
    assert good_wh.status_code == 200
    wh_data = good_wh.json()
    assert wh_data["matched_projects"] == 1
    assert len(wh_data["triggered_scans"]) == 1

    # 2. Schedule CRUD + due execution
    bad_sched = client.post(
        f"/api/v1/projects/{proj_id}/schedules",
        headers=headers,
        json={"cron_expression": "not-a-cron"},
    )
    assert bad_sched.status_code == 422

    sched = client.post(
        f"/api/v1/projects/{proj_id}/schedules",
        headers=headers,
        json={"cron_expression": "@daily", "mode": "standard"},
    )
    assert sched.status_code == 201
    sched_id = sched.json()["id"]
    assert len(client.get(f"/api/v1/projects/{proj_id}/schedules", headers=headers).json()) == 1

    run_due = client.post("/api/v1/schedules/run-due", headers=headers)
    assert run_due.status_code == 200
    assert run_due.json()["triggered_count"] == 1

    assert client.delete(f"/api/v1/projects/{proj_id}/schedules/{sched_id}", headers=headers).status_code == 204

    # 3. Notification channel CRUD
    ch = client.post(
        f"/api/v1/projects/{proj_id}/notifications",
        headers=headers,
        json={
            "channel_type": "slack",
            "target": "https://hooks.slack.test/services/abc",
            "trigger": "blocked_only",
        },
    )
    assert ch.status_code == 201
    ch_id = ch.json()["id"]
    assert len(client.get(f"/api/v1/projects/{proj_id}/notifications", headers=headers).json()) == 1
    assert client.delete(f"/api/v1/projects/{proj_id}/notifications/{ch_id}", headers=headers).status_code == 204

    # 4. Fleet overview across authorized projects
    fleet = client.get("/api/v1/fleet/overview", headers=headers)
    assert fleet.status_code == 200
    f_data = fleet.json()
    assert f_data["total_projects"] == 1
    assert f_data["scanned_projects"] == 1
    assert f_data["verdict_counts"].get("BLOCKED") == 1
    assert "security" in f_data["layer_failure_heatmap"]


def test_ui_design_system_motion_and_accessibility_contracts() -> None:
    from ontrack.testing.frontend_engine import FrontendTestingEngine

    assert (REPO_ROOT / "DESIGN.md").is_file()

    # Dogfood OnTrack AI's own FrontendTestingEngine across BOTH zero-Node HTML and Next.js TSX!
    fe = FrontendTestingEngine()
    html_files, html_issues = fe.scan_static_frontend(REPO_ROOT / "src" / "ontrack" / "web" / "static")
    assert html_files >= 1
    assert [i for i in html_issues if i.severity in {"critical", "high"}] == [], f"HTML issues: {html_issues}"

    tsx_files, tsx_issues = fe.scan_static_frontend(REPO_ROOT / "web" / "src")
    assert tsx_files >= 6
    assert [i for i in tsx_issues if i.severity in {"critical", "high"}] == [], f"TSX issues: {tsx_issues}"

    # Verify unified design tokens, tabular-nums, balanced headings, and Emil Kowalski motion rules
    for ui_path in (
        REPO_ROOT / "web" / "src" / "app" / "globals.css",
        REPO_ROOT / "src" / "ontrack" / "web" / "static" / "index.html",
        REPO_ROOT / "extensions" / "vscode" / "src" / "sidebarProvider.ts",
    ):
        txt = ui_path.read_text(encoding="utf-8")
        assert "cubic-bezier(0.23, 1, 0.32, 1)" in txt, f"Missing ease-out-expo curve in {ui_path}"
        assert "prefers-reduced-motion: reduce" in txt, f"Missing reduced-motion guard in {ui_path}"
        assert "tabular-nums" in txt, f"Missing tabular-nums in {ui_path}"
        assert "text-wrap: balance" in txt, f"Missing text-wrap: balance in {ui_path}"

    # Verify 14-Layer Telemetry Rail & colorized diff viewer present in Next.js + built-in UI
    assert "TELEMETRY RAIL" in (REPO_ROOT / "web" / "src" / "components" / "LayerMatrix.tsx").read_text(encoding="utf-8")
    assert "ColorizedDiff" in (REPO_ROOT / "web" / "src" / "components" / "RemediationReviewPanel.tsx").read_text(encoding="utf-8")
    assert "telemetry-rail" in (REPO_ROOT / "src" / "ontrack" / "web" / "static" / "index.html").read_text(encoding="utf-8")
