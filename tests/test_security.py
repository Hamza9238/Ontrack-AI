"""Tests for Phase 4 Security & Authentication Engine (SAST, secrets, CVEs, IaC/containers, DAST, Auth/RBAC/IDOR)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from fastapi.responses import HTMLResponse

from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.security.auth_engine import AuthSecurityEngine, AuthTestPolicy, IdorTarget
from ontrack.security.dast import DastScanner
from ontrack.security.scanners import (
    ContainerConfigAuditor,
    DependencyAuditor,
    SastScanner,
    SecretScanner,
)

BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_sast_scanner_catches_ast_and_js_vulnerabilities(tmp_path: Path) -> None:
    proj = tmp_path / "sast_app"
    proj.mkdir()
    (proj / "bad.py").write_text(
        "import os, pickle, yaml, requests, hashlib, subprocess\n"
        "DEBUG = True\n"
        "def bad(data, user_id, db):\n"
        "    pickle.loads(data)\n"
        "    yaml.load(data)\n"
        "    requests.get('https://example.com', verify=False)\n"
        "    os.system('ls')\n"
        "    subprocess.run('ls', shell=True)\n"
        "    eval('1+1')\n"
        "    hashlib.md5(b'abc')\n"
        "    db.execute(f'SELECT * FROM users WHERE id={user_id}')\n",
        encoding="utf-8",
    )
    (proj / "Safe.py").write_text(
        "import yaml, hashlib\n"
        "def safe(data):\n"
        "    yaml.safe_load(data)\n"
        "    return hashlib.sha256(b'ok').hexdigest()\n",
        encoding="utf-8",
    )
    (proj / "Widget.tsx").write_text(
        "export function W({ html }: any) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }\n",
        encoding="utf-8",
    )

    res = SastScanner().scan(proj)
    rules = {i.rule_id for i in res.issues}
    assert {"SAST-001", "SAST-002", "SAST-003", "SAST-004", "SAST-005", "SAST-006", "SAST-007", "SAST-008"}.issubset(rules)
    assert all(i.file_path != "Safe.py" for i in res.issues)


def test_secret_scanner_detects_provider_keys_and_high_entropy_with_redaction(tmp_path: Path) -> None:
    proj = tmp_path / "sec_app"
    proj.mkdir()
    # Synthesize fake test-shaped tokens cleanly (never real keys)
    fake_aws = "AKIA" + "1234567890ABCDEF"
    fake_db = "postgresql://admin:Sup3rS3cretP@ss@db.internal:5432/app"
    fake_custom = "xK9mQ2vL8pR4wN7zT3bY6cJ1hF5dG0sA"
    (proj / "config.py").write_text(
        f'AWS_KEY = "{fake_aws}"\n'
        f'DATABASE_URL = "{fake_db}"\n'
        f'INTERNAL_API_TOKEN = "{fake_custom}"\n',
        encoding="utf-8",
    )
    (proj / ".env.example").write_text(
        'API_TOKEN="changeme_placeholder_value_12345"\n',
        encoding="utf-8",
    )

    res = SecretScanner().scan(proj)
    rule_ids = {h.rule_id for h in res.hits}
    assert "SECRET-AWS" in rule_ids
    assert "SECRET-DBURL" in rule_ids
    assert "SECRET-ENTROPY" in rule_ids
    # Ensure raw credentials are redacted and .env.example is ignored
    assert all(fake_aws not in h.redacted_match for h in res.hits)
    assert all(h.file_path != ".env.example" for h in res.hits)


def test_dependency_auditor_flags_known_cves_and_allows_safe_versions(tmp_path: Path) -> None:
    proj = tmp_path / "deps_app"
    proj.mkdir()
    (proj / "requirements.txt").write_text(
        "PyYAML==5.3.1\npyjwt>=2.8.0\n",
        encoding="utf-8",
    )
    (proj / "package.json").write_text(
        '{"dependencies": {"lodash": "4.17.15", "express": "^4.19.2"}}',
        encoding="utf-8",
    )

    res = DependencyAuditor().audit(proj)
    adv_ids = {v.advisory_id for v in res.vulnerabilities}
    assert "CVE-2020-14343" in adv_ids
    assert "CVE-2021-23337" in adv_ids
    # Safe versions must NOT be flagged
    flagged_pkgs = {v.package for v in res.vulnerabilities}
    assert "pyjwt" not in flagged_pkgs
    assert "express" not in flagged_pkgs


def test_container_and_iac_config_auditor_catches_env_compose_k8s_and_terraform(tmp_path: Path) -> None:
    proj = tmp_path / "infra_app"
    (proj / "k8s").mkdir(parents=True)
    (proj / ".env").write_text("SECRET=123\n", encoding="utf-8")
    (proj / "docker-compose.yml").write_text(
        "services:\n"
        "  worker:\n"
        "    image: alpine:3.20\n"
        "    privileged: true\n"
        "    network_mode: host\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    (proj / "k8s" / "deploy.yaml").write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: api\n"
        "          image: app:1.0\n"
        "          securityContext:\n"
        "            privileged: true\n"
        "            runAsNonRoot: false\n"
        "            allowPrivilegeEscalation: true\n",
        encoding="utf-8",
    )
    (proj / "main.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
        'resource "aws_db_instance" "db" {\n  storage_encrypted = false\n}\n'
        'resource "aws_security_group" "sg" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
        encoding="utf-8",
    )

    res = ContainerConfigAuditor().audit(proj)
    rules = {i.rule_id for i in res.issues}
    assert {
        "CFG-001", "CFG-002", "CFG-003", "CFG-004",
        "CFG-005", "CFG-006", "CFG-007", "CFG-008",
        "CFG-009", "CFG-010", "CFG-011",
    }.issubset(rules)


def test_dast_scanner_catches_cors_headers_and_xss_and_passes_hardened_app() -> None:
    vuln_res = DastScanner().scan_project_asgi(BENCHMARK_DIR)
    assert vuln_res.runtime_executed is True
    failed_ids = {p.probe_id for p in vuln_res.probes if not p.passed}
    assert "DAST-HDR-001" in failed_ids
    assert "DAST-CORS-001" in failed_ids

    # Reflected XSS app
    xss_app = FastAPI()

    @xss_app.get("/")
    def search(q: str = "") -> HTMLResponse:
        return HTMLResponse(f"<html><body>Results for {q}</body></html>")

    xss_res = DastScanner().scan_asgi_app(xss_app)
    assert any(p.probe_id == "DAST-XSS-001" and not p.passed for p in xss_res.probes)

    # Hardened app passes all DAST probes
    hardened = FastAPI()

    @hardened.middleware("http")
    async def add_security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response

    @hardened.get("/health")
    def health() -> dict:
        return {"ok": True}

    clean_res = DastScanner().scan_asgi_app(hardened)
    assert clean_res.runtime_executed is True
    assert clean_res.failed_count == 0


def test_auth_engine_catches_alg_none_rbac_and_idor_vulnerabilities() -> None:
    vuln_api = FastAPI()

    def naive_decode(authorization: str | None = Header(default=None)) -> dict:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401)
        token = authorization.split(" ", 1)[1]
        if token == "valid-user-a-token":
            return {"sub": "user_a", "role": "user"}
        # Deliberately vulnerable: blindly decodes payload without checking signature/alg/exp
        parts = token.split(".")
        if len(parts) >= 2:
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            return json.loads(base64.urlsafe_b64decode(padded))
        raise HTTPException(status_code=401)

    @vuln_api.get("/admin/panel")
    def admin_panel(user: dict = Depends(naive_decode)) -> dict:
        # Deliberate RBAC flaw: never checks user["role"] == "admin"
        return {"secret": "admin-data"}

    @vuln_api.get("/orders/{order_id}")
    def get_order(order_id: str, user: dict = Depends(naive_decode)) -> dict:
        # Deliberate IDOR flaw: never verifies order ownership
        return {"order_id": order_id, "owner": "user_b"}

    policy = AuthTestPolicy(
        user_a_token="valid-user-a-token",
        protected_endpoints=["/orders/order-a"],
        admin_only_endpoints=["/admin/panel"],
        idor_targets=[IdorTarget(name="order", user_b_resource_path="/orders/order-b")],
    )
    res = AuthSecurityEngine().test_asgi_app(vuln_api, policy=policy)
    failed_rules = {s.rule_id for s in res.scenarios if not s.passed}

    assert res.runtime_executed is True
    assert "AUTH-004" in failed_rules  # alg=none accepted
    assert "AUTH-005" in failed_rules  # tampered signature accepted
    assert "AUTH-006" in failed_rules  # normal user accessed /admin/panel
    assert "AUTH-007" in failed_rules  # user_a accessed user_b's order (IDOR)
    assert "AUTH-008" in failed_rules  # expired JWT accepted


def test_orchestrator_security_mode_upgrades_auth_and_security_layers_to_pass(tmp_path: Path) -> None:
    proj = tmp_path / "hardened_api"
    (proj / "app").mkdir(parents=True)
    (proj / "README.md").write_text("# Hardened API\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("fastapi>=0.115.0\n", encoding="utf-8")
    (proj / "app" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "app" / "main.py").write_text(
        "from fastapi import Depends, FastAPI, Header, HTTPException\n\n"
        "app = FastAPI()\n\n"
        "@app.middleware('http')\n"
        "async def sec_headers(request, call_next):\n"
        "    resp = await call_next(request)\n"
        "    resp.headers['X-Content-Type-Options'] = 'nosniff'\n"
        "    resp.headers['X-Frame-Options'] = 'DENY'\n"
        "    resp.headers['Content-Security-Policy'] = \"default-src 'self'\"\n"
        "    return resp\n\n"
        "def require_user(authorization: str | None = Header(default=None)) -> dict:\n"
        "    if authorization == 'Bearer user-a-verified':\n"
        "        return {'sub': 'user_a', 'role': 'user'}\n"
        "    if authorization == 'Bearer admin-verified':\n"
        "        return {'sub': 'admin', 'role': 'admin'}\n"
        "    raise HTTPException(status_code=401, detail='Unauthorized')\n\n"
        "def require_admin(user: dict = Depends(require_user)) -> dict:\n"
        "    if user['role'] != 'admin':\n"
        "        raise HTTPException(status_code=403, detail='Forbidden')\n"
        "    return user\n\n"
        "@app.get('/health')\n"
        "def health() -> dict:\n"
        "    return {'ok': True}\n\n"
        "@app.get('/admin/panel')\n"
        "def admin_panel(user: dict = Depends(require_admin)) -> dict:\n"
        "    return {'admin': True}\n\n"
        "@app.get('/orders/{order_id}')\n"
        "def get_order(order_id: str, user: dict = Depends(require_user)) -> dict:\n"
        "    owners = {'order-a': 'user_a', 'order-b': 'user_b'}\n"
        "    if owners.get(order_id) != user['sub']:\n"
        "        raise HTTPException(status_code=403, detail='Forbidden')\n"
        "    return {'order_id': order_id}\n",
        encoding="utf-8",
    )

    policy = AuthTestPolicy(
        user_a_token="user-a-verified",
        admin_token="admin-verified",
        protected_endpoints=["/orders/order-a"],
        admin_only_endpoints=["/admin/panel"],
        idor_targets=[IdorTarget(name="order", user_b_resource_path="/orders/order-b")],
    )
    report = AuditOrchestrator(
        enable_security=True,
        auth_policy=policy,
    ).audit_workspace_path(proj)

    by_layer = {la.layer: la for la in report.layer_assessments}
    assert by_layer[EngineeringLayer.AUTH_PERMISSIONS].status == LayerStatus.PASS
    assert by_layer[EngineeringLayer.SECURITY].status == LayerStatus.PASS
