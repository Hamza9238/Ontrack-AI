"""Tests for Google OAuth, Forgot/Reset Password, DB reset, GitHub Repo Picker, Extensions Hub, and Light Theme."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sqlite3
import zipfile

from fastapi.testclient import TestClient
import httpx
from sqlalchemy import select

from ontrack.discovery.ingest import _GIT_AUTH_TOKEN, git_auth_token
from ontrack.testing.frontend_engine import FrontendTestingEngine
from ontrack.web.app import create_app
from ontrack.web.auth import hash_opaque_token
from ontrack.web.config import WebSettings
from ontrack.web.database import (
    PasswordResetTokenModel,
    UserModel,
    build_engine,
    create_session_factory,
    reset_db,
)


def _make_client(
    tmp_path: Path,
    *,
    google_id: str = "",
    google_secret: str = "",
    github_id: str = "",
    github_secret: str = "",
    transport: httpx.BaseTransport | None = None,
) -> tuple[TestClient, object]:
    db_file = tmp_path / "test.db"
    cfg = WebSettings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        artifact_dir=tmp_path / "artifacts",
        jwt_secret="unit-test-secret-key-at-least-32-chars",
        google_client_id=google_id,
        google_client_secret=google_secret,
        github_client_id=github_id,
        github_client_secret=github_secret,
        allow_dev_reset_token=True,
    )
    app = create_app(cfg)
    if transport is not None:
        app.state.http_client_factory = lambda **kw: httpx.Client(transport=transport, **kw)
    return TestClient(app), app


def _register_user(client: TestClient, email: str = "dev@example.com", password: str = "StrongPass123!") -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Dev User"},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_local_db_reset_removes_all_accounts_and_artifacts(tmp_path: Path) -> None:
    client, app = _make_client(tmp_path)
    _register_user(client, "alice@example.com")
    art = tmp_path / "artifacts" / "dummy.txt"
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text("stale artifact", encoding="utf-8")

    reset_db(app.state.db_engine, app.state.settings.artifact_dir)  # type: ignore[attr-defined]
    assert not art.exists()

    with app.state.session_factory() as db:  # type: ignore[attr-defined]
        assert db.scalars(select(UserModel)).all() == []


def test_auth_providers_reports_unconfigured_honestly(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    res = client.get("/api/v1/auth/providers")
    assert res.status_code == 200
    body = res.json()
    assert body["google_oauth_enabled"] is False
    assert body["github_oauth_enabled"] is False
    assert body["smtp_enabled"] is False
    assert body["dev_reset_mode"] is True

    start = client.get("/api/v1/auth/google/start", follow_redirects=False)
    assert start.status_code == 503
    assert "ONTRACK_GOOGLE_CLIENT_ID" in start.json()["detail"]


def test_forgot_and_reset_password_single_use_and_expiry(tmp_path: Path) -> None:
    client, app = _make_client(tmp_path)
    _register_user(client, "user@example.com", "OldPassword1!")

    # Unknown email still returns neutral 200 with no token leaked
    ghost = client.post("/api/v1/auth/forgot-password", json={"email": "nobody@example.com"})
    assert ghost.status_code == 200
    assert ghost.json()["dev_reset_token"] is None

    # Valid email generates single-use dev token when SMTP unconfigured
    fp = client.post("/api/v1/auth/forgot-password", json={"email": "user@example.com"})
    assert fp.status_code == 200
    raw_tok = fp.json()["dev_reset_token"]
    assert raw_tok and len(raw_tok) >= 24

    # DB stores only SHA-256 hash, never plaintext token
    with app.state.session_factory() as db:  # type: ignore[attr-defined]
        rec = db.scalar(select(PasswordResetTokenModel))
        assert rec is not None
        assert rec.token_hash == hash_opaque_token(raw_tok)
        assert rec.token_hash != raw_tok

    # Reset succeeds
    rp = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_tok, "new_password": "NewPassword2!"},
    )
    assert rp.status_code == 200

    # Old password fails, new password succeeds
    assert client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "OldPassword1!"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": "user@example.com", "password": "NewPassword2!"}).status_code == 200

    # Replaying used token fails
    replay = client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_tok, "new_password": "ThirdPassword3!"},
    )
    assert replay.status_code == 400

    # Expired token fails
    expired_raw = "expired_token_value_1234567890"
    with app.state.session_factory() as db:  # type: ignore[attr-defined]
        usr = db.scalar(select(UserModel).where(UserModel.email == "user@example.com"))
        assert usr is not None
        db.add(
            PasswordResetTokenModel(
                id="RST-EXPIRED1",
                user_id=usr.id,
                token_hash=hash_opaque_token(expired_raw),
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            )
        )
        db.commit()
    exp_resp = client.post(
        "/api/v1/auth/reset-password",
        json={"token": expired_raw, "new_password": "ValidPassword4!"},
    )
    assert exp_resp.status_code == 400


def test_google_oauth_callback_exchange_and_id_token(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            return httpx.Response(200, json={"access_token": "goog-access-tok"})
        if request.url.path == "/oauth2/v3/userinfo":
            return httpx.Response(
                200,
                json={
                    "sub": "google-sub-123",
                    "email": "google.dev@example.com",
                    "email_verified": True,
                    "name": "Google Dev",
                    "picture": "https://example.com/pic.png",
                },
            )
        if request.url.path == "/tokeninfo":
            return httpx.Response(
                200,
                json={
                    "aud": "my-google-client-id",
                    "sub": "google-sub-456",
                    "email": "idtoken.dev@example.com",
                    "email_verified": "true",
                    "name": "ID Token Dev",
                },
            )
        return httpx.Response(404)

    client, _ = _make_client(
        tmp_path,
        google_id="my-google-client-id",
        google_secret="my-google-secret",
        transport=httpx.MockTransport(handler),
    )

    # /start redirects to Google with signed state
    start = client.get("/api/v1/auth/google/start", follow_redirects=False)
    assert start.status_code == 302
    loc = start.headers["location"]
    assert "accounts.google.com/o/oauth2/v2/auth" in loc
    state = loc.split("state=")[1].split("&")[0]

    # /callback exchanges code & redirects with one-time oauth_code
    cb = client.get(f"/api/v1/auth/google/callback?code=auth-code-1&state={state}", follow_redirects=False)
    assert cb.status_code == 302
    assert "/?oauth_code=" in cb.headers["location"]
    oauth_code = cb.headers["location"].split("oauth_code=")[1]

    # Exchange succeeds once, replay fails
    ex = client.post("/api/v1/auth/oauth/exchange", json={"code": oauth_code})
    assert ex.status_code == 200
    assert ex.json()["user"]["email"] == "google.dev@example.com"
    replay = client.post("/api/v1/auth/oauth/exchange", json={"code": oauth_code})
    assert replay.status_code == 401

    # Direct Google ID token login succeeds
    tok_login = client.post("/api/v1/auth/google/token", json={"id_token": "mock.google.id.token.value"})
    assert tok_login.status_code == 200
    assert tok_login.json()["user"]["email"] == "idtoken.dev@example.com"


def test_github_connect_repo_picker_import_and_disconnect(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/user":
            return httpx.Response(
                200,
                headers={"X-OAuth-Scopes": "repo, read:user"},
                json={"id": 42, "login": "octodev", "email": "octo@example.com", "avatar_url": "https://avatars/u/42"},
            )
        if request.url.path == "/user/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 1001,
                        "full_name": "octodev/billing-api",
                        "name": "billing-api",
                        "owner": {"login": "octodev"},
                        "description": "Payments API service",
                        "private": True,
                        "default_branch": "main",
                        "clone_url": "https://github.com/octodev/billing-api.git",
                        "html_url": "https://github.com/octodev/billing-api",
                        "language": "Python",
                        "stargazers_count": 12,
                        "updated_at": "2026-12-01T00:00:00Z",
                    },
                    {
                        "id": 1002,
                        "full_name": "octodev/web-docs",
                        "name": "web-docs",
                        "owner": {"login": "octodev"},
                        "description": "Docs site",
                        "private": False,
                        "default_branch": "main",
                        "clone_url": "https://github.com/octodev/web-docs.git",
                        "html_url": "https://github.com/octodev/web-docs",
                        "language": "TypeScript",
                        "stargazers_count": 3,
                        "updated_at": "2026-12-02T00:00:00Z",
                    },
                ],
            )
        return httpx.Response(404)

    client, _ = _make_client(tmp_path, transport=httpx.MockTransport(handler))
    tok = _register_user(client)["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    assert client.get("/api/v1/integrations/github/status", headers=headers).json()["connected"] is False

    conn = client.post(
        "/api/v1/integrations/github/connect",
        headers=headers,
        json={"access_token": "ghp_mocksecret123456789"},
    )
    assert conn.status_code == 200
    assert conn.json()["username"] == "octodev"
    assert "ghp_mocksecret" not in conn.text

    repos = client.get("/api/v1/integrations/github/repos?q=billing", headers=headers)
    assert repos.status_code == 200
    assert [r["full_name"] for r in repos.json()] == ["octodev/billing-api"]

    imp = client.post(
        "/api/v1/integrations/github/import",
        headers=headers,
        json={
            "full_name": "octodev/billing-api",
            "name": "billing-api",
            "clone_url": "https://github.com/octodev/billing-api.git",
            "default_branch": "main",
            "description": "Payments API service",
            "run_scan": False,
        },
    )
    assert imp.status_code == 201
    assert imp.json()["project"]["source_type"] == "git"

    disc = client.delete("/api/v1/integrations/github/disconnect", headers=headers)
    assert disc.status_code == 204
    assert client.get("/api/v1/integrations/github/status", headers=headers).json()["connected"] is False

    # ContextVar git token sets and resets cleanly
    assert _GIT_AUTH_TOKEN.get() is None
    with git_auth_token("ghp_temp_tok"):
        assert _GIT_AUTH_TOKEN.get() == "ghp_temp_tok"
    assert _GIT_AUTH_TOKEN.get() is None


def test_extensions_hub_catalog_and_downloads(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    cat = client.get("/api/v1/extensions/catalog")
    assert cat.status_code == 200
    ids = {it["id"] for it in cat.json()["items"]}
    assert ids == {"vscode-extension", "antigravity-plugin", "mcp-server", "lsp-server", "any-llm-prompt"}

    plugin_zip = client.get("/api/v1/extensions/download/antigravity-plugin.zip")
    assert plugin_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(plugin_zip.content)) as zf:
        names = set(zf.namelist())
        assert "ontrack-ai/plugin.json" in names
        assert "ontrack-ai/mcp_config.json" in names

    vs_zip = client.get("/api/v1/extensions/download/vscode-extension.zip")
    assert vs_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(vs_zip.content)) as zf:
        assert "ontrack-ai-vscode/package.json" in set(zf.namelist())

    mcp_cfg = client.get("/api/v1/extensions/download/mcp-config.json")
    assert mcp_cfg.status_code == 200
    parsed = json.loads(mcp_cfg.text)
    assert "ontrack-ai" in parsed["mcpServers"]


def test_builtin_console_ui_features_and_accessibility() -> None:
    html = Path("src/ontrack/web/static/index.html").read_text(encoding="utf-8")
    assert 'data-theme="light"' in html
    assert 'id="theme-toggle-btn"' in html
    assert 'id="google-signin-btn"' in html
    assert 'id="switch-to-forgot"' in html
    assert 'id="switch-to-register"' in html
    assert 'id="github-panel"' in html
    assert 'id="extensions-section"' in html

    _, findings = FrontendTestingEngine().scan_static_frontend(Path("src/ontrack/web/static"))
    assert [f for f in findings if f.severity in ("critical", "high")] == []


def test_local_workspace_db_starts_empty() -> None:
    db_path = Path(".ontrack-data/ontrack.db")
    if not db_path.is_file():
        return
    conn = sqlite3.connect(db_path)
    try:
        for table in ("users", "projects", "scans", "oauth_accounts", "password_reset_tokens"):
            cnt = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            assert cnt == 0, f"Expected 0 rows in {table}, found {cnt}"
    finally:
        conn.close()
