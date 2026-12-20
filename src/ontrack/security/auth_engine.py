"""Phase 4 Custom Authentication & Authorization Test Engine (JWT, RBAC, IDOR/BOLA, Login)."""

from __future__ import annotations

import base64
import importlib
import json
from pathlib import Path
import re
import sys
import time
from typing import Any

import httpx
from pydantic import BaseModel, Field

from ontrack.security.models import AuthAuditResult, AuthScenarioResult
from ontrack.testing.api_engine import (
    _discover_fastapi_asgi_target,
    parse_openapi_endpoints,
)

_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")
_PROTECTED_HINTS = ("/admin", "/orders", "/users", "/account", "/profile", "/billing", "/internal", "/me")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def craft_alg_none_jwt(claims: dict[str, Any]) -> str:
    """Craft an unsigned JWT with `alg: none` to test signature bypass vulnerabilities."""
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    return f"{header}.{payload}."


def craft_tampered_jwt(claims: dict[str, Any]) -> str:
    """Craft an HS256 JWT with an invalid/tampered signature."""
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    bad_sig = _b64url(b"invalid-forged-signature-bytes-0000")
    return f"{header}.{payload}.{bad_sig}"


def craft_expired_jwt(claims: dict[str, Any]) -> str:
    """Craft a JWT whose `exp` timestamp expired years ago."""
    expired_claims = {**claims, "exp": 1000000000, "iat": 999999000}
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url(json.dumps(expired_claims, separators=(",", ":")).encode("utf-8"))
    sig = _b64url(b"expired-signature-placeholder-0000")
    return f"{header}.{payload}.{sig}"


class IdorTarget(BaseModel):
    """Defines an Object-Level Authorization (IDOR/BOLA) test pair."""

    name: str = "resource"
    method: str = "GET"
    user_b_resource_path: str


class AuthTestPolicy(BaseModel):
    """Declarative policy for full Authentication, JWT, RBAC, and IDOR verification."""

    login_path: str | None = None
    login_method: str = "POST"
    valid_credentials: dict[str, Any] | None = None
    invalid_credentials: dict[str, Any] | None = None
    token_field: str = "access_token"

    user_a_token: str | None = None
    admin_token: str | None = None
    protected_endpoints: list[str] = Field(default_factory=list)
    admin_only_endpoints: list[str] = Field(default_factory=list)
    idor_targets: list[IdorTarget] = Field(default_factory=list)


class AuthSecurityEngine:
    """Tests login rejection, JWT forgery/expiration, RBAC privilege escalation, and IDOR/BOLA."""

    def _run_policy(
        self,
        client: httpx.Client,
        policy: AuthTestPolicy,
        target_label: str,
    ) -> AuthAuditResult:
        scenarios: list[AuthScenarioResult] = []
        idx = 0

        def next_id() -> str:
            nonlocal idx
            idx += 1
            return f"AUTH-SC-{idx:03d}"

        active_user_token = policy.user_a_token

        # 1. Login tests (valid + invalid credentials)
        if policy.login_path and policy.invalid_credentials:
            resp = client.request(policy.login_method, policy.login_path, json=policy.invalid_credentials)
            passed = resp.status_code in {400, 401, 403, 422}
            scenarios.append(
                AuthScenarioResult(
                    scenario_id=next_id(),
                    rule_id="AUTH-009",
                    category="login",
                    endpoint=policy.login_path,
                    method=policy.login_method,
                    passed=passed,
                    severity="critical",
                    actual_status_code=resp.status_code,
                    title=(
                        "Login rejects invalid credentials"
                        if passed
                        else f"Login endpoint accepted invalid credentials (HTTP {resp.status_code})"
                    ),
                    detail=f"{policy.login_method} {policy.login_path} with invalid credentials returned HTTP {resp.status_code}.",
                    recommendation="Verify password hashes using constant-time comparison and return HTTP 401 on invalid credentials.",
                )
            )

        if policy.login_path and policy.valid_credentials:
            resp = client.request(policy.login_method, policy.login_path, json=policy.valid_credentials)
            token_found = None
            if 200 <= resp.status_code < 300:
                try:
                    token_found = resp.json().get(policy.token_field)
                except Exception:
                    token_found = None
            passed = 200 <= resp.status_code < 300 and bool(token_found)
            if token_found and not active_user_token:
                active_user_token = str(token_found)
            scenarios.append(
                AuthScenarioResult(
                    scenario_id=next_id(),
                    rule_id="AUTH-010",
                    category="login",
                    endpoint=policy.login_path,
                    method=policy.login_method,
                    passed=passed,
                    severity="high",
                    actual_status_code=resp.status_code,
                    title=(
                        "Valid login succeeds and returns authentication token"
                        if passed
                        else f"Valid login failed or omitted '{policy.token_field}' (HTTP {resp.status_code})"
                    ),
                    detail=f"HTTP {resp.status_code}, token_present={bool(token_found)}.",
                    recommendation="Ensure valid authentication returns 200 OK with a signed, expiring token.",
                )
            )

        # 2. Protected endpoint checks: unauthenticated, alg=none, tampered sig, expired JWT
        alg_none_token = craft_alg_none_jwt({"sub": "admin", "role": "admin", "exp": int(time.time()) + 3600})
        tampered_token = craft_tampered_jwt({"sub": "admin", "role": "admin", "exp": int(time.time()) + 3600})
        expired_token = craft_expired_jwt({"sub": "user1", "role": "user"})

        all_protected = list(dict.fromkeys(policy.protected_endpoints + policy.admin_only_endpoints))
        for ep in all_protected:
            # Missing token
            r_noauth = client.get(ep)
            passed_noauth = r_noauth.status_code in {401, 403}
            scenarios.append(
                AuthScenarioResult(
                    scenario_id=next_id(),
                    rule_id="AUTH-003",
                    category="login",
                    endpoint=ep,
                    passed=passed_noauth,
                    severity="critical",
                    actual_status_code=r_noauth.status_code,
                    title=(
                        f"Protected endpoint {ep} rejects unauthenticated request"
                        if passed_noauth
                        else f"Protected endpoint {ep} accessible without credentials (HTTP {r_noauth.status_code})"
                    ),
                    detail=f"Unauthenticated GET {ep} -> HTTP {r_noauth.status_code}.",
                    recommendation="Require valid authentication on all protected endpoints.",
                )
            )

            # alg=none forgery
            r_none = client.get(ep, headers={"Authorization": f"Bearer {alg_none_token}"})
            passed_none = r_none.status_code in {401, 403}
            scenarios.append(
                AuthScenarioResult(
                    scenario_id=next_id(),
                    rule_id="AUTH-004",
                    category="jwt_alg_none",
                    endpoint=ep,
                    passed=passed_none,
                    severity="critical",
                    actual_status_code=r_none.status_code,
                    title=(
                        f"{ep} rejects forged unsigned JWT (alg=none)"
                        if passed_none
                        else f"JWT signature bypass: {ep} accepted unsigned `alg: none` token!"
                    ),
                    detail=f"GET {ep} with alg=none JWT -> HTTP {r_none.status_code}.",
                    recommendation="Explicitly pin allowed JWT algorithms (e.g., `algorithms=['HS256']` or `['RS256']`) and never accept `none`.",
                )
            )

            # Tampered signature
            r_tamp = client.get(ep, headers={"Authorization": f"Bearer {tampered_token}"})
            passed_tamp = r_tamp.status_code in {401, 403}
            scenarios.append(
                AuthScenarioResult(
                    scenario_id=next_id(),
                    rule_id="AUTH-005",
                    category="jwt_tamper",
                    endpoint=ep,
                    passed=passed_tamp,
                    severity="critical",
                    actual_status_code=r_tamp.status_code,
                    title=(
                        f"{ep} rejects tampered JWT signature"
                        if passed_tamp
                        else f"JWT signature verification broken: {ep} accepted forged signature!"
                    ),
                    detail=f"GET {ep} with invalid JWT signature -> HTTP {r_tamp.status_code}.",
                    recommendation="Always verify cryptographic JWT signatures against a strong secret or public key.",
                )
            )

            # Expired token
            r_exp = client.get(ep, headers={"Authorization": f"Bearer {expired_token}"})
            passed_exp = r_exp.status_code in {401, 403}
            scenarios.append(
                AuthScenarioResult(
                    scenario_id=next_id(),
                    rule_id="AUTH-008",
                    category="jwt_expired",
                    endpoint=ep,
                    passed=passed_exp,
                    severity="high",
                    actual_status_code=r_exp.status_code,
                    title=(
                        f"{ep} rejects expired JWT"
                        if passed_exp
                        else f"Expired JWT accepted on {ep} (HTTP {r_exp.status_code})"
                    ),
                    detail=f"GET {ep} with expired JWT -> HTTP {r_exp.status_code}.",
                    recommendation="Enforce JWT `exp` claim verification on every authenticated request.",
                )
            )

        # 3. RBAC Privilege Escalation Test: normal user -> admin-only endpoint
        if active_user_token:
            for admin_ep in policy.admin_only_endpoints:
                r_priv = client.get(
                    admin_ep, headers={"Authorization": f"Bearer {active_user_token}"}
                )
                passed_rbac = r_priv.status_code == 403 or r_priv.status_code == 401
                scenarios.append(
                    AuthScenarioResult(
                        scenario_id=next_id(),
                        rule_id="AUTH-006",
                        category="rbac",
                        endpoint=admin_ep,
                        passed=passed_rbac,
                        severity="critical",
                        actual_status_code=r_priv.status_code,
                        title=(
                            f"RBAC prevents normal user from accessing {admin_ep}"
                            if passed_rbac
                            else f"Privilege escalation: normal user accessed admin endpoint {admin_ep} (HTTP {r_priv.status_code})"
                        ),
                        detail=f"Normal user GET {admin_ep} -> HTTP {r_priv.status_code}.",
                        recommendation="Enforce role-based access control (`require_role('admin')`) server-side on all admin endpoints.",
                    )
                )

        # 4. Object-Level Authorization (IDOR / BOLA): User A -> User B's resource
        if active_user_token:
            for idor in policy.idor_targets:
                r_idor = client.request(
                    idor.method,
                    idor.user_b_resource_path,
                    headers={"Authorization": f"Bearer {active_user_token}"},
                )
                passed_idor = r_idor.status_code in {401, 403, 404}
                scenarios.append(
                    AuthScenarioResult(
                        scenario_id=next_id(),
                        rule_id="AUTH-007",
                        category="idor",
                        endpoint=idor.user_b_resource_path,
                        method=idor.method,
                        passed=passed_idor,
                        severity="critical",
                        actual_status_code=r_idor.status_code,
                        title=(
                            f"Object-level authorization blocks User A from accessing User B's {idor.name}"
                            if passed_idor
                            else f"Broken Object-Level Authorization (IDOR): User A accessed User B's {idor.name} at {idor.user_b_resource_path} (HTTP {r_idor.status_code})"
                        ),
                        detail=f"User A {idor.method} {idor.user_b_resource_path} -> HTTP {r_idor.status_code}.",
                        recommendation="Verify resource ownership (`resource.owner_id == current_user.id`) on every object read/write operation.",
                    )
                )

        passed_count = sum(1 for s in scenarios if s.passed)
        return AuthAuditResult(
            target=target_label,
            runtime_executed=bool(scenarios),
            skip_reason=None if scenarios else "No protected/auth endpoints configured or discovered to test.",
            mode="policy_driven",
            scenarios=scenarios,
            passed_count=passed_count,
            failed_count=len(scenarios) - passed_count,
        )

    def _auto_build_policy_from_openapi(self, openapi_doc: dict[str, Any]) -> AuthTestPolicy:
        endpoints = parse_openapi_endpoints(openapi_doc)
        protected: list[str] = []
        admin_only: list[str] = []
        for ep in endpoints:
            if ep.method != "GET":
                continue
            resolved = _PATH_PARAM_RE.sub("1", ep.path)
            lower = ep.path.lower()
            if "/admin" in lower or "/internal" in lower:
                admin_only.append(resolved)
            elif ep.requires_auth or any(h in lower for h in _PROTECTED_HINTS):
                protected.append(resolved)
        return AuthTestPolicy(
            protected_endpoints=protected,
            admin_only_endpoints=admin_only,
        )

    def test_asgi_app(
        self,
        asgi_app: Any,
        *,
        policy: AuthTestPolicy | None = None,
        target_label: str = "in-process-asgi",
    ) -> AuthAuditResult:
        from fastapi.testclient import TestClient

        with TestClient(asgi_app, raise_server_exceptions=False) as client:
            if policy is not None:
                return self._run_policy(client, policy, target_label)
            openapi_doc = asgi_app.openapi() if hasattr(asgi_app, "openapi") else {}
            auto_policy = self._auto_build_policy_from_openapi(openapi_doc)
            res = self._run_policy(client, auto_policy, target_label)
            return res.model_copy(update={"mode": "auto_probe"})

    def test_project_asgi(
        self,
        project_root: Path,
        *,
        asgi_target: str | None = None,
        policy: AuthTestPolicy | None = None,
    ) -> AuthAuditResult:
        root_resolved = project_root.resolve()
        target = asgi_target or _discover_fastapi_asgi_target(root_resolved)
        if not target or ":" not in target:
            return AuthAuditResult(
                target=str(root_resolved),
                runtime_executed=False,
                skip_reason="No --api-url or auto-detected FastAPI ASGI app available for dynamic auth testing.",
            )
        mod_name, attr_name = target.split(":", 1)
        search_paths = [str(root_resolved)]
        if (root_resolved / "src").is_dir():
            search_paths.insert(0, str(root_resolved / "src"))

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
            return self.test_asgi_app(
                getattr(mod, attr_name),
                policy=policy,
                target_label=f"asgi://{target}",
            )
        except Exception as exc:
            return AuthAuditResult(
                target=f"asgi://{target}",
                runtime_executed=False,
                skip_reason=f"Failed to import ASGI target '{target}' for auth testing: {exc}",
            )
        finally:
            sys.path[:] = saved_path
            for loaded in list(sys.modules):
                if loaded not in saved_modules:
                    del sys.modules[loaded]

    def test_live_url(
        self,
        base_url: str,
        *,
        policy: AuthTestPolicy | None = None,
        timeout_seconds: float = 10.0,
    ) -> AuthAuditResult:
        try:
            with httpx.Client(base_url=base_url, timeout=timeout_seconds) as client:
                if policy is not None:
                    return self._run_policy(client, policy, base_url)
                spec_resp = client.get("/openapi.json")
                openapi_doc = spec_resp.json() if spec_resp.status_code == 200 else {}
                auto_policy = self._auto_build_policy_from_openapi(openapi_doc)
                res = self._run_policy(client, auto_policy, base_url)
                return res.model_copy(update={"mode": "auto_probe"})
        except Exception as exc:
            return AuthAuditResult(
                target=base_url,
                runtime_executed=False,
                skip_reason=f"Could not connect to '{base_url}' for dynamic auth testing: {exc}",
            )
