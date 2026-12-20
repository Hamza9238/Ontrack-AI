"""Phase 4 Dynamic Application Security Testing (DAST) engine over ASGI or live HTTPX."""

from __future__ import annotations

import importlib
from pathlib import Path
import re
import sys
from typing import Any

import httpx

from ontrack.security.models import DastProbeResult, DastScanResult
from ontrack.testing.api_engine import (
    _discover_fastapi_asgi_target,
    parse_openapi_endpoints,
)

_SQL_ERROR_SIGNATURES = (
    "sqlite3.operationalerror",
    "psycopg2.",
    "psycopg.",
    "sqlalchemy.exc.",
    "syntax error at or near",
    "unterminated quoted string",
    "you have an error in your sql syntax",
    "ora-00933",
    "traceback (most recent call last)",
)

_XSS_CANARY = "<script>ontrack_xss_probe</script>"
_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")


class DastScanner:
    """Runs authorized dynamic security probes (headers, CORS, XSS, SQLi leakage, traversal, cookies)."""

    def _run_probes(
        self,
        client: httpx.Client,
        target_label: str,
        probe_paths: list[str],
        param_paths: list[str],
    ) -> DastScanResult:
        probes: list[DastProbeResult] = []
        base_path = probe_paths[0] if probe_paths else "/"

        # 1. Security Headers Check
        try:
            resp = client.get(base_path)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            required_headers = {
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY or SAMEORIGIN",
                "content-security-policy": "restrictive CSP policy",
            }
            missing = [h for h in required_headers if h not in headers_lower]
            # Allow CSP frame-ancestors to satisfy X-Frame-Options
            if "x-frame-options" in missing and "frame-ancestors" in headers_lower.get("content-security-policy", "").lower():
                missing.remove("x-frame-options")

            probes.append(
                DastProbeResult(
                    probe_id="DAST-HDR-001",
                    category="headers",
                    target_path=base_path,
                    passed=len(missing) == 0,
                    severity="medium",
                    status_code=resp.status_code,
                    title=(
                        "Baseline HTTP security headers present"
                        if not missing
                        else f"Missing HTTP security headers: {', '.join(missing)}"
                    ),
                    detail=(
                        f"Checked {base_path}; present={sorted(k for k in required_headers if k not in missing)}, "
                        f"missing={missing}."
                    ),
                    recommendation="Configure middleware/reverse proxy to emit X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Content-Security-Policy, and HSTS (HTTPS).",
                )
            )

            # 2. Cookie Hardening Check
            set_cookies = resp.headers.get_list("set-cookie")
            if set_cookies:
                weak_cookies: list[str] = []
                for ck in set_cookies:
                    ck_lower = ck.lower()
                    if "httponly" not in ck_lower or "samesite" not in ck_lower:
                        weak_cookies.append(ck.split(";", 1)[0])
                probes.append(
                    DastProbeResult(
                        probe_id="DAST-COOKIE-001",
                        category="cookies",
                        target_path=base_path,
                        passed=len(weak_cookies) == 0,
                        severity="medium",
                        status_code=resp.status_code,
                        title=(
                            "Response cookies enforce HttpOnly and SameSite flags"
                            if not weak_cookies
                            else f"Cookies missing HttpOnly/SameSite flags: {', '.join(weak_cookies)}"
                        ),
                        detail=f"Inspected {len(set_cookies)} Set-Cookie header(s).",
                        recommendation="Set `HttpOnly`, `Secure`, and `SameSite=Lax` (or `Strict`) on all session/auth cookies.",
                    )
                )
        except Exception as exc:
            probes.append(
                DastProbeResult(
                    probe_id="DAST-HDR-001",
                    category="headers",
                    target_path=base_path,
                    passed=False,
                    severity="medium",
                    title="Security header probe failed",
                    detail=f"Request error: {exc}",
                )
            )

        # 3. Malicious CORS Origin Reflection Probe
        evil_origin = "https://evil-attacker.example"
        try:
            cors_resp = client.get(base_path, headers={"Origin": evil_origin})
            acao = cors_resp.headers.get("access-control-allow-origin", "")
            acac = cors_resp.headers.get("access-control-allow-credentials", "").lower()
            vulnerable_cors = (acao in {evil_origin, "*"}) and (acac == "true")
            probes.append(
                DastProbeResult(
                    probe_id="DAST-CORS-001",
                    category="cors",
                    target_path=base_path,
                    passed=not vulnerable_cors,
                    severity="high",
                    status_code=cors_resp.status_code,
                    title=(
                        "CORS rejects untrusted origin with credentials"
                        if not vulnerable_cors
                        else "CORS reflects/allows untrusted origin with Access-Control-Allow-Credentials: true"
                    ),
                    detail=f"Sent Origin: {evil_origin} -> ACAO='{acao}', ACAC='{acac}'.",
                    recommendation="Never reflect arbitrary Origin headers or pair '*' with allow_credentials=True; enforce a strict allowlist.",
                )
            )
        except Exception as exc:
            probes.append(
                DastProbeResult(
                    probe_id="DAST-CORS-001",
                    category="cors",
                    target_path=base_path,
                    passed=False,
                    severity="high",
                    title="CORS probe error",
                    detail=str(exc),
                )
            )

        # 4. Reflected XSS Probe
        try:
            xss_resp = client.get(base_path, params={"q": _XSS_CANARY, "search": _XSS_CANARY})
            ctype = xss_resp.headers.get("content-type", "").lower()
            reflected_html = "text/html" in ctype and _XSS_CANARY in xss_resp.text
            probes.append(
                DastProbeResult(
                    probe_id="DAST-XSS-001",
                    category="xss",
                    target_path=base_path,
                    passed=not reflected_html,
                    severity="high",
                    status_code=xss_resp.status_code,
                    title=(
                        "No unescaped XSS reflection in HTML response"
                        if not reflected_html
                        else f"Unescaped XSS payload reflected in HTML response on {base_path}"
                    ),
                    detail=f"Content-Type='{ctype}', reflected={reflected_html}.",
                    recommendation="Contextually escape all untrusted output in HTML templates and enforce a strict CSP.",
                )
            )
        except Exception as exc:
            probes.append(
                DastProbeResult(
                    probe_id="DAST-XSS-001",
                    category="xss",
                    target_path=base_path,
                    passed=False,
                    severity="high",
                    title="XSS probe error",
                    detail=str(exc),
                )
            )

        # 5. SQLi Error & Stack Trace Disclosure Probe
        sqli_target = param_paths[0] if param_paths else base_path
        sqli_resolved = _PATH_PARAM_RE.sub("' OR '1'='1", sqli_target)
        try:
            sqli_resp = client.get(sqli_resolved, params={"id": "' OR '1'='1"})
            body_lower = sqli_resp.text.lower()
            matched_sig = next((s for s in _SQL_ERROR_SIGNATURES if s in body_lower), None)
            leaked = matched_sig is not None or sqli_resp.status_code >= 500
            probes.append(
                DastProbeResult(
                    probe_id="DAST-SQLI-001",
                    category="sqli",
                    target_path=sqli_resolved,
                    passed=not leaked,
                    severity="critical",
                    status_code=sqli_resp.status_code,
                    title=(
                        "SQLi probe did not trigger 5xx crash or DB error leakage"
                        if not leaked
                        else f"SQLi probe triggered HTTP {sqli_resp.status_code} or DB/traceback error leakage"
                    ),
                    detail=f"Matched signature: {matched_sig or 'none'} (HTTP {sqli_resp.status_code}).",
                    recommendation="Use parameterized SQL queries and suppress raw database exceptions/tracebacks in HTTP responses.",
                )
            )
        except Exception as exc:
            probes.append(
                DastProbeResult(
                    probe_id="DAST-SQLI-001",
                    category="sqli",
                    target_path=sqli_resolved,
                    passed=False,
                    severity="critical",
                    title="SQLi probe error",
                    detail=str(exc),
                )
            )

        # 6. Path Traversal Probe
        try:
            trav_resp = client.get("/..%2F..%2F..%2Fetc%2Fpasswd")
            exposed = "root:x:0:0" in trav_resp.text or trav_resp.status_code >= 500
            probes.append(
                DastProbeResult(
                    probe_id="DAST-TRAV-001",
                    category="path_traversal",
                    target_path="/..%2F..%2F..%2Fetc%2Fpasswd",
                    passed=not exposed,
                    severity="high",
                    status_code=trav_resp.status_code,
                    title=(
                        "Path traversal probe safely rejected"
                        if not exposed
                        else "Path traversal probe exposed sensitive content or crashed server"
                    ),
                    detail=f"HTTP {trav_resp.status_code}.",
                    recommendation="Validate and canonicalize file paths against an explicit base directory allowlist.",
                )
            )
        except Exception as exc:
            probes.append(
                DastProbeResult(
                    probe_id="DAST-TRAV-001",
                    category="path_traversal",
                    target_path="/..%2F..%2F..%2Fetc%2Fpasswd",
                    passed=False,
                    severity="high",
                    title="Path traversal probe error",
                    detail=str(exc),
                )
            )

        passed_count = sum(1 for p in probes if p.passed)
        return DastScanResult(
            target=target_label,
            runtime_executed=True,
            probes=probes,
            passed_count=passed_count,
            failed_count=len(probes) - passed_count,
        )

    def scan_asgi_app(self, asgi_app: Any, target_label: str = "in-process-asgi") -> DastScanResult:
        from fastapi.testclient import TestClient

        with TestClient(asgi_app, raise_server_exceptions=False) as client:
            probe_paths: list[str] = []
            param_paths: list[str] = []
            if hasattr(asgi_app, "openapi"):
                endpoints = parse_openapi_endpoints(asgi_app.openapi())
                for ep in endpoints:
                    if ep.method == "GET":
                        if ep.path_params:
                            param_paths.append(ep.path)
                        else:
                            probe_paths.append(ep.path)
            if not probe_paths:
                probe_paths = ["/"]
            return self._run_probes(client, target_label, probe_paths, param_paths)

    def scan_project_asgi(self, project_root: Path, asgi_target: str | None = None) -> DastScanResult:
        root_resolved = project_root.resolve()
        target = asgi_target or _discover_fastapi_asgi_target(root_resolved)
        if not target or ":" not in target:
            return DastScanResult(
                target=str(root_resolved),
                runtime_executed=False,
                skip_reason="No live --api-url or auto-detected FastAPI ASGI app available for DAST.",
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
            return self.scan_asgi_app(getattr(mod, attr_name), target_label=f"asgi://{target}")
        except Exception as exc:
            return DastScanResult(
                target=f"asgi://{target}",
                runtime_executed=False,
                skip_reason=f"Failed to load ASGI target '{target}' for DAST: {exc}",
            )
        finally:
            sys.path[:] = saved_path
            for loaded in list(sys.modules):
                if loaded not in saved_modules:
                    del sys.modules[loaded]

    def scan_live_url(self, base_url: str, timeout_seconds: float = 10.0) -> DastScanResult:
        try:
            with httpx.Client(base_url=base_url, timeout=timeout_seconds) as client:
                probe_paths = ["/"]
                param_paths: list[str] = []
                spec_resp = client.get("/openapi.json")
                if spec_resp.status_code == 200:
                    try:
                        endpoints = parse_openapi_endpoints(spec_resp.json())
                        get_simple = [ep.path for ep in endpoints if ep.method == "GET" and not ep.path_params]
                        param_paths = [ep.path for ep in endpoints if ep.method == "GET" and ep.path_params]
                        if get_simple:
                            probe_paths = get_simple
                    except Exception:
                        pass
                return self._run_probes(client, base_url, probe_paths, param_paths)
        except Exception as exc:
            return DastScanResult(
                target=base_url,
                runtime_executed=False,
                skip_reason=f"Could not connect to '{base_url}' for DAST: {exc}",
            )
