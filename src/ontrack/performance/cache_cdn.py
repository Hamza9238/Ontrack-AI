"""Phase 6 Caching & CDN Static and Runtime Analyzer (Layer 10)."""

from __future__ import annotations

import ast
import importlib
import os
from pathlib import Path
import sys
import time
from typing import Any

import httpx

from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.performance.models import (
    CacheAuditResult,
    CacheIssue,
    CacheProbeResult,
)
from ontrack.testing.api_engine import _discover_fastapi_asgi_target

_CACHE_OWNER_HINTS = ("redis", "cache", "memcache")
_PRIVATE_KEY_HINTS = ("account", "profile", "user", "order", "session", "billing", "invoice", "me", "cart")
_TTL_KW_NAMES = frozenset({"ex", "px", "exat", "pxat", "ttl", "timeout", "expire"})


def _is_test_rel(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "spec", "benchmarks"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py")


def _owner_looks_like_cache(call: ast.Call) -> bool:
    if not isinstance(call.func, ast.Attribute):
        return False
    owner_src = ast.unparse(call.func.value).lower() if hasattr(ast, "unparse") else ""
    return any(h in owner_src for h in _CACHE_OWNER_HINTS)


class CacheCdnAnalyzer:
    """Inspects Redis/cache code, CDN/Nginx configs, HTTP cache headers, and cross-user cache isolation."""

    def analyze_static(self, project_root: Path) -> tuple[int, list[CacheIssue]]:
        root = project_root.resolve()
        files_scanned = 0
        issues: list[CacheIssue] = []
        saw_cache_writes = False
        saw_cache_invalidation = False
        cache_write_files: list[str] = []

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                if _is_test_rel(rel):
                    continue

                name_lower = fname.lower()
                if name_lower == "nginx.conf" or name_lower.endswith(".nginx.conf"):
                    files_scanned += 1
                    try:
                        nginx_txt = fpath.read_text(encoding="utf-8", errors="replace").lower()
                    except OSError:
                        continue
                    if "gzip on" not in nginx_txt and "brotli on" not in nginx_txt:
                        issues.append(
                            CacheIssue(
                                rule_id="CACHE-004",
                                severity="medium",
                                category="compression",
                                title=f"HTTP response compression (gzip/brotli) not enabled in {rel}",
                                description=f"Nginx configuration '{rel}' does not enable `gzip on;` or `brotli on;`.",
                                file_path=rel,
                                recommendation="Enable `gzip on;` (and Brotli where supported) for compressible text/JSON/JS/CSS responses.",
                            )
                        )
                    continue

                if fpath.suffix.lower() != ".py":
                    continue
                try:
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                    tree = ast.parse(content, filename=rel)
                except (OSError, SyntaxError):
                    continue

                if not any(h in content.lower() for h in _CACHE_OWNER_HINTS):
                    continue
                files_scanned += 1

                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                        continue
                    if not _owner_looks_like_cache(node):
                        continue

                    method = node.func.attr.lower()
                    ln = getattr(node, "lineno", 1)

                    if method in {"delete", "unlink", "invalidate", "clear", "flushdb", "expire", "pexpire"}:
                        saw_cache_invalidation = True

                    if method in {"set", "setex", "set_json", "mset"}:
                        saw_cache_writes = True
                        if rel not in cache_write_files:
                            cache_write_files.append(rel)

                        # 1. Missing TTL on cache.set(key, value)
                        if method == "set":
                            kw_names = {kw.arg for kw in node.keywords if kw.arg}
                            has_ttl = bool(kw_names & _TTL_KW_NAMES) or len(node.args) >= 3
                            if not has_ttl:
                                issues.append(
                                    CacheIssue(
                                        rule_id="CACHE-001",
                                        severity="high",
                                        category="ttl",
                                        title=f"Cache write without expiration TTL at {rel}:{ln}",
                                        description=(
                                            f"Cache `.set()` at {rel}:{ln} specifies no TTL (`ex`/`px`/`ttl`), "
                                            "risking unbounded memory growth and permanently stale data."
                                        ),
                                        file_path=rel,
                                        line=ln,
                                        recommendation="Always set an explicit TTL (`ex=...` or `setex(...)`) with jitter to prevent cache stampedes.",
                                    )
                                )

                    # 2. Static (unscoped) cache key used for user/account/order data
                    if method in {"get", "set", "setex", "set_json"} and node.args:
                        key_arg = node.args[0]
                        if isinstance(key_arg, ast.Constant) and isinstance(key_arg.value, str):
                            key_val = key_arg.value.lower()
                            if any(hint in key_val for hint in _PRIVATE_KEY_HINTS):
                                issues.append(
                                    CacheIssue(
                                        rule_id="CACHE-002",
                                        severity="critical",
                                        category="key_isolation",
                                        title=f"User/private cache key '{key_arg.value}' lacks user identity scope at {rel}:{ln}",
                                        description=(
                                            f"Cache `{method}('{key_arg.value}', ...)` at {rel}:{ln} uses a static "
                                            "key string for user-scoped data without a user/tenant ID, risking "
                                            "serving one user's private account data to another user."
                                        ),
                                        file_path=rel,
                                        line=ln,
                                        recommendation="Namespace private cache keys with authenticated user/tenant ID (e.g., `f'account:{user_id}'`).",
                                    )
                                )

        if saw_cache_writes and not saw_cache_invalidation:
            issues.append(
                CacheIssue(
                    rule_id="CACHE-003",
                    severity="medium",
                    category="invalidation",
                    title="Cache writes detected without any cache invalidation logic",
                    description=(
                        f"Cache writes were found in {', '.join(cache_write_files[:5])}, "
                        "but no `.delete()`, `.expire()`, or `.invalidate()` calls were detected."
                    ),
                    file_path=cache_write_files[0] if cache_write_files else None,
                    recommendation="Implement explicit cache invalidation on writes/updates in addition to bounded TTLs.",
                )
            )

        return files_scanned, issues

    def _run_http_probes(
        self,
        client: httpx.Client,
        *,
        public_endpoint: str = "/health",
        private_endpoint: str | None = None,
        user_a_token: str | None = None,
        user_b_token: str | None = None,
    ) -> tuple[list[CacheProbeResult], list[CacheIssue]]:
        probes: list[CacheProbeResult] = []
        issues: list[CacheIssue] = []

        # 1. Repeated request + HTTP cache header & compression inspection
        t0 = time.perf_counter()
        r1 = client.get(public_endpoint, headers={"Accept-Encoding": "gzip, br"})
        cold_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        t1 = time.perf_counter()
        r2 = client.get(public_endpoint, headers={"Accept-Encoding": "gzip, br"})
        warm_ms = round((time.perf_counter() - t1) * 1000.0, 3)

        cc = r2.headers.get("cache-control", "")
        encoding = r2.headers.get("content-encoding", "")
        etag = r2.headers.get("etag", "")
        probes.append(
            CacheProbeResult(
                probe_id="CACHE-HTTP-001",
                endpoint=public_endpoint,
                passed=r2.status_code < 500,
                severity="info",
                title=f"Repeated request telemetry on {public_endpoint}",
                detail=f"cold={cold_ms}ms, warm={warm_ms}ms, Cache-Control='{cc or 'none'}', ETag='{etag or 'none'}', Content-Encoding='{encoding or 'none'}'",
                cold_ms=cold_ms,
                warm_ms=warm_ms,
                cache_control=cc,
                content_encoding=encoding,
            )
        )

        # Compression check on large responses (> 2 KB)
        if len(r2.content) > 2048 and not encoding:
            probes.append(
                CacheProbeResult(
                    probe_id="CACHE-006",
                    endpoint=public_endpoint,
                    passed=False,
                    severity="medium",
                    title=f"Large response ({len(r2.content)} bytes) returned uncompressed",
                    detail=f"Sent Accept-Encoding: gzip, br to {public_endpoint}; Content-Encoding was empty.",
                    content_encoding=encoding,
                )
            )
            issues.append(
                CacheIssue(
                    rule_id="CACHE-006",
                    severity="medium",
                    category="compression",
                    title=f"HTTP compression missing on {public_endpoint} ({len(r2.content)} bytes)",
                    description="Large HTTP responses were served uncompressed despite client Accept-Encoding support.",
                    endpoint=public_endpoint,
                    recommendation="Enable GZipMiddleware / Brotli compression at the application or CDN/proxy layer.",
                )
            )

        # 2. Private user cache isolation check (User A vs User B)
        if private_endpoint and user_a_token and user_b_token:
            ra = client.get(
                private_endpoint,
                headers={"Authorization": f"Bearer {user_a_token}"},
            )
            rb = client.get(
                private_endpoint,
                headers={"Authorization": f"Bearer {user_b_token}"},
            )
            cc_a = ra.headers.get("cache-control", "").lower()
            cc_b = rb.headers.get("cache-control", "").lower()
            public_private_leak = "public" in cc_a or "public" in cc_b
            identical_private_body = (
                ra.status_code == 200
                and rb.status_code == 200
                and bool(ra.text.strip())
                and ra.text == rb.text
            )
            leaked = public_private_leak or identical_private_body

            detail = (
                f"User A HTTP {ra.status_code} (len={len(ra.text)}, CC='{cc_a}') vs "
                f"User B HTTP {rb.status_code} (len={len(rb.text)}, CC='{cc_b}')."
            )
            probes.append(
                CacheProbeResult(
                    probe_id="CACHE-005",
                    endpoint=private_endpoint,
                    passed=not leaked,
                    severity="critical",
                    title=(
                        f"Private cache isolation verified on {private_endpoint}"
                        if not leaked
                        else f"Cross-user cache leak or public CDN caching of private data on {private_endpoint}!"
                    ),
                    detail=detail,
                    cache_control=cc_a or cc_b,
                )
            )
            if leaked:
                reason = (
                    "Authenticated responses declared `Cache-Control: public` (CDN shared-cache leak)."
                    if public_private_leak
                    else "Two distinct authenticated users received identical cached response bodies from the same private endpoint."
                )
                issues.append(
                    CacheIssue(
                        rule_id="CACHE-005",
                        severity="critical",
                        category="key_isolation",
                        title=f"Private user data leaked across cached responses on {private_endpoint}",
                        description=f"{reason} {detail}",
                        endpoint=private_endpoint,
                        recommendation="Include user/tenant identity in every cache key and return `Cache-Control: private, no-store` on authenticated responses.",
                    )
                )

        return probes, issues

    def audit_asgi_app(
        self,
        asgi_app: Any,
        *,
        project_root: Path | None = None,
        public_endpoint: str = "/health",
        private_endpoint: str | None = None,
        user_a_token: str | None = None,
        user_b_token: str | None = None,
    ) -> CacheAuditResult:
        from fastapi.testclient import TestClient

        files_scanned = 0
        static_issues: list[CacheIssue] = []
        if project_root is not None:
            files_scanned, static_issues = self.analyze_static(project_root)

        with TestClient(asgi_app, raise_server_exceptions=False) as client:
            probes, dyn_issues = self._run_http_probes(
                client,
                public_endpoint=public_endpoint,
                private_endpoint=private_endpoint,
                user_a_token=user_a_token,
                user_b_token=user_b_token,
            )

        return CacheAuditResult(
            project_name=project_root.name if project_root else "in-process-asgi",
            files_scanned=files_scanned,
            runtime_executed=True,
            probes=probes,
            issues=static_issues + dyn_issues,
        )

    def audit_project(
        self,
        project_root: Path,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        public_endpoint: str = "/health",
        private_endpoint: str | None = None,
        user_a_token: str | None = None,
        user_b_token: str | None = None,
    ) -> CacheAuditResult:
        root = project_root.resolve()
        files_scanned, static_issues = self.analyze_static(root)

        if api_url:
            try:
                with httpx.Client(base_url=api_url, timeout=10.0) as client:
                    probes, dyn_issues = self._run_http_probes(
                        client,
                        public_endpoint=public_endpoint,
                        private_endpoint=private_endpoint,
                        user_a_token=user_a_token,
                        user_b_token=user_b_token,
                    )
                return CacheAuditResult(
                    project_name=root.name,
                    files_scanned=files_scanned,
                    runtime_executed=True,
                    probes=probes,
                    issues=static_issues + dyn_issues,
                )
            except Exception as exc:
                return CacheAuditResult(
                    project_name=root.name,
                    files_scanned=files_scanned,
                    runtime_executed=False,
                    skip_reason=f"Could not connect to {api_url}: {exc}",
                    issues=static_issues,
                )

        target = asgi_app or _discover_fastapi_asgi_target(root)
        if not target or ":" not in target:
            return CacheAuditResult(
                project_name=root.name,
                files_scanned=files_scanned,
                runtime_executed=False,
                skip_reason="No --api-url or auto-detected FastAPI ASGI app available for live cache probing.",
                issues=static_issues,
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
            return self.audit_asgi_app(
                getattr(mod, attr_name),
                project_root=root,
                public_endpoint=public_endpoint,
                private_endpoint=private_endpoint,
                user_a_token=user_a_token,
                user_b_token=user_b_token,
            )
        except Exception as exc:
            return CacheAuditResult(
                project_name=root.name,
                files_scanned=files_scanned,
                runtime_executed=False,
                skip_reason=f"Failed to import ASGI target '{target}': {exc}",
                issues=static_issues,
            )
        finally:
            sys.path[:] = saved_path
            for loaded in list(sys.modules):
                if loaded not in saved_modules:
                    del sys.modules[loaded]
