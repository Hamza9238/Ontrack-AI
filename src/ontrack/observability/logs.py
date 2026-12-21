"""Phase 8 Error Tracking & Logs Static + Runtime Analyzer (Layer 11)."""

from __future__ import annotations

import ast
import importlib
import logging
import os
from pathlib import Path
import re
import sys
from typing import Any

import httpx

from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.observability.models import (
    LogAuditResult,
    LogIssue,
    RuntimeLogProbeResult,
)
from ontrack.testing.api_engine import _discover_fastapi_asgi_target

_SENSITIVE_VAR_HINTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "credit_card",
    "card_number",
    "ssn",
    "private_key",
)
_LOG_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "critical", "exception", "log"})
_RUNTIME_SECRET_RE = re.compile(
    r"(?:password\s*[:=]\s*\S+|bearer\s+[a-zA-Z0-9._-]{8,}|sk_live_[0-9a-zA-Z]{10,}|AKIA[0-9A-Z]{16}|secret\s*[:=]\s*\S+)",
    re.IGNORECASE,
)


def _is_test_rel(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "spec", "benchmarks"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py")


def _expr_references_sensitive_name(node: ast.AST) -> str | None:
    """Return matching sensitive identifier name referenced inside a logging argument AST."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            low = sub.id.lower()
            if any(h in low for h in _SENSITIVE_VAR_HINTS):
                return sub.id
        elif isinstance(sub, ast.Attribute):
            low = sub.attr.lower()
            if any(h in low for h in _SENSITIVE_VAR_HINTS):
                return sub.attr
        elif isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Constant) and isinstance(sub.slice.value, str):
            low = sub.slice.value.lower()
            if any(h in low for h in _SENSITIVE_VAR_HINTS):
                return sub.slice.value
    return None


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


class RuntimeLogVerifier:
    """Probes live or ASGI services to verify request-ID correlation, error logging, and log scrubbing."""

    def _run_probes(
        self,
        client: httpx.Client,
        *,
        target_label: str,
        health_path: str = "/health",
        error_endpoint: str | None = None,
        captured_records: list[logging.LogRecord] | None = None,
    ) -> RuntimeLogProbeResult:
        issues: list[LogIssue] = []
        corr_id = "ontrack-corr-12345"
        traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        req_id_echoed = False
        trace_echoed = False

        try:
            r = client.get(
                health_path,
                headers={"X-Request-ID": corr_id, "traceparent": traceparent},
            )
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            if corr_id in hdrs.get("x-request-id", "") or corr_id in hdrs.get("x-correlation-id", ""):
                req_id_echoed = True
            if hdrs.get("traceparent") or hdrs.get("x-trace-id"):
                trace_echoed = True
        except Exception as exc:
            return RuntimeLogProbeResult(
                executed=False,
                target=target_label,
                skip_reason=f"Failed to reach {target_label}{health_path}: {exc}",
            )

        err_logged: bool | None = None
        stack_leaked = False
        if error_endpoint:
            before_count = len(captured_records) if captured_records is not None else 0
            er = client.get(error_endpoint, headers={"X-Request-ID": corr_id})
            if "traceback (most recent call last)" in er.text.lower():
                stack_leaked = True
                issues.append(
                    LogIssue(
                        rule_id="OBS-007",
                        severity="high",
                        category="stack_leak",
                        title=f"Raw stack trace exposed to client on {error_endpoint} (HTTP {er.status_code})",
                        description="Returning raw tracebacks to HTTP clients discloses internal paths, framework versions, and local variable details.",
                        endpoint=error_endpoint,
                        recommendation="Return a generic error payload with a correlation/request ID while logging the full stack trace server-side.",
                    )
                )
            if er.status_code >= 500 and captured_records is not None:
                new_recs = captured_records[before_count:]
                err_logged = any(
                    rec.levelno >= logging.ERROR or rec.exc_info is not None
                    for rec in new_recs
                )
                if not err_logged:
                    issues.append(
                        LogIssue(
                            rule_id="OBS-008",
                            severity="high",
                            category="exception_handling",
                            title=f"HTTP {er.status_code} on {error_endpoint} did not emit an ERROR log with exception context",
                            description=(
                                f"Endpoint '{error_endpoint}' returned HTTP {er.status_code}, but no ERROR-level "
                                "log record or exception stack trace was captured server-side."
                            ),
                            endpoint=error_endpoint,
                            recommendation="Log all 5xx exceptions with `logger.exception(...)` including request_id and trace_id.",
                        )
                    )

        sensitive_hits: list[str] = []
        if captured_records:
            for rec in captured_records:
                try:
                    msg = rec.getMessage()
                except Exception:
                    msg = str(rec.msg)
                if _RUNTIME_SECRET_RE.search(msg):
                    sensitive_hits.append(msg[:100])
            if sensitive_hits:
                issues.append(
                    LogIssue(
                        rule_id="OBS-002",
                        severity="critical",
                        category="pii_leak",
                        title=f"Sensitive credential/token emitted into runtime logs ({len(sensitive_hits)} occurrence(s))",
                        description="Runtime log capture detected password, bearer token, or secret literals in emitted log output.",
                        endpoint=health_path,
                        recommendation="Scrub/redact passwords, authorization headers, tokens, and PII in logging filters/processors.",
                    )
                )

        return RuntimeLogProbeResult(
            executed=True,
            target=target_label,
            request_id_echoed=req_id_echoed,
            trace_header_echoed=trace_echoed,
            captured_log_count=len(captured_records) if captured_records is not None else 0,
            error_endpoint_tested=error_endpoint,
            error_logged_with_context=err_logged,
            client_stack_trace_leaked=stack_leaked,
            sensitive_data_in_logs=sensitive_hits,
            issues=issues,
        )

    def probe_asgi_app(
        self,
        asgi_app: Any,
        *,
        health_path: str = "/health",
        error_endpoint: str | None = None,
        target_label: str = "in-process-asgi",
    ) -> RuntimeLogProbeResult:
        from fastapi.testclient import TestClient

        root_logger = logging.getLogger()
        prev_level = root_logger.level
        handler = _MemoryLogHandler()
        root_logger.setLevel(logging.DEBUG)
        root_logger.addHandler(handler)
        try:
            with TestClient(asgi_app, raise_server_exceptions=False) as client:
                return self._run_probes(
                    client,
                    target_label=target_label,
                    health_path=health_path,
                    error_endpoint=error_endpoint,
                    captured_records=handler.records,
                )
        finally:
            root_logger.removeHandler(handler)
            root_logger.setLevel(prev_level)

    def probe_project(
        self,
        project_root: Path,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        error_endpoint: str | None = None,
    ) -> RuntimeLogProbeResult:
        if api_url:
            try:
                with httpx.Client(base_url=api_url, timeout=8.0) as client:
                    return self._run_probes(
                        client,
                        target_label=api_url,
                        error_endpoint=error_endpoint,
                        captured_records=None,
                    )
            except Exception as exc:
                return RuntimeLogProbeResult(
                    executed=False,
                    target=api_url,
                    skip_reason=f"Could not connect to {api_url}: {exc}",
                )

        root = project_root.resolve()
        target = asgi_app or _discover_fastapi_asgi_target(root)
        if not target or ":" not in target:
            return RuntimeLogProbeResult(
                executed=False,
                target=str(root),
                skip_reason="No --api-url or auto-detected FastAPI ASGI app available for runtime log verification.",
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
            return self.probe_asgi_app(
                getattr(mod, attr_name),
                error_endpoint=error_endpoint,
                target_label=f"asgi://{target}",
            )
        except Exception as exc:
            return RuntimeLogProbeResult(
                executed=False,
                target=f"asgi://{target}",
                skip_reason=f"Failed to import ASGI target '{target}': {exc}",
            )
        finally:
            sys.path[:] = saved_path
            for loaded in list(sys.modules):
                if loaded not in saved_modules:
                    del sys.modules[loaded]


class LogObservabilityAnalyzer:
    """Static AST analyzer for structured logging, PII/secret leakage, exception diagnostics, and correlation IDs."""

    def analyze_static(self, project_root: Path) -> LogAuditResult:
        root = project_root.resolve()
        files_scanned = 0
        issues: list[LogIssue] = []

        has_structured = False
        has_error_agg = False
        has_correlation = False
        is_backend_service = False

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                if _is_test_rel(rel) or fpath.suffix.lower() != ".py":
                    continue
                try:
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                    tree = ast.parse(content, filename=rel)
                except (OSError, SyntaxError):
                    continue
                files_scanned += 1
                lower = content.lower()

                if any(k in content for k in ("FastAPI(", "APIRouter(", "Flask(")):
                    is_backend_service = True
                if any(k in lower for k in ("structlog", "pythonjsonlogger", "jsonformatter", "loguru", "json.dumps")):
                    if "log" in lower:
                        has_structured = True
                if any(k in lower for k in ("sentry_sdk", "rollbar", "bugsnag", "opentelemetry")):
                    has_error_agg = True
                if any(k in lower for k in ("x-request-id", "x-correlation-id", "request_id", "correlation_id", "traceparent", "trace_id")):
                    has_correlation = True

                for node in ast.walk(tree):
                    # 1. Logging or printing sensitive credentials / PII
                    if isinstance(node, ast.Call):
                        ln = getattr(node, "lineno", 1)
                        is_log_call = (
                            isinstance(node.func, ast.Attribute)
                            and node.func.attr in _LOG_METHODS
                            and any(
                                tok in (ast.unparse(node.func.value).lower() if hasattr(ast, "unparse") else "")
                                for tok in ("log", "logger", "logging")
                            )
                        )
                        is_print_call = isinstance(node.func, ast.Name) and node.func.id == "print"

                        if is_log_call or is_print_call:
                            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                                sensitive_name = _expr_references_sensitive_name(arg)
                                if sensitive_name:
                                    issues.append(
                                        LogIssue(
                                            rule_id="OBS-002",
                                            severity="high",
                                            category="pii_leak",
                                            title=f"Sensitive variable '{sensitive_name}' passed to log/print at {rel}:{ln}",
                                            description=(
                                                f"Logging statement at {rel}:{ln} references `{sensitive_name}`, "
                                                "risking credential or PII exposure in log aggregators."
                                            ),
                                            file_path=rel,
                                            line=ln,
                                            recommendation="Remove sensitive fields from log statements or apply a centralized log redaction filter.",
                                        )
                                    )
                                    break

                        if is_print_call and is_backend_service and not rel.endswith("cli.py"):
                            issues.append(
                                LogIssue(
                                    rule_id="OBS-003",
                                    severity="low",
                                    category="structured_logging",
                                    title=f"Bare `print()` used in backend module {rel}:{ln}",
                                    description="Using `print()` omits log levels, timestamps, and structured JSON fields.",
                                    file_path=rel,
                                    line=ln,
                                    recommendation="Replace `print()` with structured logging (`logging` JSON formatter or `structlog`).",
                                )
                            )

                    # 2. Broad `except Exception` without logging exception info (non-pass; pass is OBS-001)
                    if isinstance(node, ast.ExceptHandler):
                        if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                            continue
                        is_broad = node.type is None or (
                            isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}
                        )
                        if not is_broad:
                            continue
                        handler_src = ast.unparse(node).lower() if hasattr(ast, "unparse") else ""
                        re_raises = any(isinstance(sub, ast.Raise) for sub in ast.walk(node))
                        logs_error = any(
                            tok in handler_src
                            for tok in (".exception(", "exc_info=true", "capture_exception(", ".error(", ".critical(")
                        )
                        if not re_raises and not logs_error:
                            issues.append(
                                LogIssue(
                                    rule_id="OBS-006",
                                    severity="medium",
                                    category="exception_handling",
                                    title=f"Broad exception caught without logging stack trace at {rel}:{node.lineno}",
                                    description=(
                                        f"Exception handler at {rel}:{node.lineno} handles a broad exception without "
                                        "re-raising or calling `logger.exception(...)` / `exc_info=True`."
                                    ),
                                    file_path=rel,
                                    line=node.lineno,
                                    recommendation="Log caught exceptions with `logger.exception(...)` including request/trace correlation IDs.",
                                )
                            )

        if is_backend_service and not has_structured:
            issues.append(
                LogIssue(
                    rule_id="OBS-004",
                    severity="medium",
                    category="structured_logging",
                    title="No structured JSON logging library or formatter detected in backend service",
                    description="Backend service does not configure structured logging (`structlog`, JSON formatter, or `loguru`), hindering log search and aggregation.",
                    recommendation="Configure structured JSON logging with timestamp, level, service, request_id, and trace_id fields.",
                )
            )

        if is_backend_service and not has_correlation:
            issues.append(
                LogIssue(
                    rule_id="OBS-005",
                    severity="medium",
                    category="correlation",
                    title="No request/trace ID correlation middleware detected",
                    description="No `X-Request-ID`, `correlation_id`, or W3C `traceparent` propagation was found in backend code.",
                    recommendation="Add middleware that extracts/generates `X-Request-ID` and binds it to every log record and HTTP response.",
                )
            )

        return LogAuditResult(
            project_name=root.name,
            files_scanned=files_scanned,
            has_structured_logging=has_structured,
            has_error_aggregation=has_error_agg,
            has_request_correlation=has_correlation,
            issues=issues,
        )

    def audit(
        self,
        project_root: Path,
        *,
        api_url: str | None = None,
        asgi_app: str | None = None,
        error_endpoint: str | None = None,
    ) -> LogAuditResult:
        static_res = self.analyze_static(project_root)
        rt = RuntimeLogVerifier().probe_project(
            project_root,
            api_url=api_url,
            asgi_app=asgi_app,
            error_endpoint=error_endpoint,
        )
        return static_res.model_copy(
            update={
                "runtime": rt,
                "issues": static_res.issues + rt.issues,
            }
        )
