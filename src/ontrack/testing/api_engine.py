"""Phase 3 API Testing Engine: OpenAPI discovery, test generation, schema validation, and ASGI/HTTPX execution."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
import re
import sys
import time
from typing import Any

import httpx
import yaml

from ontrack.testing.models import (
    ApiAuditSummary,
    ApiEndpointSpec,
    ApiTestCase,
    ApiTestResult,
)

_HTTP_METHODS = ("get", "post", "put", "patch", "delete")
_PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")
_SENSITIVE_PATH_HINTS = ("/admin", "/internal", "/debug", "/superuser", "/billing")


def _resolve_ref(schema: dict[str, Any], root_doc: dict[str, Any]) -> dict[str, Any]:
    """Resolve local JSON Pointer `$ref` inside an OpenAPI document."""
    if not isinstance(schema, dict):
        return {}
    ref = schema.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return schema
    node: Any = root_doc
    for part in ref[2:].split("/"):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return schema
    return node if isinstance(node, dict) else schema


def validate_json_against_schema(
    data: Any,
    schema: dict[str, Any],
    root_doc: dict[str, Any],
    path: str = "$",
) -> list[str]:
    """Validate response JSON against an OpenAPI JSON Schema subset."""
    errors: list[str] = []
    if not schema:
        return errors
    resolved = _resolve_ref(schema, root_doc)
    expected_type = resolved.get("type")

    type_map: dict[str, tuple[type, ...]] = {
        "object": (dict,),
        "array": (list,),
        "string": (str,),
        "integer": (int,),
        "number": (int, float),
        "boolean": (bool,),
    }
    if expected_type in type_map:
        # In Python, bool is a subclass of int; prevent bool matching integer/number
        if expected_type in {"integer", "number"} and isinstance(data, bool):
            errors.append(f"{path}: expected {expected_type}, got boolean")
            return errors
        if not isinstance(data, type_map[expected_type]):
            errors.append(f"{path}: expected {expected_type}, got {type(data).__name__}")
            return errors

    if expected_type == "object" and isinstance(data, dict):
        for req_key in resolved.get("required", []) or []:
            if req_key not in data:
                errors.append(f"{path}: missing required field '{req_key}'")
        props = resolved.get("properties", {}) or {}
        for prop_name, prop_schema in props.items():
            if prop_name in data and isinstance(prop_schema, dict):
                errors.extend(
                    validate_json_against_schema(
                        data[prop_name], prop_schema, root_doc, f"{path}.{prop_name}"
                    )
                )
    elif expected_type == "array" and isinstance(data, list):
        item_schema = resolved.get("items")
        if isinstance(item_schema, dict) and data:
            errors.extend(
                validate_json_against_schema(data[0], item_schema, root_doc, f"{path}[0]")
            )

    return errors


def parse_openapi_endpoints(openapi_doc: dict[str, Any]) -> list[ApiEndpointSpec]:
    """Extract normalized ApiEndpointSpec entries from an OpenAPI 3.x document."""
    endpoints: list[ApiEndpointSpec] = []
    paths = openapi_doc.get("paths", {})
    if not isinstance(paths, dict):
        return endpoints

    global_security = bool(openapi_doc.get("security"))

    for route_path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        for method in _HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue

            params = list(path_item.get("parameters", []) or []) + list(
                op.get("parameters", []) or []
            )
            path_params = list(_PATH_PARAM_RE.findall(route_path))
            query_params: list[str] = []
            for p in params:
                if isinstance(p, dict):
                    p_in = p.get("in")
                    p_name = str(p.get("name", ""))
                    if p_in == "query" and p_name:
                        query_params.append(p_name)
                    elif p_in == "path" and p_name and p_name not in path_params:
                        path_params.append(p_name)

            req_schema: dict[str, Any] = {}
            req_body = op.get("requestBody", {})
            if isinstance(req_body, dict):
                content = req_body.get("content", {})
                if isinstance(content, dict) and "application/json" in content:
                    raw_schema = content["application/json"].get("schema", {})
                    if isinstance(raw_schema, dict):
                        req_schema = _resolve_ref(raw_schema, openapi_doc)

            resp_schemas: dict[str, dict[str, Any]] = {}
            responses = op.get("responses", {})
            if isinstance(responses, dict):
                for status_code, resp_def in responses.items():
                    if not isinstance(resp_def, dict):
                        continue
                    content = resp_def.get("content", {})
                    if isinstance(content, dict) and "application/json" in content:
                        raw_schema = content["application/json"].get("schema", {})
                        if isinstance(raw_schema, dict):
                            resp_schemas[str(status_code)] = _resolve_ref(
                                raw_schema, openapi_doc
                            )

            op_sec = op.get("security")
            is_sensitive_path = any(h in route_path.lower() for h in _SENSITIVE_PATH_HINTS)
            requires_auth = bool(op_sec) or (global_security and op_sec is None) or is_sensitive_path

            endpoints.append(
                ApiEndpointSpec(
                    method=method.upper(),
                    path=route_path,
                    operation_id=str(op.get("operationId", "")),
                    summary=str(op.get("summary", "")),
                    requires_auth=requires_auth,
                    path_params=path_params,
                    query_params=query_params,
                    request_schema=req_schema,
                    response_schemas=resp_schemas,
                )
            )
    return endpoints


def generate_api_test_cases(endpoints: list[ApiEndpointSpec]) -> list[ApiTestCase]:
    """Auto-generate happy path, unauthorized access, invalid payload, and boundary test cases."""
    cases: list[ApiTestCase] = []
    idx = 0

    def next_id() -> str:
        nonlocal idx
        idx += 1
        return f"API-TC-{idx:03d}"

    for ep in endpoints:
        resolved_sample = _PATH_PARAM_RE.sub("1", ep.path)

        # 1. Unauthorized access check on protected or admin routes
        if ep.requires_auth:
            cases.append(
                ApiTestCase(
                    case_id=next_id(),
                    kind="unauthorized_access",
                    method=ep.method,
                    path=ep.path,
                    resolved_path=resolved_sample,
                    expected_status_codes=[401, 403],
                    payload={} if ep.method in {"POST", "PUT", "PATCH"} else None,
                    description=f"Verify {ep.method} {ep.path} rejects unauthenticated requests.",
                )
            )

        # 2. Happy-path / availability probe for GET endpoints
        if ep.method == "GET" and not ep.requires_auth:
            cases.append(
                ApiTestCase(
                    case_id=next_id(),
                    kind="happy_path",
                    method="GET",
                    path=ep.path,
                    resolved_path=resolved_sample,
                    expected_status_codes=[200, 204, 404],
                    description=f"Verify GET {ep.path} responds cleanly and conforms to schema.",
                )
            )

        # 3. Invalid payload / input validation test for mutating JSON endpoints
        if ep.method in {"POST", "PUT", "PATCH"} and ep.request_schema:
            cases.append(
                ApiTestCase(
                    case_id=next_id(),
                    kind="invalid_payload",
                    method=ep.method,
                    path=ep.path,
                    resolved_path=resolved_sample,
                    expected_status_codes=[400, 401, 403, 422],
                    payload={"__ontrack_unexpected_field__": ["invalid", None]},
                    description=f"Verify {ep.method} {ep.path} rejects malformed/invalid JSON payload.",
                )
            )

        # 4. Boundary / injection-shaped path parameter probe
        if ep.path_params:
            boundary_path = _PATH_PARAM_RE.sub("1' OR '1'='1", ep.path)
            cases.append(
                ApiTestCase(
                    case_id=next_id(),
                    kind="boundary_probe",
                    method=ep.method,
                    path=ep.path,
                    resolved_path=boundary_path,
                    expected_status_codes=[200, 400, 401, 403, 404, 422],
                    payload={} if ep.method in {"POST", "PUT", "PATCH"} else None,
                    description=f"Verify {ep.method} {ep.path} handles boundary/special characters without 5xx crash.",
                )
            )

    return cases


def _discover_fastapi_asgi_target(project_root: Path) -> str | None:
    """Heuristically locate a FastAPI `app = FastAPI(...)` module target like `app.main:app`."""
    candidates = [
        ("app/main.py", "app.main:app"),
        ("src/main.py", "main:app"),
        ("main.py", "main:app"),
        ("app.py", "app:app"),
        ("api/main.py", "api.main:app"),
    ]
    for rel, target in candidates:
        fpath = project_root / rel
        if fpath.is_file():
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "FastAPI(" in text:
                return target
    return None


class ApiTestingEngine:
    """Discovers API contracts and runs generated functional/boundary/authz tests via HTTPX or ASGI."""

    def _execute_cases(
        self,
        client: httpx.Client,
        endpoints: list[ApiEndpointSpec],
        openapi_doc: dict[str, Any],
        target_label: str,
        openapi_source: str,
    ) -> ApiAuditSummary:
        cases = generate_api_test_cases(endpoints)
        ep_by_key = {(ep.method, ep.path): ep for ep in endpoints}
        results: list[ApiTestResult] = []

        passed = 0
        failed = 0
        server_errors = 0
        unauth_exposures = 0
        schema_violations = 0

        for case in cases:
            t0 = time.monotonic()
            status_code: int | None = None
            schema_errors: list[str] = []
            failure_reason = ""
            preview = ""
            ok = False

            try:
                req_kwargs: dict[str, Any] = {
                    "headers": case.headers,
                    "params": case.query_params,
                }
                if case.payload is not None:
                    req_kwargs["json"] = case.payload

                resp = client.request(case.method, case.resolved_path, **req_kwargs)
                status_code = resp.status_code
                preview = resp.text[:300]

                if status_code >= 500:
                    server_errors += 1
                    failure_reason = f"Unhandled server error HTTP {status_code}."
                elif case.kind == "unauthorized_access" and status_code < 400:
                    unauth_exposures += 1
                    failure_reason = (
                        f"Protected/sensitive endpoint returned HTTP {status_code} without authentication."
                    )
                elif case.expected_status_codes and status_code not in case.expected_status_codes:
                    failure_reason = (
                        f"Expected HTTP status in {case.expected_status_codes}, got {status_code}."
                    )
                else:
                    ok = True

                # Validate JSON response schema on 2xx responses if defined in OpenAPI
                if ok and 200 <= status_code < 300:
                    ep = ep_by_key.get((case.method, case.path))
                    if ep:
                        resp_schema = ep.response_schemas.get(str(status_code))
                        if resp_schema:
                            try:
                                body_json = resp.json()
                                schema_errors = validate_json_against_schema(
                                    body_json, resp_schema, openapi_doc
                                )
                                if schema_errors:
                                    ok = False
                                    schema_violations += 1
                                    failure_reason = f"Response schema mismatch: {'; '.join(schema_errors[:3])}"
                            except Exception:
                                ok = False
                                schema_violations += 1
                                failure_reason = "Expected JSON response matching OpenAPI schema, got non-JSON body."
            except Exception as exc:
                failure_reason = f"HTTP request error: {exc}"

            duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
            if ok:
                passed += 1
            else:
                failed += 1

            results.append(
                ApiTestResult(
                    case=case,
                    passed=ok,
                    actual_status_code=status_code,
                    duration_ms=duration_ms,
                    schema_errors=schema_errors,
                    failure_reason=failure_reason,
                    response_preview=preview,
                )
            )

        return ApiAuditSummary(
            target=target_label,
            openapi_source=openapi_source,
            endpoints_discovered=endpoints,
            results=results,
            passed_count=passed,
            failed_count=failed,
            server_error_count=server_errors,
            unauthorized_exposure_count=unauth_exposures,
            schema_violation_count=schema_violations,
            runtime_executed=True,
        )

    def test_asgi_app(
        self,
        asgi_app: Any,
        *,
        target_label: str = "in-process-asgi",
    ) -> ApiAuditSummary:
        """Execute generated API tests directly against a FastAPI/Starlette ASGI app."""
        from fastapi.testclient import TestClient

        with TestClient(asgi_app, raise_server_exceptions=False) as client:
            openapi_doc: dict[str, Any] = {}
            openapi_source = "asgi:openapi()"
            if hasattr(asgi_app, "openapi"):
                openapi_doc = asgi_app.openapi()
            else:
                resp = client.get("/openapi.json")
                if resp.status_code == 200:
                    openapi_doc = resp.json()
                    openapi_source = "asgi:/openapi.json"

            endpoints = parse_openapi_endpoints(openapi_doc)
            return self._execute_cases(
                client, endpoints, openapi_doc, target_label, openapi_source
            )

    def test_project_asgi(
        self,
        project_root: Path,
        asgi_target: str | None = None,
    ) -> ApiAuditSummary:
        """Import a FastAPI ASGI app from a local project and test all discovered endpoints."""
        root_resolved = project_root.resolve()
        target = asgi_target or _discover_fastapi_asgi_target(root_resolved)
        if not target or ":" not in target:
            return ApiAuditSummary(
                target=str(root_resolved),
                runtime_executed=False,
                skip_reason=(
                    "No FastAPI ASGI entry point auto-detected and no --api-url or --asgi-app supplied."
                ),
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
            # Clear potentially colliding top-level package names before import
            top_pkg = mod_name.split(".")[0]
            for loaded_name in list(sys.modules):
                if loaded_name == top_pkg or loaded_name.startswith(f"{top_pkg}."):
                    del sys.modules[loaded_name]

            module = importlib.import_module(mod_name)
            asgi_app = getattr(module, attr_name)
            return self.test_asgi_app(asgi_app, target_label=f"asgi://{target}")
        except Exception as exc:
            return ApiAuditSummary(
                target=f"asgi://{target}",
                runtime_executed=False,
                skip_reason=f"Failed to import ASGI target '{target}': {exc}",
            )
        finally:
            sys.path[:] = saved_path
            # Cleanly restore sys.modules to avoid cross-project module leakage
            for loaded_name in list(sys.modules):
                if loaded_name not in saved_modules:
                    del sys.modules[loaded_name]

    def test_live_url(
        self,
        base_url: str,
        *,
        openapi_path: Path | None = None,
        timeout_seconds: float = 10.0,
    ) -> ApiAuditSummary:
        """Execute generated API tests against a running HTTP server using HTTPX."""
        openapi_doc: dict[str, Any] = {}
        openapi_source = ""

        if openapi_path is not None and openapi_path.exists():
            raw = openapi_path.read_text(encoding="utf-8", errors="replace")
            openapi_doc = (
                json.loads(raw)
                if openapi_path.suffix.lower() == ".json"
                else (yaml.safe_load(raw) or {})
            )
            openapi_source = str(openapi_path)

        try:
            with httpx.Client(base_url=base_url, timeout=timeout_seconds) as client:
                if not openapi_doc:
                    resp = client.get("/openapi.json")
                    if resp.status_code != 200:
                        return ApiAuditSummary(
                            target=base_url,
                            runtime_executed=False,
                            skip_reason=f"Could not fetch OpenAPI spec at {base_url}/openapi.json (HTTP {resp.status_code}).",
                        )
                    openapi_doc = resp.json()
                    openapi_source = f"{base_url.rstrip('/')}/openapi.json"

                endpoints = parse_openapi_endpoints(openapi_doc)
                return self._execute_cases(
                    client, endpoints, openapi_doc, base_url, openapi_source
                )
        except Exception as exc:
            return ApiAuditSummary(
                target=base_url,
                runtime_executed=False,
                skip_reason=f"Failed to connect to API at '{base_url}': {exc}",
            )
