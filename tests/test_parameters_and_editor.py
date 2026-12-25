"""Tests for auto/manual layer selection, adjustable per-layer parameters, LSP server, MCP server, and editor bundles."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from typer.testing import CliRunner

from ontrack.cli import app as cli_app
from ontrack.domain.layers import LAYER_CATALOG, EngineeringLayer
from ontrack.domain.models import LayerStatus
from ontrack.domain.parameters import (
    AuditRunConfig,
    export_parameter_catalog,
    get_parameter_specs,
    merge_layer_parameters,
    parse_param_overrides,
)
from ontrack.lsp.server import OnTrackLanguageServer, path_to_uri
from ontrack.mcp.server import OnTrackMCPServer
from ontrack.orchestrator.engine import AuditOrchestrator, run_audit
from ontrack.web.app import create_app
from ontrack.web.config import WebSettings

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_DIR = REPO_ROOT / "benchmarks" / "vulnerable_shop"
runner = CliRunner()


def test_parameter_catalog_covers_all_14_layers_and_validates_bounds() -> None:
    catalog = export_parameter_catalog()
    assert len(catalog) == 14
    for defn in LAYER_CATALOG:
        specs = get_parameter_specs(defn.layer)
        assert len(specs) >= 3, f"Layer {defn.layer} should expose >= 3 adjustable parameters"

    parsed = parse_param_overrides(
        [
            "testing.min_coverage_pct=85",
            "hosting_cloud.require_healthcheck=false",
            "scaling.base_concurrency=8",
            "frontend.viewports=desktop,tablet,mobile",
        ]
    )
    assert parsed[EngineeringLayer.TESTING]["min_coverage_pct"] == 85.0
    assert parsed[EngineeringLayer.HOSTING_CLOUD]["require_healthcheck"] is False
    assert parsed[EngineeringLayer.SCALING]["base_concurrency"] == 8
    assert parsed[EngineeringLayer.FRONTEND]["viewports"] == ["desktop", "tablet", "mobile"]

    with pytest.raises(ValueError):
        merge_layer_parameters(EngineeringLayer.TESTING, {"min_coverage_pct": 150.0})
    with pytest.raises(ValueError):
        merge_layer_parameters(EngineeringLayer.SECURITY, {"nonexistent_param": True})


def test_auto_detection_and_manual_layer_selection() -> None:
    orch = AuditOrchestrator()
    det = orch.detect_workspace_layers(BENCHMARK_DIR)
    assert len(det.layers) == 14
    assert EngineeringLayer.SECURITY in det.detected_layers
    assert EngineeringLayer.HOSTING_CLOUD in det.detected_layers
    assert EngineeringLayer.FRONTEND in det.skipped_layers
    assert EngineeringLayer.CACHING_CDN in det.skipped_layers

    # Manual mode tests ONLY selected layers; others are honestly marked NOT_TESTED
    manual_cfg = AuditRunConfig(
        selection_mode="manual",
        selected_layers=[EngineeringLayer.SECURITY, EngineeringLayer.HOSTING_CLOUD],
    )
    report = run_audit(BENCHMARK_DIR, run_config=manual_cfg)
    assert report.execution_plan.selection_mode == "manual"
    finding_layers = {f.layer for f in report.findings}
    assert finding_layers == {EngineeringLayer.SECURITY, EngineeringLayer.HOSTING_CLOUD}

    by_layer = {la.layer: la for la in report.layer_assessments}
    assert by_layer[EngineeringLayer.SECURITY].status == LayerStatus.FAIL
    assert by_layer[EngineeringLayer.AUTH_PERMISSIONS].status == LayerStatus.NOT_TESTED
    assert "Skipped by manual layer selection" in by_layer[EngineeringLayer.AUTH_PERMISSIONS].status_reason


def test_adjusting_layer_parameters_changes_real_test_behavior() -> None:
    # Disable three Dockerfile rules via adjustable Hosting/Cloud parameters
    custom_cfg = AuditRunConfig(
        selection_mode="manual",
        selected_layers=[EngineeringLayer.HOSTING_CLOUD, EngineeringLayer.ERROR_TRACKING_LOGS],
        layer_parameters={
            EngineeringLayer.HOSTING_CLOUD: {
                "disallow_root_container": False,
                "require_healthcheck": False,
                "disallow_latest_tag": False,
                "require_resource_limits": True,
            },
            EngineeringLayer.ERROR_TRACKING_LOGS: {
                "detect_swallowed_exceptions": False,
            },
        },
    )
    report = run_audit(BENCHMARK_DIR, run_config=custom_cfg)
    rule_ids = {f.rule_id for f in report.findings}
    assert "INFRA-001" not in rule_ids
    assert "INFRA-002" not in rule_ids
    assert "INFRA-003" not in rule_ids
    assert "INFRA-004" in rule_ids  # require_resource_limits remained True
    assert "OBS-001" not in rule_ids  # detect_swallowed_exceptions set to False

    by_layer = {la.layer: la for la in report.layer_assessments}
    assert by_layer[EngineeringLayer.HOSTING_CLOUD].parameters_used["require_healthcheck"] is False
    assert by_layer[EngineeringLayer.HOSTING_CLOUD].parameters_used["require_resource_limits"] is True


def test_lsp_server_diagnostics_code_actions_and_live_config() -> None:
    server = OnTrackLanguageServer()

    init_out = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"rootUri": path_to_uri(BENCHMARK_DIR)},
        }
    )
    assert len(init_out) == 1
    caps = init_out[0]["result"]["capabilities"]
    assert "ontrack.detectLayers" in caps["executeCommandProvider"]["commands"]

    # `initialized` triggers initial workspace audit and emits inline diagnostics
    diag_notifs = server.handle_message({"jsonrpc": "2.0", "method": "initialized", "params": {}})
    assert any(n.get("method") == "textDocument/publishDiagnostics" for n in diag_notifs)
    auth_uri = path_to_uri(BENCHMARK_DIR / "app" / "auth.py")
    auth_diags = [n for n in diag_notifs if n["params"]["uri"] == auth_uri]
    assert auth_diags and len(auth_diags[0]["params"]["diagnostics"]) >= 2

    # Code Actions return Phase 10 Quick Fixes with WorkspaceEdit for app/auth.py
    ca_out = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/codeAction",
            "params": {"textDocument": {"uri": auth_uri}},
        }
    )
    actions = ca_out[0]["result"]
    assert len(actions) >= 2
    assert all(a["kind"] == "quickfix" and auth_uri in a["edit"]["changes"] for a in actions)

    # `ontrack.detectLayers` returns all 14 layers & parameter schemas
    det_out = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "workspace/executeCommand",
            "params": {"command": "ontrack.detectLayers", "arguments": [{}]},
        }
    )
    assert len(det_out[0]["result"]["layers"]) == 14

    # `ontrack.updateConfig` switches to manual security-only mode & clears stale diagnostics
    upd_out = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "workspace/executeCommand",
            "params": {
                "command": "ontrack.updateConfig",
                "arguments": [{"selectionMode": "manual", "selectedLayers": ["security"]}],
            },
        }
    )
    resp_msg = next(m for m in upd_out if m.get("id") == 4)
    assert resp_msg["result"]["findings_total"] == 2
    # Stale Dockerfile diagnostic must be cleared with empty diagnostics array
    docker_uri = path_to_uri(BENCHMARK_DIR / "Dockerfile")
    cleared = [m for m in upd_out if m.get("method") == "textDocument/publishDiagnostics" and m["params"]["uri"] == docker_uri]
    assert cleared and cleared[0]["params"]["diagnostics"] == []


def test_mcp_server_tools_detect_audit_and_remediation() -> None:
    mcp = OnTrackMCPServer()

    init = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init is not None and init["result"]["serverInfo"]["name"] == "ontrack-ai"

    tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {
        "ontrack_detect_layers",
        "ontrack_get_layer_parameters",
        "ontrack_run_audit",
        "ontrack_plan_remediation",
        "ontrack_apply_remediation",
        "ontrack_evaluate_release_gate",
        "ontrack_run_fleet",
    }.issubset(tool_names)

    # Detect layers via MCP
    det_resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "ontrack_detect_layers", "arguments": {"target": str(BENCHMARK_DIR)}},
        }
    )
    assert det_resp is not None and det_resp["result"]["isError"] is False
    det_json = json.loads(det_resp["result"]["content"][0]["text"])
    assert len(det_json["layers"]) == 14
    assert "security" in det_json["detected_layers"]

    # Manual layer selection + parameter adjustment via MCP
    audit_resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "ontrack_run_audit",
                "arguments": {
                    "target": str(BENCHMARK_DIR),
                    "selection_mode": "manual",
                    "selected_layers": ["hosting_cloud"],
                    "layer_parameters": {"hosting_cloud": {"require_healthcheck": False}},
                },
            },
        }
    )
    assert audit_resp is not None and audit_resp["result"]["isError"] is False
    audit_json = json.loads(audit_resp["result"]["content"][0]["text"])
    assert audit_json["selection_mode"] == "manual"
    rules = {f["rule_id"] for f in audit_json["findings"]}
    assert "INFRA-002" not in rules
    assert "INFRA-001" in rules


def test_web_api_detect_layers_and_configured_scan(tmp_path: Path) -> None:
    db_file = (tmp_path / "params_web.db").as_posix()
    app = create_app(
        WebSettings(
            database_url=f"sqlite:///{db_file}",
            artifact_dir=tmp_path / "artifacts",
            jwt_secret="params-web-jwt-secret-key-with-entropy-1234567890",
            celery_enabled=False,
        )
    )
    client = TestClient(app)

    params_res = client.get("/api/v1/catalog/parameters")
    assert params_res.status_code == 200
    assert len(params_res.json()) == 14

    tok = client.post(
        "/api/v1/auth/register",
        json={"email": "cfg@dev.io", "password": "Password123!", "full_name": "Cfg User"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    proj_id = client.post(
        "/api/v1/projects",
        headers=headers,
        json={"name": "Shop", "source_type": "local", "source_uri": str(BENCHMARK_DIR)},
    ).json()["id"]

    det = client.get(f"/api/v1/projects/{proj_id}/detect-layers", headers=headers)
    assert det.status_code == 200
    assert len(det.json()["layers"]) == 14

    scan = client.post(
        f"/api/v1/projects/{proj_id}/scans",
        headers=headers,
        json={
            "mode": "standard",
            "selection_mode": "manual",
            "selected_layers": ["hosting_cloud"],
            "layer_parameters": {"hosting_cloud": {"require_healthcheck": False}},
        },
    )
    assert scan.status_code == 201
    detail = client.get(f"/api/v1/scans/{scan.json()['id']}", headers=headers).json()
    rule_ids = {f["rule_id"] for f in detail["findings"]}
    assert "INFRA-002" not in rule_ids
    assert "INFRA-001" in rule_ids
    assert all(f["layer"] == "hosting_cloud" for f in detail["findings"])


def test_cli_detect_params_manual_audit_and_editor_commands() -> None:
    p_res = runner.invoke(cli_app, ["params", "testing"], env={"COLUMNS": "180"})
    assert p_res.exit_code == 0
    assert "min_coverage_pct" in p_res.stdout

    d_res = runner.invoke(cli_app, ["detect", str(BENCHMARK_DIR)], env={"COLUMNS": "180"})
    assert d_res.exit_code == 0
    assert "Auto-Detected Engineering Layers" in d_res.stdout
    assert "DETECTED" in d_res.stdout

    a_res = runner.invoke(
        cli_app,
        [
            "audit",
            str(BENCHMARK_DIR),
            "--layer",
            "hosting_cloud",
            "--param",
            "hosting_cloud.require_healthcheck=false",
        ],
        env={"COLUMNS": "180"},
    )
    assert a_res.exit_code == 0
    assert "INFRA-001" in a_res.stdout
    assert "INFRA-002" not in a_res.stdout

    assert runner.invoke(cli_app, ["lsp", "--help"]).exit_code == 0
    assert runner.invoke(cli_app, ["mcp", "--help"]).exit_code == 0


def test_vscode_extension_and_antigravity_plugin_manifests_valid() -> None:
    # Validate VS Code / Cursor / Windsurf extension manifest
    vs_pkg_path = REPO_ROOT / "extensions" / "vscode" / "package.json"
    vs_pkg = json.loads(vs_pkg_path.read_text(encoding="utf-8"))
    assert vs_pkg["name"] == "ontrack-ai"
    assert "ontrack.selectionMode" in vs_pkg["contributes"]["configuration"]["properties"]
    assert "ontrack.layerParameters" in vs_pkg["contributes"]["configuration"]["properties"]
    assert (REPO_ROOT / "extensions" / "vscode" / "src" / "extension.ts").is_file()
    assert (REPO_ROOT / "extensions" / "vscode" / "src" / "sidebarProvider.ts").is_file()

    # Validate Antigravity plugin bundle manifest against allowed top-level schema keys
    allowed_plugin_keys = {
        "name",
        "displayName",
        "version",
        "description",
        "author",
        "homepage",
        "repository",
        "logo",
        "suggestedPrompts",
        "disabled",
    }
    plugin_root = REPO_ROOT / "plugins" / "ontrack-ai"
    p_manifest = json.loads((plugin_root / "plugin.json").read_text(encoding="utf-8"))
    assert set(p_manifest.keys()).issubset(allowed_plugin_keys)
    assert p_manifest["name"] == "ontrack-ai"
    assert len(p_manifest["suggestedPrompts"]) == 3
    assert (plugin_root / p_manifest["logo"]).is_file()
    mcp_cfg = json.loads((plugin_root / "mcp_config.json").read_text(encoding="utf-8"))
    assert "ontrack-ai" in mcp_cfg["mcpServers"]
    assert (plugin_root / "skills" / "ontrack-audit" / "SKILL.md").is_file()
    assert (plugin_root / "rules" / "AGENTS.md").is_file()
