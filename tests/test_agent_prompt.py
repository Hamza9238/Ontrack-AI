"""Tests for plain-text (.txt) 14-layer diagnosis and AI agent fix prompt generation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from ontrack.cli import app as cli_app
from ontrack.lsp.server import OnTrackLanguageServer, path_to_uri
from ontrack.mcp.server import OnTrackMCPServer
from ontrack.orchestrator.engine import run_audit
from ontrack.reporting.exporters import (
    export_report_agent_brief,
    format_agent_fix_brief,
)
from ontrack.web.app import create_app
from ontrack.web.config import WebSettings

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_DIR = REPO_ROOT / "benchmarks" / "vulnerable_shop"
runner = CliRunner()


def _snapshot_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            rel = p.relative_to(root).as_posix()
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


def test_format_and_export_agent_fix_brief_covers_14_layers_and_diffs(tmp_path: Path) -> None:
    before_hashes = _snapshot_tree(BENCHMARK_DIR)
    report = run_audit(BENCHMARK_DIR)
    brief = format_agent_fix_brief(report, project_root=BENCHMARK_DIR)

    # All 14 engineering layers must appear in order
    for idx in range(1, 15):
        assert f"LAYER {idx:02d}/14:" in brief

    # Banner, AI instructions, and prioritized checklist ordering (CRITICAL before MEDIUM)
    assert "ONTRACK AI - 14-LAYER DIAGNOSIS & AI AGENT FIX PROMPT" in brief
    assert "ROLE & INSTRUCTIONS" in brief
    crit_pos = brief.index("[ ] [CRITICAL]")
    med_pos = brief.index("[ ] [MEDIUM]")
    assert crit_pos < med_pos

    # Exact affected locations, deterministic SHA-256 evidence, and read-only unified diffs
    assert "app/auth.py" in brief
    assert "app/main.py" in brief
    assert "Dockerfile" in brief
    assert "EVD-" in brief
    assert "sha256:" in brief
    assert "Suggested Unified Diff" in brief
    assert "--- a/" in brief
    assert "+++ b/" in brief
    assert "Unverified Modes:" in brief
    assert "How To Fix It:" in brief

    # Export writes valid UTF-8 .txt and never mutates the audited project
    out_file = tmp_path / "fix-prompt.txt"
    saved = export_report_agent_brief(report, out_file, project_root=BENCHMARK_DIR)
    assert saved.is_file()
    assert saved.read_text(encoding="utf-8") == brief
    assert _snapshot_tree(BENCHMARK_DIR) == before_hashes


def test_cli_prompt_and_audit_prompt_out(tmp_path: Path) -> None:
    prompt_file = tmp_path / "prompt.txt"
    res = runner.invoke(
        cli_app,
        ["prompt", str(BENCHMARK_DIR), "--out", str(prompt_file), "--print"],
        env={"COLUMNS": "180"},
    )
    assert res.exit_code == 0
    assert prompt_file.is_file()
    content = prompt_file.read_text(encoding="utf-8")
    assert "LAYER 01/14:" in content
    assert "LAYER 14/14:" in content
    assert "ONTRACK AI - 14-LAYER DIAGNOSIS & AI AGENT FIX PROMPT" in res.stdout

    audit_prompt = tmp_path / "audit_fix.txt"
    audit_res = runner.invoke(
        cli_app,
        [
            "audit",
            str(BENCHMARK_DIR),
            "--prompt-out",
            str(audit_prompt),
        ],
        env={"COLUMNS": "180"},
    )
    assert audit_res.exit_code == 0
    assert audit_prompt.is_file()
    assert "SEC-004" in audit_prompt.read_text(encoding="utf-8")

    # Also verify integrate gate --prompt-out writes the .txt alongside exit code 2
    gate_prompt = tmp_path / "gate_fix.txt"
    gate_res = runner.invoke(
        cli_app,
        [
            "integrate",
            "gate",
            str(BENCHMARK_DIR),
            "--prompt-out",
            str(gate_prompt),
        ],
        env={"COLUMNS": "180"},
    )
    assert gate_res.exit_code == 2
    assert gate_prompt.is_file()
    assert "LAYER 09/14:" in gate_prompt.read_text(encoding="utf-8")


def test_mcp_and_lsp_fix_prompt_generation(tmp_path: Path) -> None:
    # MCP tool
    mcp = OnTrackMCPServer()
    tools = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert tools is not None
    assert any(t["name"] == "ontrack_generate_fix_prompt" for t in tools["result"]["tools"])

    mcp_out = tmp_path / "mcp_prompt.txt"
    call_resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ontrack_generate_fix_prompt",
                "arguments": {
                    "target": str(BENCHMARK_DIR),
                    "output_path": str(mcp_out),
                },
            },
        }
    )
    assert call_resp is not None and call_resp["result"]["isError"] is False
    payload = json.loads(call_resp["result"]["content"][0]["text"])
    assert payload["verdict"] == "BLOCKED"
    assert payload["saved_path"] == str(mcp_out)
    assert mcp_out.is_file()
    assert "LAYER 01/14:" in payload["prompt_text"]

    # LSP executeCommand on a temp copy so we don't write ontrack-fix-prompt.txt into benchmark dir
    shop_copy = tmp_path / "shop_lsp"
    shutil.copytree(BENCHMARK_DIR, shop_copy)
    lsp = OnTrackLanguageServer()
    init_resp = lsp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"rootUri": path_to_uri(shop_copy)},
        }
    )
    assert "ontrack.exportFixPrompt" in init_resp[0]["result"]["capabilities"]["executeCommandProvider"]["commands"]

    export_msgs = lsp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "workspace/executeCommand",
            "params": {
                "command": "ontrack.exportFixPrompt",
                "arguments": [{"saveToWorkspace": True}],
            },
        }
    )
    lsp_result = export_msgs[0]["result"]
    assert lsp_result["saved_path"] is not None
    saved_lsp = Path(lsp_result["saved_path"])
    assert saved_lsp.is_file()
    assert "LAYER 14/14:" in saved_lsp.read_text(encoding="utf-8")


def test_web_api_prompt_artifact_and_dashboard_tabs(tmp_path: Path) -> None:
    db_file = (tmp_path / "prompt_web.db").as_posix()
    app = create_app(
        WebSettings(
            database_url=f"sqlite:///{db_file}",
            artifact_dir=tmp_path / "artifacts",
            jwt_secret="prompt-web-jwt-secret-key-with-entropy-1234567890",
            celery_enabled=False,
        )
    )
    client = TestClient(app)

    tok = client.post(
        "/api/v1/auth/register",
        json={"email": "prompt@dev.io", "password": "Password123!", "full_name": "Prompt User"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    proj_id = client.post(
        "/api/v1/projects",
        headers=headers,
        json={"name": "Vulnerable Shop", "source_type": "local", "source_uri": str(BENCHMARK_DIR)},
    ).json()["id"]

    scan = client.post(
        f"/api/v1/projects/{proj_id}/scans",
        headers=headers,
        json={"mode": "standard"},
    ).json()
    scan_id = scan["id"]

    detail = client.get(f"/api/v1/scans/{scan_id}", headers=headers).json()
    assert detail["has_txt_artifact"] is True

    # Inline plain-text response
    inline_res = client.get(f"/api/v1/scans/{scan_id}/artifacts/prompt", headers=headers)
    assert inline_res.status_code == 200
    assert "text/plain" in inline_res.headers.get("content-type", "")
    assert "LAYER 01/14:" in inline_res.text
    assert "LAYER 14/14:" in inline_res.text
    assert "Suggested Unified Diff" in inline_res.text

    # Downloadable attachment response
    dl_res = client.get(
        f"/api/v1/scans/{scan_id}/artifacts/prompt?download=true",
        headers=headers,
    )
    assert dl_res.status_code == 200
    disp = dl_res.headers.get("content-disposition", "")
    assert f"ontrack-fix-prompt-{scan_id}.txt" in disp

    # Verify fallback synthesis when the artifact .txt file is deleted (legacy scan compatibility)
    txt_artifact = tmp_path / "artifacts" / scan_id / "fix-prompt.txt"
    assert txt_artifact.is_file()
    txt_artifact.unlink()
    fallback_res = client.get(f"/api/v1/scans/{scan_id}/artifacts/prompt", headers=headers)
    assert fallback_res.status_code == 200
    assert "ONTRACK AI - 14-LAYER DIAGNOSIS & AI AGENT FIX PROMPT" in fallback_res.text

    # Verify both dashboards include the AI Fix Prompt (.txt) tab & controls
    html_txt = (REPO_ROOT / "src" / "ontrack" / "web" / "static" / "index.html").read_text(encoding="utf-8")
    assert 'data-tab="prompt"' in html_txt
    assert "Copy Prompt for AI Agent" in html_txt
    assert "Download .txt File" in html_txt

    tsx_txt = (REPO_ROOT / "web" / "src" / "components" / "FindingsInspector.tsx").read_text(encoding="utf-8")
    assert "AI Fix Prompt (.txt)" in tsx_txt
    assert "Copy AI Prompt" in tsx_txt
    assert "Download .txt" in tsx_txt
