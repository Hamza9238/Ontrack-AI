"""Dependency-free JSON-RPC 2.0 Language Server Protocol (LSP) server over stdio."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, BinaryIO
from urllib.parse import unquote, urlparse

from ontrack import __version__
from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import Severity, UnifiedAssessmentReport
from ontrack.domain.parameters import AuditRunConfig, merge_layer_parameters
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.remediation.patcher import PatchGenerator

_LSP_SEVERITY: dict[Severity, int] = {
    Severity.CRITICAL: 1,  # Error
    Severity.HIGH: 1,  # Error
    Severity.MEDIUM: 2,  # Warning
    Severity.LOW: 3,  # Information
    Severity.INFO: 4,  # Hint
}


def uri_to_path(uri: str) -> Path:
    """Convert a `file://` URI into a local filesystem Path (Windows & POSIX safe)."""
    parsed = urlparse(uri)
    raw_path = unquote(parsed.path)
    if len(raw_path) >= 3 and raw_path[0] == "/" and raw_path[2] == ":":
        raw_path = raw_path[1:]
    return Path(raw_path).resolve()


def path_to_uri(path: Path) -> str:
    """Convert a local Path into a canonical `file://` URI."""
    return path.resolve().as_uri()


def _build_run_config_from_dict(settings: dict[str, Any]) -> AuditRunConfig:
    mode = str(settings.get("selectionMode") or settings.get("selection_mode") or "auto").lower()
    if mode not in {"auto", "manual"}:
        mode = "auto"

    raw_layers = settings.get("selectedLayers") or settings.get("selected_layers") or []
    selected: list[EngineeringLayer] = []
    for item in raw_layers:
        try:
            selected.append(EngineeringLayer(str(item)))
        except ValueError:
            continue

    raw_params = settings.get("layerParameters") or settings.get("layer_parameters") or {}
    layer_params: dict[EngineeringLayer, dict[str, Any]] = {}
    if isinstance(raw_params, dict):
        for layer_str, p_dict in raw_params.items():
            if not isinstance(p_dict, dict):
                continue
            try:
                layer = EngineeringLayer(str(layer_str))
                layer_params[layer] = merge_layer_parameters(layer, p_dict)
            except ValueError:
                continue

    return AuditRunConfig(
        selection_mode=mode,  # type: ignore[arg-type]
        selected_layers=selected,
        layer_parameters=layer_params,
    )


class OnTrackLanguageServer:
    """
    Universal LSP server exposing:
    - Live inline diagnostics across all 14 engineering layers (`textDocument/publishDiagnostics`)
    - Phase 10 Quick Fix unified-diff Code Actions (`textDocument/codeAction`)
    - Auto-detection, manual layer selection & live parameter adjustment (`workspace/executeCommand`)
    """

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root: Path | None = workspace_root.resolve() if workspace_root else None
        self.run_config: AuditRunConfig = AuditRunConfig()
        self.all_phases: bool = False
        self.last_report: UnifiedAssessmentReport | None = None
        self._published_uris: set[str] = set()
        self._shutdown_requested: bool = False
        self._patcher = PatchGenerator()

    def _make_orchestrator(self) -> AuditOrchestrator:
        return AuditOrchestrator(
            enable_functional=self.all_phases,
            enable_security=self.all_phases,
            enable_arch_db=self.all_phases,
            enable_performance=self.all_phases,
            enable_devops=self.all_phases,
            enable_observability=self.all_phases,
            run_config=self.run_config,
        )

    def _run_workspace_audit(self) -> tuple[UnifiedAssessmentReport | None, list[dict[str, Any]]]:
        if self.workspace_root is None or not self.workspace_root.is_dir():
            return None, []
        report = self._make_orchestrator().audit_workspace_path(
            self.workspace_root, run_config=self.run_config
        )
        self.last_report = report

        diags_by_uri: dict[str, list[dict[str, Any]]] = {}
        for finding in report.findings:
            for loc in finding.affected_locations:
                if not loc.file_path:
                    continue
                target_file = (self.workspace_root / loc.file_path).resolve()
                if not target_file.is_file():
                    continue
                uri = path_to_uri(target_file)
                start_line = max(0, (loc.line_start or 1) - 1)
                end_line = max(start_line, (loc.line_end or loc.line_start or 1) - 1)
                diags_by_uri.setdefault(uri, []).append(
                    {
                        "range": {
                            "start": {"line": start_line, "character": 0},
                            "end": {"line": end_line, "character": 120},
                        },
                        "severity": _LSP_SEVERITY[finding.severity],
                        "code": finding.rule_id,
                        "source": "OnTrack AI",
                        "message": (
                            f"[{finding.layer.value}] {finding.title}\n"
                            f"{finding.description}\n"
                            f"Recommendation: {finding.recommendation}"
                        ),
                        "data": {
                            "finding_id": finding.finding_id,
                            "rule_id": finding.rule_id,
                            "layer": finding.layer.value,
                            "evidence_ids": list(finding.evidence_ids),
                        },
                    }
                )

        notifications: list[dict[str, Any]] = []
        # Clear diagnostics for previously flagged files that are now clean
        for stale_uri in sorted(self._published_uris - set(diags_by_uri)):
            notifications.append(
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {"uri": stale_uri, "diagnostics": []},
                }
            )
        for uri, diags in sorted(diags_by_uri.items()):
            notifications.append(
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {"uri": uri, "diagnostics": diags},
                }
            )
        self._published_uris = set(diags_by_uri)
        return report, notifications

    def _build_code_actions(self, doc_uri: str) -> list[dict[str, Any]]:
        if self.workspace_root is None or self.last_report is None:
            return []
        doc_path = uri_to_path(doc_uri)
        try:
            rel_posix = doc_path.relative_to(self.workspace_root).as_posix().lower()
        except ValueError:
            return []

        actions: list[dict[str, Any]] = []
        seen_rules: set[str] = set()
        for idx, finding in enumerate(self.last_report.findings, start=1):
            if finding.rule_id in seen_rules:
                continue
            matches_doc = any(
                loc.file_path and loc.file_path.replace("\\", "/").lower() == rel_posix
                for loc in finding.affected_locations
            )
            if not matches_doc:
                continue
            patch = self._patcher.generate_for_finding(
                self.workspace_root, finding, f"LSP-PAT-{idx:04d}"
            )
            if patch is None or not patch.edits:
                continue
            seen_rules.add(finding.rule_id)
            edit = patch.edits[0]
            orig_lines = edit.original_content.splitlines()
            end_line = max(len(orig_lines), 1)
            actions.append(
                {
                    "title": f"OnTrack AI Quick Fix ({patch.rule_id}): {patch.summary}",
                    "kind": "quickfix",
                    "edit": {
                        "changes": {
                            doc_uri: [
                                {
                                    "range": {
                                        "start": {"line": 0, "character": 0},
                                        "end": {"line": end_line, "character": 0},
                                    },
                                    "newText": edit.patched_content,
                                }
                            ]
                        }
                    },
                }
            )
        return actions

    def handle_message(self, message: dict[str, Any]) -> list[dict[str, Any]]:
        """Process one JSON-RPC LSP request/notification and return outgoing JSON-RPC messages."""
        method = message.get("method", "")
        msg_id = message.get("id")
        params = message.get("params") or {}

        if method == "initialize":
            root_uri = params.get("rootUri")
            root_path = params.get("rootPath")
            if root_uri:
                self.workspace_root = uri_to_path(str(root_uri))
            elif root_path:
                self.workspace_root = Path(str(root_path)).resolve()

            init_opts = params.get("initializationOptions") or {}
            if isinstance(init_opts, dict) and init_opts:
                self.run_config = _build_run_config_from_dict(init_opts)
                self.all_phases = bool(init_opts.get("allPhases", init_opts.get("all_phases", False)))

            return [
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "capabilities": {
                            "textDocumentSync": 1,  # Full sync + open/save
                            "codeActionProvider": {"codeActionKinds": ["quickfix"]},
                            "executeCommandProvider": {
                                "commands": [
                                    "ontrack.detectLayers",
                                    "ontrack.updateConfig",
                                    "ontrack.runAudit",
                                    "ontrack.planRemediation",
                                    "ontrack.exportFixPrompt",
                                ]
                            },
                        },
                        "serverInfo": {"name": "ontrack-lsp", "version": __version__},
                    },
                }
            ]

        if method == "initialized":
            _, notifications = self._run_workspace_audit()
            return notifications

        if method == "shutdown":
            self._shutdown_requested = True
            return [{"jsonrpc": "2.0", "id": msg_id, "result": None}]

        if method == "exit":
            return []

        if method == "workspace/didChangeConfiguration":
            settings = params.get("settings", {})
            ontrack_cfg = settings.get("ontrack", settings) if isinstance(settings, dict) else {}
            if isinstance(ontrack_cfg, dict):
                self.run_config = _build_run_config_from_dict(ontrack_cfg)
                if "allPhases" in ontrack_cfg or "all_phases" in ontrack_cfg:
                    self.all_phases = bool(ontrack_cfg.get("allPhases", ontrack_cfg.get("all_phases", False)))
            _, notifications = self._run_workspace_audit()
            return notifications

        if method in {"textDocument/didOpen", "textDocument/didSave"}:
            _, notifications = self._run_workspace_audit()
            return notifications

        if method == "textDocument/codeAction":
            doc_uri = str((params.get("textDocument") or {}).get("uri") or "")
            actions = self._build_code_actions(doc_uri)
            return [{"jsonrpc": "2.0", "id": msg_id, "result": actions}]

        if method == "workspace/executeCommand":
            cmd = str(params.get("command") or "")
            args = params.get("arguments") or []
            arg0 = args[0] if args and isinstance(args[0], dict) else {}

            if cmd == "ontrack.detectLayers":
                target = Path(str(arg0.get("target") or self.workspace_root or "."))
                det = self._make_orchestrator().detect_workspace_layers(target, run_config=self.run_config)
                return [{"jsonrpc": "2.0", "id": msg_id, "result": det.model_dump(mode="json")}]

            if cmd == "ontrack.updateConfig":
                self.run_config = _build_run_config_from_dict(arg0)
                if "allPhases" in arg0 or "all_phases" in arg0:
                    self.all_phases = bool(arg0.get("allPhases", arg0.get("all_phases", False)))
                report, notifications = self._run_workspace_audit()
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "config": self.run_config.model_dump(mode="json"),
                        "verdict": report.release_decision.verdict.value if report else None,
                        "findings_total": len(report.findings) if report else 0,
                    },
                }
                return [*notifications, resp]

            if cmd == "ontrack.runAudit":
                if arg0:
                    self.run_config = _build_run_config_from_dict(arg0)
                    if "allPhases" in arg0 or "all_phases" in arg0:
                        self.all_phases = bool(arg0.get("allPhases", arg0.get("all_phases", False)))
                report, notifications = self._run_workspace_audit()
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": report.model_dump(mode="json") if report else None,
                }
                return [*notifications, resp]

            if cmd == "ontrack.planRemediation":
                from ontrack.remediation.engine import RemediationEngine

                target = Path(str(arg0.get("target") or self.workspace_root or "."))
                plan = RemediationEngine().plan_patches(target)
                return [{"jsonrpc": "2.0", "id": msg_id, "result": plan.model_dump(mode="json")}]

            if cmd == "ontrack.exportFixPrompt":
                from ontrack.reporting.exporters import format_agent_fix_brief

                if self.last_report is None:
                    self._run_workspace_audit()
                if self.last_report is None:
                    return [
                        {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "result": {"prompt_text": "", "saved_path": None},
                        }
                    ]
                prompt_text = format_agent_fix_brief(
                    self.last_report, project_root=self.workspace_root
                )
                saved_path: Path | None = None
                explicit_out = arg0.get("outputPath") or arg0.get("output_path")
                if explicit_out:
                    saved_path = Path(str(explicit_out))
                elif arg0.get("saveToWorkspace") and self.workspace_root is not None:
                    saved_path = self.workspace_root / "ontrack-fix-prompt.txt"
                if saved_path is not None:
                    saved_path.parent.mkdir(parents=True, exist_ok=True)
                    saved_path.write_text(prompt_text, encoding="utf-8")
                return [
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "prompt_text": prompt_text,
                            "saved_path": str(saved_path) if saved_path is not None else None,
                        },
                    }
                ]

            return [
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Unknown command: {cmd}"},
                }
            ]

        if msg_id is not None:
            return [
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method not supported: {method}"},
                }
            ]
        return []


def _read_lsp_message(stream: BinaryIO) -> dict[str, Any] | None:
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if not line:
            return None
        decoded = line.decode("ascii", errors="replace").strip()
        if not decoded:
            break
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    body = stream.read(length)
    return json.loads(body.decode("utf-8"))


def _write_lsp_message(stream: BinaryIO, payload: dict[str, Any]) -> None:
    encoded = json.dumps(payload).encode("utf-8")
    header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
    stream.write(header + encoded)
    stream.flush()


def serve_lsp_stdio(
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> None:
    """Run the OnTrack AI Language Server over standard input/output."""
    inp = in_stream or sys.stdin.buffer
    out = out_stream or sys.stdout.buffer
    server = OnTrackLanguageServer()
    while True:
        msg = _read_lsp_message(inp)
        if msg is None:
            break
        responses = server.handle_message(msg)
        for resp in responses:
            _write_lsp_message(out, resp)
        if msg.get("method") == "exit":
            break
