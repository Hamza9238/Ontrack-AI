"""Dependency-free JSON-RPC 2.0 Model Context Protocol (MCP) server over stdio."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, TextIO

from ontrack import __version__
from ontrack.agents.workflow import MultiAgentWorkflow
from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.parameters import (
    AuditRunConfig,
    export_parameter_catalog,
    get_parameter_specs,
    merge_layer_parameters,
)
from ontrack.integrations.cicd import evaluate_release_gate, export_sarif
from ontrack.integrations.fleet import FleetManager, load_fleet_manifest
from ontrack.integrations.models import ReleaseGatePolicy
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.remediation.engine import RemediationEngine


def _build_audit_config(args: dict[str, Any]) -> AuditRunConfig:
    mode = str(args.get("selection_mode") or "auto").lower()
    if mode not in {"auto", "manual"}:
        raise ValueError("selection_mode must be 'auto' or 'manual'.")
    selected = [EngineeringLayer(str(l)) for l in (args.get("selected_layers") or [])]
    layer_params: dict[EngineeringLayer, dict[str, Any]] = {}
    raw_params = args.get("layer_parameters") or {}
    if isinstance(raw_params, dict):
        for layer_key, overrides in raw_params.items():
            layer = EngineeringLayer(str(layer_key))
            layer_params[layer] = merge_layer_parameters(layer, overrides)
    return AuditRunConfig(
        selection_mode=mode,  # type: ignore[arg-type]
        selected_layers=selected,
        layer_parameters=layer_params,
    )


class OnTrackMCPServer:
    """
    Exposes OnTrack AI's 14-layer detection, adjustable per-layer parameters,
    audits, release gates, remediation, and fleet management as MCP tools.
    """

    PROTOCOL_VERSION = "2024-11-05"

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "ontrack_detect_layers",
                "description": (
                    "Automatically detect which of the 14 engineering layers exist in a project "
                    "and return each layer's detection reason plus every adjustable testing parameter."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "Local path, .zip archive, or Git URL."},
                        "all_phases": {"type": "boolean", "default": False},
                    },
                    "required": ["target"],
                },
            },
            {
                "name": "ontrack_get_layer_parameters",
                "description": "Inspect the full schema (type, default, min/max, choices, description) of adjustable testing parameters for one or all 14 layers.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "layer": {
                            "type": "string",
                            "description": "Optional engineering layer ID (omit to return all 14 layers).",
                        }
                    },
                },
            },
            {
                "name": "ontrack_run_audit",
                "description": (
                    "Run an evidence-backed 14-layer audit using either auto-detected layers or manually selected layers, "
                    "with optional per-layer parameter overrides."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "Local path, .zip archive, or Git URL."},
                        "selection_mode": {"type": "string", "enum": ["auto", "manual"], "default": "auto"},
                        "selected_layers": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Explicit layer IDs to test when selection_mode='manual'.",
                        },
                        "layer_parameters": {
                            "type": "object",
                            "description": "Map of {layer_id: {param_key: value}} overriding layer test parameters.",
                        },
                        "all_phases": {"type": "boolean", "default": False},
                        "multi_agent": {"type": "boolean", "default": False},
                    },
                    "required": ["target"],
                },
            },
            {
                "name": "ontrack_plan_remediation",
                "description": "Dry-run Phase 10 remediation planner: generate unified-diff patches without modifying files.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "Local project directory."},
                        "all_phases": {"type": "boolean", "default": False},
                    },
                    "required": ["target"],
                },
            },
            {
                "name": "ontrack_apply_remediation",
                "description": (
                    "Apply explicitly human-approved remediation rules with QA regression rollback "
                    "and Security/Layer re-verification."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "Writable local project directory."},
                        "approved_rules": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Rule IDs explicitly approved by the user (e.g. ['SEC-004', 'INFRA-001']).",
                        },
                        "run_regression_tests": {"type": "boolean", "default": True},
                    },
                    "required": ["target", "approved_rules"],
                },
            },
            {
                "name": "ontrack_evaluate_release_gate",
                "description": "Evaluate a project against a non-numeric CI/CD release gate and optionally write SARIF 2.1.0.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "fail_on_high": {"type": "boolean", "default": False},
                        "sarif_out": {"type": "string"},
                    },
                    "required": ["target"],
                },
            },
            {
                "name": "ontrack_run_fleet",
                "description": "Audit multiple projects from a FleetManifest YAML/JSON and return org-wide readiness and failure heatmap.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "manifest_path": {"type": "string"},
                        "team": {"type": "string"},
                        "tag": {"type": "string"},
                    },
                    "required": ["manifest_path"],
                },
            },
            {
                "name": "ontrack_generate_fix_prompt",
                "description": (
                    "Generate a plain-text (.txt) 14-layer diagnosis and ready-to-paste AI agent fix prompt "
                    "detailing what is wrong with each layer and how to fix it (optionally saving to disk)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "Local path, .zip archive, or Git URL."},
                        "output_path": {"type": "string", "description": "Optional .txt output file path."},
                        "all_phases": {"type": "boolean", "default": False},
                        "selection_mode": {"type": "string", "enum": ["auto", "manual"], "default": "auto"},
                        "selected_layers": {"type": "array", "items": {"type": "string"}},
                        "layer_parameters": {"type": "object"},
                    },
                    "required": ["target"],
                },
            },
        ]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a single MCP tool and return structured JSON output."""
        if name == "ontrack_detect_layers":
            target = str(arguments["target"])
            all_phases = bool(arguments.get("all_phases", False))
            orch = AuditOrchestrator(
                enable_functional=all_phases,
                enable_security=all_phases,
                enable_arch_db=all_phases,
                enable_performance=all_phases,
                enable_devops=all_phases,
                enable_observability=all_phases,
            )
            return orch.detect_workspace_layers(target).model_dump(mode="json")

        if name == "ontrack_get_layer_parameters":
            layer_str = arguments.get("layer")
            if layer_str:
                layer = EngineeringLayer(str(layer_str))
                return {
                    "layer": layer.value,
                    "parameters": [s.model_dump(mode="json") for s in get_parameter_specs(layer)],
                }
            return {"layers": export_parameter_catalog()}

        if name == "ontrack_run_audit":
            target = str(arguments["target"])
            all_phases = bool(arguments.get("all_phases", False))
            multi_agent = bool(arguments.get("multi_agent", False))
            run_config = _build_audit_config(arguments)
            flags = {
                "enable_functional": all_phases,
                "enable_security": all_phases,
                "enable_arch_db": all_phases,
                "enable_performance": all_phases,
                "enable_devops": all_phases,
                "enable_observability": all_phases,
            }
            if multi_agent:
                ma = MultiAgentWorkflow(**flags).run(target)
                return {
                    "mode": "multi_agent",
                    "verdict": ma.assessment_report.release_decision.verdict.value,
                    "hallucination_passed": ma.llm_eval.passed,
                    "grounding_rate_pct": ma.llm_eval.grounding_rate_pct,
                    "report": ma.assessment_report.model_dump(mode="json"),
                }
            report = AuditOrchestrator(**flags, run_config=run_config).audit_workspace_path(
                target, run_config=run_config
            )
            return {
                "selection_mode": report.execution_plan.selection_mode,
                "verdict": report.release_decision.verdict.value,
                "summary": report.release_decision.summary,
                "findings_total": len(report.findings),
                "layers": [
                    {
                        "layer": la.layer.value,
                        "display_name": la.display_name,
                        "status": la.status.value,
                        "status_reason": la.status_reason,
                        "finding_count": len(la.finding_ids),
                        "parameters_used": la.parameters_used,
                    }
                    for la in report.layer_assessments
                ],
                "findings": [f.model_dump(mode="json") for f in report.findings],
                "evidence_count": len(report.evidence_store),
            }

        if name == "ontrack_plan_remediation":
            target = str(arguments["target"])
            all_phases = bool(arguments.get("all_phases", False))
            engine = RemediationEngine(
                enable_functional=all_phases,
                enable_security=all_phases,
                enable_arch_db=all_phases,
                enable_performance=all_phases,
                enable_devops=all_phases,
                enable_observability=all_phases,
            )
            return engine.plan_patches(target).model_dump(mode="json")

        if name == "ontrack_apply_remediation":
            target = str(arguments["target"])
            approved_rules = {str(r) for r in (arguments.get("approved_rules") or [])}
            if not approved_rules:
                raise ValueError("Human-approved `approved_rules` list must be non-empty.")
            run_reg = bool(arguments.get("run_regression_tests", True))
            return (
                RemediationEngine()
                .run_session(
                    target,
                    dry_run=False,
                    approved_rules=approved_rules,
                    run_regression_tests=run_reg,
                    reviewer="mcp-human-approved",
                )
                .model_dump(mode="json")
            )

        if name == "ontrack_evaluate_release_gate":
            target = str(arguments["target"])
            report = AuditOrchestrator().audit_workspace_path(target)
            gate = evaluate_release_gate(
                report,
                ReleaseGatePolicy(
                    block_on_critical=True,
                    block_on_high=bool(arguments.get("fail_on_high", False)),
                ),
            )
            sarif_out = arguments.get("sarif_out")
            if sarif_out:
                export_sarif(report, Path(str(sarif_out)))
            return gate.model_dump(mode="json")

        if name == "ontrack_run_fleet":
            manifest_path = Path(str(arguments["manifest_path"]))
            manifest = load_fleet_manifest(manifest_path)
            return (
                FleetManager()
                .run_fleet(
                    manifest,
                    base_dir=manifest_path.resolve().parent,
                    team_filter=arguments.get("team"),
                    tag_filter=arguments.get("tag"),
                )
                .model_dump(mode="json")
            )

        if name == "ontrack_generate_fix_prompt":
            from ontrack.reporting.exporters import format_agent_fix_brief

            target = str(arguments["target"])
            all_phases = bool(arguments.get("all_phases", False))
            run_config = _build_audit_config(arguments)
            report = AuditOrchestrator(
                enable_functional=all_phases,
                enable_security=all_phases,
                enable_arch_db=all_phases,
                enable_performance=all_phases,
                enable_devops=all_phases,
                enable_observability=all_phases,
                run_config=run_config,
            ).audit_workspace_path(target, run_config=run_config)
            target_path = Path(target)
            prompt_text = format_agent_fix_brief(
                report,
                project_root=target_path if target_path.is_dir() else None,
            )
            saved_path: str | None = None
            out_raw = arguments.get("output_path")
            if out_raw:
                out_file = Path(str(out_raw))
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(prompt_text, encoding="utf-8")
                saved_path = str(out_file)
            return {
                "verdict": report.release_decision.verdict.value,
                "findings_total": len(report.findings),
                "saved_path": saved_path,
                "prompt_text": prompt_text,
            }

        raise ValueError(f"Unknown MCP tool: {name}")

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single MCP JSON-RPC 2.0 request."""
        method = str(request.get("method") or "")
        req_id = request.get("id")
        params = request.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "ontrack-ai", "version": __version__},
                },
            }

        if method == "notifications/initialized":
            return None

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_tools()}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            try:
                result = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error executing {tool_name}: {exc}"}],
                        "isError": True,
                    },
                }

        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def serve_mcp_stdio(
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
) -> None:
    """Run the OnTrack AI MCP Server over newline-delimited JSON-RPC stdio."""
    inp = in_stream or sys.stdin
    out = out_stream or sys.stdout
    server = OnTrackMCPServer()
    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = server.handle_request(req)
        if resp is not None:
            out.write(json.dumps(resp) + "\n")
            out.flush()
