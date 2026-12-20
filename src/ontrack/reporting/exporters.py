"""JSON and Markdown report exporters preserving Evidence vs AI separation."""

from __future__ import annotations

from pathlib import Path

from ontrack.domain.layers import AGENT_REGISTRY
from ontrack.domain.models import Severity, UnifiedAssessmentReport


def export_report_json(report: UnifiedAssessmentReport, output_path: Path) -> Path:
    """Serialize the UnifiedAssessmentReport to pretty-printed JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return output_path


def export_report_markdown(report: UnifiedAssessmentReport, output_path: Path) -> Path:
    """Export a human-readable Markdown report covering all 14 layers and evidence."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rd = report.release_decision
    p = report.project

    lines: list[str] = [
        f"# OnTrack AI — 14-Layer Engineering Assessment Report",
        "",
        f"- **Report ID:** `{report.report_id}`",
        f"- **Project:** `{p.project_name}`",
        f"- **Primary Language:** `{p.primary_language or 'Unknown'}`",
        f"- **Release Decision:** **`{rd.verdict.value}`**",
        f"- **Summary:** {rd.summary}",
        "",
        "## 14-Layer Assessment Summary",
        "",
        "| # | Engineering Layer | Assigned Agent | Status | Findings | Evidence | Notes |",
        "|---:|---|---|---|---:|---:|---|",
    ]

    for la in report.layer_assessments:
        agent_name = AGENT_REGISTRY[la.assigned_agent].display_name
        lines.append(
            f"| {la.order} | {la.display_name} | {agent_name} | **{la.status.value}** | "
            f"{len(la.finding_ids)} | {len(la.evidence_ids)} | {la.status_reason} |"
        )

    lines.extend(["", "## Release Decision & Verification Gaps", ""])
    if rd.blocking_reasons:
        lines.append("### Blocking Reasons")
        for r in rd.blocking_reasons:
            lines.append(f"- {r}")
        lines.append("")
    if rd.verification_gaps:
        lines.append("### Unverified Layers / Verification Gaps")
        for g in rd.verification_gaps:
            lines.append(f"- {g}")
        lines.append("")

    lines.extend(["## Evidence-Backed Findings", ""])
    if not report.findings:
        lines.append("No confirmed findings from executed checks.")
    else:
        severity_rank = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        for f in sorted(report.findings, key=lambda x: (severity_rank[x.severity], x.rule_id)):
            lines.append(f"### [{f.severity.value.upper()}] {f.rule_id}: {f.title}")
            lines.append(f"- **Finding ID:** `{f.finding_id}`")
            lines.append(f"- **Layer:** `{f.layer.value}`")
            lines.append(f"- **Evidence IDs:** {', '.join(f'`{e}`' for e in f.evidence_ids)}")
            if f.affected_locations:
                locs = ", ".join(
                    f"`{loc.file_path or loc.endpoint or loc.config_key}"
                    + (f":{loc.line_start}`" if loc.line_start else "`")
                    for loc in f.affected_locations
                )
                lines.append(f"- **Affected Locations:** {locs}")
            lines.append(f"- **Description:** {f.description}")
            if f.reproduction_steps:
                lines.append("- **Steps to Reproduce:**")
                for step in f.reproduction_steps:
                    lines.append(f"  1. {step}")
            lines.append(f"- **Recommendation:** {f.recommendation}")
            lines.append("")

    lines.extend(["## Deterministic Evidence Store (Separated from AI Interpretation)", ""])
    for ev_id, ev in report.evidence_store.items():
        lines.append(f"- **`{ev_id}`** (`{ev.tool_name}` / `{ev.check_id}` / `{ev.verification_mode.value}`): {ev.summary}")
        lines.append(f"  - SHA-256: `{ev.content_sha256[:16]}...`")

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path
