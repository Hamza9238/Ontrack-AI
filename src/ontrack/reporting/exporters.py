"""JSON and Markdown report exporters preserving Evidence vs AI separation."""

from __future__ import annotations

from pathlib import Path

from ontrack.domain.layers import AGENT_REGISTRY
from ontrack.domain.models import AffectedLocation, LayerStatus, Severity, UnifiedAssessmentReport

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _format_location(loc: AffectedLocation) -> str:
    base = loc.file_path or loc.endpoint or loc.config_key or "(unspecified)"
    if loc.line_start:
        return f"{base}:{loc.line_start}"
    return base


def _format_locations(locations: list[AffectedLocation]) -> str:
    if not locations:
        return "(unspecified)"
    return ", ".join(_format_location(loc) for loc in locations)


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


def format_agent_fix_brief(
    report: UnifiedAssessmentReport,
    *,
    project_root: Path | None = None,
) -> str:
    """
    Format a plain-text (.txt) 14-layer diagnosis and ready-to-paste AI agent fix prompt.

    Lazy-imports PatchGenerator to preserve an acyclic module graph.
    """
    rd = report.release_decision
    p = report.project
    by_sev = report.findings_by_severity()

    sorted_findings = sorted(
        report.findings,
        key=lambda f: (_SEVERITY_RANK.get(f.severity, 9), f.layer.value, f.rule_id),
    )

    patch_generator = None
    if project_root is not None and project_root.is_dir():
        from ontrack.remediation.patcher import PatchGenerator

        patch_generator = PatchGenerator()

    lines: list[str] = [
        "=" * 78,
        "ONTRACK AI - 14-LAYER DIAGNOSIS & AI AGENT FIX PROMPT",
        "=" * 78,
        "",
        "ROLE & INSTRUCTIONS (FOR AI CODING AGENTS AND DEVELOPERS):",
        "Read this 14-layer engineering audit report carefully. Address every",
        "confirmed defect in priority order (CRITICAL -> HIGH -> MEDIUM -> LOW),",
        "preserve existing behavior, do not fabricate passing tests, and run the",
        "verification commands at the end to prove every fix.",
        "",
        f"Project:          {p.project_name}",
        f"Primary Language: {p.primary_language or 'Unknown'}",
        f"Report ID:        {report.report_id}",
        f"Selection Mode:   {report.execution_plan.selection_mode}",
        f"Release Decision: {rd.verdict.value}",
        f"Decision Summary: {rd.summary}",
        (
            "Severity Counts:  "
            f"CRITICAL={len(by_sev[Severity.CRITICAL])} | "
            f"HIGH={len(by_sev[Severity.HIGH])} | "
            f"MEDIUM={len(by_sev[Severity.MEDIUM])} | "
            f"LOW={len(by_sev[Severity.LOW])} | "
            f"INFO={len(by_sev[Severity.INFO])} | "
            f"TOTAL={len(report.findings)}"
        ),
        "",
        "-" * 78,
        "SECTION 1: PRIORITIZED FIX CHECKLIST",
        "-" * 78,
    ]

    if not sorted_findings:
        lines.append("No confirmed defects detected in executed checks.")
    else:
        for f in sorted_findings:
            loc_str = _format_locations(f.affected_locations)
            lines.append(
                f"[ ] [{f.severity.value.upper()}] {f.rule_id} ({f.layer.value}) @ {loc_str} -- {f.title}"
            )

    if rd.blocking_reasons:
        lines.extend(["", "Release Blockers:"])
        for reason in rd.blocking_reasons:
            lines.append(f"  - {reason}")

    if rd.verification_gaps:
        lines.extend(["", "Honest Verification Gaps (not yet proven):"])
        for gap in rd.verification_gaps:
            lines.append(f"  - {gap}")

    lines.extend(
        [
            "",
            "-" * 78,
            "SECTION 2: LAYER-BY-LAYER DIAGNOSIS & REMEDIATION GUIDE (LAYERS 01-14)",
            "-" * 78,
        ]
    )

    findings_by_layer: dict[str, list] = {}
    for f in sorted_findings:
        findings_by_layer.setdefault(f.layer.value, []).append(f)

    for la in sorted(report.layer_assessments, key=lambda x: x.order):
        agent_name = AGENT_REGISTRY[la.assigned_agent].display_name
        verified_str = ", ".join(m.value for m in la.verified_modes) or "none"
        unverified_str = ", ".join(m.value for m in la.unverified_modes) or "none"
        params_str = (
            ", ".join(f"{k}={v}" for k, v in la.parameters_used.items())
            if la.parameters_used
            else "defaults"
        )

        lines.extend(
            [
                "",
                "=" * 78,
                f"LAYER {la.order:02d}/14: {la.display_name} ({la.layer.value}) -- STATUS: {la.status.value}",
                "=" * 78,
                f"Assigned Specialist: {agent_name}",
                f"Status Reason:       {la.status_reason}",
                f"Verified Modes:      {verified_str}",
                f"Unverified Modes:    {unverified_str}",
                f"Parameters Tested:   {params_str}",
            ]
        )

        layer_findings = findings_by_layer.get(la.layer.value, [])
        if layer_findings:
            lines.append(f"Confirmed Issues:    {len(layer_findings)}")
            for f in layer_findings:
                lines.extend(
                    [
                        "",
                        f"  Issue: [{f.severity.value.upper()}] {f.rule_id}: {f.title} (ID: {f.finding_id})",
                        f"  Where: {_format_locations(f.affected_locations)}",
                        f"  What Is Wrong: {f.description}",
                    ]
                )

                if f.evidence_ids:
                    lines.append("  Deterministic Tool Evidence:")
                    for ev_id in f.evidence_ids:
                        ev = report.evidence_store.get(ev_id)
                        if ev is not None:
                            lines.append(
                                f"    - [{ev_id}] {ev.tool_name} ({ev.verification_mode.value}, "
                                f"sha256:{ev.content_sha256[:12]}): {ev.summary}"
                            )
                        else:
                            lines.append(f"    - [{ev_id}] (evidence record referenced)")

                if f.reproduction_steps:
                    lines.append("  How To Reproduce:")
                    for idx, step in enumerate(f.reproduction_steps, start=1):
                        lines.append(f"    {idx}. {step}")

                lines.append(f"  How To Fix It: {f.recommendation}")

                if patch_generator is not None and project_root is not None:
                    patch = patch_generator.generate_for_finding(
                        project_root, f, "BRIEF-PATCH"
                    )
                    if patch is not None and patch.edits:
                        lines.append("  Suggested Unified Diff (read-only preview; verify before applying):")
                        for diff_line in patch.edits[0].unified_diff.rstrip().splitlines():
                            lines.append(f"    {diff_line}")
        else:
            lines.append("")
            if la.status == LayerStatus.PASS:
                lines.append("  No issues found; all required verification modes passed.")
            elif la.status in {LayerStatus.PARTIAL, LayerStatus.NOT_TESTED}:
                lines.append(
                    f"  No defects found in executed checks, but full verification still requires: {unverified_str}."
                )
            elif la.status == LayerStatus.NOT_APPLICABLE:
                lines.append(f"  Not applicable to this project ({la.status_reason}).")
            else:
                lines.append(f"  No confirmed findings recorded (status: {la.status.value}).")

    lines.extend(
        [
            "",
            "-" * 78,
            "SECTION 3: VERIFICATION & RE-AUDIT COMMANDS",
            "-" * 78,
            "After applying fixes, run these commands to prove resolution and check for regressions:",
            "",
            "  python -m pytest -q",
            f"  python -m ontrack.cli audit {p.project_name} --prompt-out ontrack-fix-prompt.txt",
            "",
            "If you want to preview or apply OnTrack AI's built-in deterministic patches with auto-rollback:",
            f"  python -m ontrack.cli remediate plan {p.project_name} --show-diffs",
            f"  python -m ontrack.cli remediate apply {p.project_name} --interactive",
            "",
        ]
    )

    return "\n".join(lines)


def export_report_agent_brief(
    report: UnifiedAssessmentReport,
    output_path: Path,
    *,
    project_root: Path | None = None,
) -> Path:
    """Write a plain-text (.txt) 14-layer diagnosis and AI agent fix prompt to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    text = format_agent_fix_brief(report, project_root=project_root)
    output_path.write_text(text, encoding="utf-8")
    return output_path
