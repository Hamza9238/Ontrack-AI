"""Evidence-separated report persistence and local JSON/Markdown artifact storage."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete
from sqlalchemy.orm import Session

from ontrack.agents.models import MultiAgentRunReport
from ontrack.domain.models import Severity, UnifiedAssessmentReport
from ontrack.remediation.models import RemediationSessionReport
from ontrack.reporting.exporters import (
    export_report_agent_brief,
    export_report_json,
    export_report_markdown,
)
from ontrack.web.database import (
    AIInterpretationModel,
    EvidenceRecordModel,
    FindingModel,
    LayerResultModel,
    RemediationSessionModel,
    ScanModel,
)


def persist_assessment_report(
    db: Session,
    scan: ScanModel,
    report: UnifiedAssessmentReport,
    artifact_dir: Path,
) -> None:
    """
    Persist a 14-layer UnifiedAssessmentReport into normalized relational tables,
    keeping deterministic `evidence_records` strictly separate from `ai_interpretations`.
    """
    # Clear any prior rows for idempotency
    for model_cls in (LayerResultModel, FindingModel, EvidenceRecordModel, AIInterpretationModel):
        db.execute(delete(model_cls).where(model_cls.scan_id == scan.id))

    # 1. Persist all 14 layer verdicts
    for la in report.layer_assessments:
        db.add(
            LayerResultModel(
                scan_id=scan.id,
                layer=la.layer.value,
                display_name=la.display_name,
                agent=la.assigned_agent.value,
                status=la.status.value,
                status_reason=la.status_reason,
                verified_modes=[m.value for m in la.verified_modes],
                unverified_modes=[m.value for m in la.unverified_modes],
                checks_executed=len(la.checks_executed),
                finding_count=len(la.finding_ids),
            )
        )
        if la.ai_interpretation is not None:
            db.add(
                AIInterpretationModel(
                    scan_id=scan.id,
                    agent=la.ai_interpretation.agent.value,
                    layer=la.layer.value,
                    model_name=la.ai_interpretation.model_name or "unknown",
                    confidence=la.ai_interpretation.confidence,
                    summary=la.ai_interpretation.summary,
                    cited_evidence_ids=list(la.evidence_ids),
                    caveats=list(la.ai_interpretation.caveats),
                )
            )

    # 2. Persist findings and severity counters
    counts = {Severity.CRITICAL: 0, Severity.HIGH: 0, Severity.MEDIUM: 0, Severity.LOW: 0}
    for f in report.findings:
        if f.severity in counts:
            counts[f.severity] += 1
        db.add(
            FindingModel(
                scan_id=scan.id,
                finding_id=f.finding_id,
                rule_id=f.rule_id,
                layer=f.layer.value,
                severity=f.severity.value,
                title=f.title,
                description=f.description,
                recommendation=f.recommendation,
                evidence_ids=list(f.evidence_ids),
                locations_json=[loc.model_dump(mode="json") for loc in f.affected_locations],
                reproduction_steps=list(f.reproduction_steps),
            )
        )

    # 3. Persist raw deterministic evidence strictly separately
    for ev in report.evidence_store.values():
        db.add(
            EvidenceRecordModel(
                scan_id=scan.id,
                evidence_id=ev.evidence_id,
                layer=ev.layer.value,
                tool_name=ev.tool_name,
                check_id=ev.check_id,
                verification_mode=ev.verification_mode.value,
                sha256_digest=ev.content_sha256,
                summary=ev.summary,
                raw_output=ev.raw_output,
                structured_data=dict(ev.structured_data),
                collected_at=ev.collected_at,
            )
        )

    # 4. Write local JSON, Markdown & plain-text AI fix prompt (.txt) artifacts
    scan_art_dir = artifact_dir / scan.id
    scan_art_dir.mkdir(parents=True, exist_ok=True)
    json_path = scan_art_dir / "report.json"
    md_path = scan_art_dir / "report.md"
    txt_path = scan_art_dir / "fix-prompt.txt"
    export_report_json(report, json_path)
    export_report_markdown(report, md_path)
    raw_root = report.project.resolved_root or report.project.source_location
    src_root = Path(raw_root) if raw_root and Path(raw_root).is_dir() else None
    export_report_agent_brief(report, txt_path, project_root=src_root)

    # 5. Update top-level scan record
    rd = report.release_decision
    scan.status = "completed"
    scan.verdict = rd.verdict.value
    scan.verdict_rationale = rd.summary
    scan.findings_total = len(report.findings)
    scan.critical_count = counts[Severity.CRITICAL]
    scan.high_count = counts[Severity.HIGH]
    scan.medium_count = counts[Severity.MEDIUM]
    scan.low_count = counts[Severity.LOW]
    scan.artifact_json_path = str(json_path)
    scan.artifact_md_path = str(md_path)
    scan.full_report_json = report.model_dump(mode="json")
    scan.summary_json = {
        "report_id": report.report_id,
        "artifact_txt_path": str(txt_path),
        "blocking_reasons": list(rd.blocking_reasons),
        "verification_gaps": list(rd.verification_gaps),
        "passed_layers": [l.value for l in rd.passed_layers],
        "failed_layers": [l.value for l in rd.failed_layers],
        "partial_layers": [l.value for l in rd.partial_layers],
        "not_tested_layers": [l.value for l in rd.not_tested_layers],
        "not_applicable_layers": [l.value for l in rd.not_applicable_layers],
        "languages": [l.language for l in report.project.languages],
        "frameworks": [fw.name for fw in report.project.frameworks],
    }
    scan.finished_at = datetime.now(timezone.utc)
    db.commit()


def persist_multi_agent_report(
    db: Session,
    scan: ScanModel,
    ma_report: MultiAgentRunReport,
    artifact_dir: Path,
) -> None:
    """Persist both deterministic 14-layer evidence AND agent AI interpretations + hallucination metrics."""
    persist_assessment_report(db, scan, ma_report.assessment_report, artifact_dir)

    # Persist all specialized agent AI interpretations into the separate ai_interpretations table
    for rec in ma_report.agent_records:
        if rec.ai_interpretation is None:
            continue
        db.add(
            AIInterpretationModel(
                scan_id=scan.id,
                agent=rec.agent.value,
                layer=rec.layers_covered[0].value if rec.layers_covered else None,
                model_name=rec.ai_interpretation.model_name or ma_report.llm_backend,
                confidence=rec.ai_interpretation.confidence,
                summary=rec.ai_interpretation.summary,
                cited_evidence_ids=list(rec.evidence_ids_cited),
                caveats=list(rec.ai_interpretation.caveats),
            )
        )

    scan.hallucination_passed = ma_report.llm_eval.passed
    scan.grounding_rate_pct = ma_report.llm_eval.grounding_rate_pct
    updated_summary = dict(scan.summary_json or {})
    updated_summary["multi_agent"] = {
        "workflow_id": ma_report.workflow_id,
        "engine": ma_report.engine,
        "llm_backend": ma_report.llm_backend,
        "nodes_executed": list(ma_report.workflow_nodes_executed),
        "hallucination_passed": ma_report.llm_eval.passed,
        "grounding_rate_pct": ma_report.llm_eval.grounding_rate_pct,
        "hallucination_flags": [fl.model_dump(mode="json") for fl in ma_report.llm_eval.flags],
        "remediation_proposals_count": len(ma_report.remediation_proposals),
        "mermaid_workflow": ma_report.mermaid_workflow,
    }
    scan.summary_json = updated_summary
    db.commit()


def persist_remediation_session(
    db: Session,
    *,
    project_id: str,
    user_id: str | None,
    report: RemediationSessionReport,
) -> RemediationSessionModel:
    """Persist a Phase 10 RemediationSessionReport for auditability in the dashboard."""
    row = RemediationSessionModel(
        id=report.session_id,
        project_id=project_id,
        triggered_by_id=user_id,
        dry_run=report.dry_run,
        findings_before=report.findings_before,
        findings_after=report.findings_after,
        net_findings_resolved=report.net_findings_resolved,
        patches_proposed=report.patches_proposed,
        patches_approved=report.patches_approved,
        patches_verified_fixed=report.patches_verified_fixed,
        patches_rolled_back=report.patches_rolled_back,
        patch_success_rate_pct=report.patch_success_rate_pct,
        report_json=report.model_dump(mode="json"),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row
