"""Phase 12 Multi-Project Fleet Manager: org-wide readiness matrix and cross-project failure heatmap."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path

import yaml

from ontrack.agents.workflow import MultiAgentWorkflow
from ontrack.domain.models import LayerStatus, ReadinessVerdict, Severity
from ontrack.integrations.models import (
    FleetManifest,
    FleetProjectResult,
    FleetReadinessReport,
)
from ontrack.orchestrator.engine import AuditOrchestrator


def load_fleet_manifest(path: Path | str) -> FleetManifest:
    """Load a YAML or JSON FleetManifest defining an organization's multi-project portfolio."""
    p = Path(path)
    raw_text = p.read_text(encoding="utf-8")
    data = json.loads(raw_text) if p.suffix.lower() == ".json" else yaml.safe_load(raw_text)
    return FleetManifest.model_validate(data)


class FleetManager:
    """Coordinates 14-layer audits across multiple projects and aggregates org-wide risk telemetry."""

    def run_fleet(
        self,
        manifest: FleetManifest,
        *,
        base_dir: Path | None = None,
        team_filter: str | None = None,
        tag_filter: str | None = None,
    ) -> FleetReadinessReport:
        entries = list(manifest.projects)
        if team_filter:
            entries = [e for e in entries if e.team.lower() == team_filter.lower()]
        if tag_filter:
            entries = [e for e in entries if any(t.lower() == tag_filter.lower() for t in e.tags)]

        results: list[FleetProjectResult] = []
        layer_failures: Counter[str] = Counter()
        rule_counts: Counter[str] = Counter()
        rule_titles: dict[str, str] = {}

        ready = conditional = needs_ver = blocked = 0
        total_findings = total_crit = total_high = 0

        for entry in entries:
            target = entry.source_uri
            if base_dir is not None and not target.startswith(("http://", "https://", "git@")):
                cand = Path(target)
                if not cand.is_absolute():
                    target = str((base_dir / cand).resolve())

            flags = {
                "enable_functional": entry.all_phases,
                "enable_security": entry.all_phases,
                "enable_arch_db": entry.all_phases,
                "enable_performance": entry.all_phases,
                "enable_devops": entry.all_phases,
                "enable_observability": entry.all_phases,
            }
            try:
                if entry.mode == "multi_agent":
                    report = MultiAgentWorkflow(**flags).run(target).assessment_report
                else:
                    report = AuditOrchestrator(**flags).audit_workspace_path(target)

                verdict = report.release_decision.verdict
                if verdict == ReadinessVerdict.READY:
                    ready += 1
                elif verdict == ReadinessVerdict.CONDITIONAL:
                    conditional += 1
                elif verdict == ReadinessVerdict.NEEDS_VERIFICATION:
                    needs_ver += 1
                else:
                    blocked += 1

                by_sev = report.findings_by_severity()
                c_cnt = len(by_sev[Severity.CRITICAL])
                h_cnt = len(by_sev[Severity.HIGH])
                f_cnt = len(report.findings)
                total_findings += f_cnt
                total_crit += c_cnt
                total_high += h_cnt

                failed_layers: list[str] = []
                layer_statuses: dict[str, str] = {}
                for la in report.layer_assessments:
                    layer_statuses[la.layer.value] = la.status.value
                    if la.status == LayerStatus.FAIL:
                        failed_layers.append(la.layer.value)
                        layer_failures[la.layer.value] += 1

                for f in report.findings:
                    rule_counts[f.rule_id] += 1
                    rule_titles.setdefault(f.rule_id, f.title)

                results.append(
                    FleetProjectResult(
                        project_id=entry.project_id,
                        name=entry.name,
                        team=entry.team,
                        tier=entry.tier,
                        tags=list(entry.tags),
                        verdict=verdict,
                        findings_total=f_cnt,
                        critical_count=c_cnt,
                        high_count=h_cnt,
                        failed_layers=failed_layers,
                        layer_statuses=layer_statuses,
                    )
                )
            except Exception as exc:
                blocked += 1
                results.append(
                    FleetProjectResult(
                        project_id=entry.project_id,
                        name=entry.name,
                        team=entry.team,
                        tier=entry.tier,
                        tags=list(entry.tags),
                        verdict=ReadinessVerdict.BLOCKED,
                        error=str(exc),
                    )
                )

        top_rules = [
            {"rule_id": rid, "count": cnt, "sample_title": rule_titles.get(rid, "")}
            for rid, cnt in rule_counts.most_common(10)
        ]

        return FleetReadinessReport(
            organization=manifest.organization,
            total_projects=len(results),
            ready_count=ready,
            conditional_count=conditional,
            needs_verification_count=needs_ver,
            blocked_count=blocked,
            total_findings=total_findings,
            total_critical=total_crit,
            total_high=total_high,
            layer_failure_heatmap=dict(layer_failures.most_common()),
            top_recurring_rules=top_rules,
            projects=results,
        )
