"""Phase 9 Specialized Agents (all 13 agents from Section 3) and Dynamic Tool Selector."""

from __future__ import annotations

import time

from ontrack.agents.llm import StructuredLLMClient, to_ai_interpretation
from ontrack.agents.models import (
    AgentExecutionRecord,
    AgentToolSelection,
    FindingReview,
    RemediationProposal,
    ReviewVerdict,
)
from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import (
    AGENT_REGISTRY,
    AgentRole,
    EngineeringLayer,
)
from ontrack.domain.models import (
    EvidenceRecord,
    ExecutionPlan,
    Finding,
    LayerAssessment,
    Severity,
)
from ontrack.orchestrator.checks.base import LayerCheck
from ontrack.orchestrator.planner import ExecutionPlanner

DOMAIN_AGENT_ROLES: tuple[AgentRole, ...] = (
    AgentRole.ARCHITECTURE,
    AgentRole.FRONTEND,
    AgentRole.BACKEND,
    AgentRole.DATABASE,
    AgentRole.IDENTITY,
    AgentRole.INFRASTRUCTURE,
    AgentRole.DEVOPS,
    AgentRole.SECURITY,
    AgentRole.PERFORMANCE,
    AgentRole.OBSERVABILITY,
    AgentRole.QA,
)

_PRIORITY_BY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "P0",
    Severity.HIGH: "P1",
    Severity.MEDIUM: "P2",
    Severity.LOW: "P3",
    Severity.INFO: "P3",
}

_VERIFY_CMD_BY_LAYER: dict[EngineeringLayer, str] = {
    EngineeringLayer.SYSTEM_DESIGN: "ontrack arch design <project>",
    EngineeringLayer.SYSTEM_ARCHITECTURE: "ontrack arch analyze <project>",
    EngineeringLayer.FRONTEND: "ontrack test frontend <project>",
    EngineeringLayer.APIS_BACKEND: "ontrack test api <project>",
    EngineeringLayer.DATABASES_STORAGE: "ontrack db audit <project>",
    EngineeringLayer.AUTH_PERMISSIONS: "ontrack security auth <project>",
    EngineeringLayer.HOSTING_CLOUD: "ontrack infra hosting <project>",
    EngineeringLayer.CICD_VERSION_CONTROL: "ontrack infra cicd <project>",
    EngineeringLayer.SECURITY: "ontrack security scan <project> && ontrack security dast <project>",
    EngineeringLayer.CACHING_CDN: "ontrack perf cache <project>",
    EngineeringLayer.ERROR_TRACKING_LOGS: "ontrack obs logs <project>",
    EngineeringLayer.MONITORING_ALERTS: "ontrack obs monitoring <project>",
    EngineeringLayer.TESTING: "ontrack test suite <project> --coverage",
    EngineeringLayer.SCALING: "ontrack perf load <project>",
}


class ToolSelector:
    """Dynamically selects active specialist agents and checks based on discovered ProjectProfile."""

    def select(
        self,
        profile: ProjectProfile,
        available_checks: list[LayerCheck],
    ) -> tuple[ExecutionPlan, list[AgentToolSelection]]:
        planner = ExecutionPlanner(available_checks)
        plan = planner.build_plan(profile)
        plan_by_layer = {lp.layer: lp for lp in plan.layers}
        selections: list[AgentToolSelection] = []

        for role in DOMAIN_AGENT_ROLES:
            defn = AGENT_REGISTRY[role]
            active_layers: list[EngineeringLayer] = []
            selected_checks: list[str] = []
            reasons: list[str] = []

            for layer in defn.layers:
                lp = plan_by_layer.get(layer)
                if lp is None:
                    continue
                if lp.applicable:
                    active_layers.append(layer)
                    selected_checks.extend(lp.planned_checks)
                    reasons.append(f"{lp.display_name}: {lp.applicability_reason}")
                else:
                    reasons.append(f"{lp.display_name} skipped ({lp.applicability_reason})")

            selections.append(
                AgentToolSelection(
                    agent=role,
                    display_name=defn.display_name,
                    active=bool(active_layers),
                    reason="; ".join(reasons) or defn.responsibility,
                    layers=active_layers,
                    selected_check_ids=selected_checks,
                )
            )

        # Review & Remediation agents are always active in the multi-agent pipeline
        for meta_role in (AgentRole.REVIEW, AgentRole.REMEDIATION):
            defn = AGENT_REGISTRY[meta_role]
            selections.append(
                AgentToolSelection(
                    agent=meta_role,
                    display_name=defn.display_name,
                    active=True,
                    reason=defn.responsibility,
                    layers=[],
                    selected_check_ids=[],
                )
            )

        return plan, selections


class DomainSpecialistAgent:
    """Base implementation for each of the 11 domain-specialist engineering agents."""

    def __init__(self, role: AgentRole) -> None:
        self.role = role
        self.definition = AGENT_REGISTRY[role]

    def synthesize(
        self,
        *,
        selection: AgentToolSelection,
        layer_assessments: list[LayerAssessment],
        findings: list[Finding],
        evidence_store: dict[str, EvidenceRecord],
        llm: StructuredLLMClient,
    ) -> AgentExecutionRecord:
        t0 = time.perf_counter()
        my_layers = [la for la in layer_assessments if la.layer in self.definition.layers]
        my_findings = [f for f in findings if f.layer in self.definition.layers]

        my_ev_ids: list[str] = []
        for la in my_layers:
            for eid in la.evidence_ids:
                if eid in evidence_store and eid not in my_ev_ids:
                    my_ev_ids.append(eid)
        my_evidence = [evidence_store[eid] for eid in my_ev_ids]

        explanation = llm.explain_agent_results(
            agent=self.role,
            layer_assessments=my_layers,
            findings=my_findings,
            evidence_records=my_evidence,
        )
        ai_interp = to_ai_interpretation(
            agent=self.role,
            model_name=llm.model_name,
            explanation=explanation,
        )

        # Attach separated AI interpretation to each owned LayerAssessment (evidence remains untouched)
        for la in my_layers:
            la.ai_interpretation = ai_interp

        checks_run = [chk for la in my_layers for chk in la.checks_executed]
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return AgentExecutionRecord(
            agent=self.role,
            display_name=self.definition.display_name,
            executed=selection.active,
            layers_covered=[la.layer for la in my_layers],
            checks_run=checks_run,
            evidence_ids_cited=explanation.cited_evidence_ids,
            finding_ids_produced=[f.finding_id for f in my_findings],
            ai_interpretation=ai_interp,
            duration_ms=duration_ms,
        )


def create_domain_agents() -> dict[AgentRole, DomainSpecialistAgent]:
    """Instantiate all 11 specialized domain agents."""
    return {role: DomainSpecialistAgent(role) for role in DOMAIN_AGENT_ROLES}


class ReviewAgent:
    """Agent #12: Independently verifies that every finding is backed by deterministic EvidenceRecords."""

    role = AgentRole.REVIEW
    definition = AGENT_REGISTRY[AgentRole.REVIEW]

    def review_findings(
        self,
        findings: list[Finding],
        evidence_store: dict[str, EvidenceRecord],
    ) -> tuple[list[FindingReview], AgentExecutionRecord]:
        t0 = time.perf_counter()
        reviews: list[FindingReview] = []
        all_verified_ev: list[str] = []

        for f in findings:
            verified_ids: list[str] = []
            missing_ids: list[str] = []
            for eid in f.evidence_ids:
                ev = evidence_store.get(eid)
                if ev is not None and bool(ev.content_sha256):
                    verified_ids.append(eid)
                    if eid not in all_verified_ev:
                        all_verified_ev.append(eid)
                else:
                    missing_ids.append(eid)

            if verified_ids and not missing_ids:
                verdict = ReviewVerdict.VERIFIED
                rationale = (
                    f"Confirmed by {len(verified_ids)} SHA-256 verified evidence record(s): "
                    f"{', '.join(verified_ids)}."
                )
            elif verified_ids and missing_ids:
                verdict = ReviewVerdict.NEEDS_MORE_EVIDENCE
                rationale = (
                    f"Partial evidence match: verified {verified_ids}, missing {missing_ids}."
                )
            else:
                verdict = ReviewVerdict.REJECTED_UNGROUNDED
                rationale = "Finding cites zero valid EvidenceRecord entries in evidence_store."

            reviews.append(
                FindingReview(
                    finding_id=f.finding_id,
                    rule_id=f.rule_id,
                    verdict=verdict,
                    evidence_ids_verified=verified_ids,
                    missing_evidence_ids=missing_ids,
                    rationale=rationale,
                )
            )

        verified_cnt = sum(1 for r in reviews if r.verdict == ReviewVerdict.VERIFIED)
        rejected_cnt = sum(1 for r in reviews if r.verdict == ReviewVerdict.REJECTED_UNGROUNDED)

        from ontrack.domain.models import AIInterpretation

        interp = AIInterpretation(
            model_name="ontrack-review-verifier-v1",
            agent=self.role,
            summary=(
                f"Review Agent inspected {len(reviews)} finding(s): "
                f"{verified_cnt} verified with SHA-256 evidence, {rejected_cnt} rejected as ungrounded."
            ),
            confidence=0.98 if all_verified_ev or not findings else 0.7,
            caveats=(
                [f"{rejected_cnt} ungrounded finding(s) rejected."] if rejected_cnt else []
            ),
        )
        record = AgentExecutionRecord(
            agent=self.role,
            display_name=self.definition.display_name,
            executed=True,
            layers_covered=[],
            checks_run=["review.evidence_integrity_audit"],
            evidence_ids_cited=all_verified_ev,
            finding_ids_produced=[f.finding_id for f in findings],
            ai_interpretation=interp,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
        return reviews, record


class RemediationAgent:
    """Agent #13: Produces prioritized, human-approved RemediationProposals for verified findings."""

    role = AgentRole.REMEDIATION
    definition = AGENT_REGISTRY[AgentRole.REMEDIATION]

    def propose_remediations(
        self,
        findings: list[Finding],
        reviews: list[FindingReview],
    ) -> tuple[list[RemediationProposal], AgentExecutionRecord]:
        t0 = time.perf_counter()
        review_by_id = {r.finding_id: r for r in reviews}
        sev_rank = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        verified_findings = sorted(
            [
                f
                for f in findings
                if review_by_id.get(f.finding_id)
                and review_by_id[f.finding_id].verdict == ReviewVerdict.VERIFIED
            ],
            key=lambda f: (sev_rank[f.severity], f.layer.value, f.rule_id),
        )

        proposals: list[RemediationProposal] = []
        ev_cited: list[str] = []
        for idx, f in enumerate(verified_findings, start=1):
            for eid in f.evidence_ids:
                if eid not in ev_cited:
                    ev_cited.append(eid)
            targets = sorted(
                {
                    loc.file_path or loc.endpoint or loc.config_key
                    for loc in f.affected_locations
                    if (loc.file_path or loc.endpoint or loc.config_key)
                }
            )
            verify_cmds = [
                _VERIFY_CMD_BY_LAYER.get(f.layer, "ontrack audit <project>"),
                "ontrack test suite <project>",
            ]
            proposals.append(
                RemediationProposal(
                    proposal_id=f"REM-{idx:04d}",
                    finding_id=f.finding_id,
                    rule_id=f.rule_id,
                    layer=f.layer,
                    priority=_PRIORITY_BY_SEVERITY[f.severity],
                    title=f"Remediate {f.rule_id}: {f.title}",
                    root_cause=f.description,
                    fix_steps=[
                        f.recommendation,
                        "Add or update an automated regression test covering this defect.",
                        "Re-run verification check and confirm the finding is resolved.",
                    ],
                    target_files=targets,
                    verification_commands=verify_cmds,
                    requires_human_approval=True,
                )
            )

        from ontrack.domain.models import AIInterpretation

        p0_count = sum(1 for p in proposals if p.priority == "P0")
        interp = AIInterpretation(
            model_name="ontrack-remediation-planner-v1",
            agent=self.role,
            summary=(
                f"Remediation Agent generated {len(proposals)} structured fix proposal(s) "
                f"({p0_count} P0 critical blockers), all gated on human approval and regression re-verification."
            ),
            confidence=0.95 if ev_cited or not proposals else 0.7,
            caveats=["Patches require human approval before application (Phase 10 remediation engine)."],
        )
        record = AgentExecutionRecord(
            agent=self.role,
            display_name=self.definition.display_name,
            executed=True,
            layers_covered=[],
            checks_run=["remediation.proposal_synthesis"],
            evidence_ids_cited=ev_cited,
            finding_ids_produced=[p.finding_id for p in proposals],
            ai_interpretation=interp,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
        return proposals, record
