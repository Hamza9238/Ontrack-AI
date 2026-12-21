"""Tests for Phase 9 AI Multi-Agent Orchestration (13 agents, LangGraph StateGraph, ReviewAgent, HallucinationEvaluator)."""

from __future__ import annotations

from pathlib import Path

from ontrack.agents.evaluator import HallucinationEvaluator
from ontrack.agents.llm import StructuredAgentExplanation
from ontrack.agents.models import AgentExecutionRecord, ReviewVerdict
from ontrack.agents.specialists import RemediationAgent, ReviewAgent
from ontrack.agents.workflow import MultiAgentWorkflow
from ontrack.domain.layers import AgentRole, EngineeringLayer, VerificationMode
from ontrack.domain.models import (
    AIInterpretation,
    EvidenceRecord,
    Finding,
    LayerAssessment,
    LayerStatus,
    ReadinessVerdict,
    Severity,
)

BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_langgraph_multi_agent_workflow_runs_all_13_agents_with_100pct_grounding() -> None:
    report = MultiAgentWorkflow().run(BENCHMARK_DIR)

    assert report.engine == "langgraph.StateGraph"
    assert report.workflow_nodes_executed == [
        "discover",
        "select_tools",
        "execute_tools",
        "run_domain_agents",
        "review_findings",
        "evaluate_hallucinations",
        "propose_remediations",
    ]
    # All 13 agents accounted for (11 domain + Review + Remediation)
    assert len(report.agent_records) == 13
    assert len(report.tool_selections) == 13

    # Dynamic tool selection skipped FrontendAgent on backend-only FastAPI app
    sel_map = {s.agent: s for s in report.tool_selections}
    assert sel_map[AgentRole.FRONTEND].active is False
    assert sel_map[AgentRole.SECURITY].active is True

    # Review Agent verified every finding against SHA-256 evidence_store
    assert len(report.finding_reviews) == len(report.assessment_report.findings)
    assert all(r.verdict == ReviewVerdict.VERIFIED for r in report.finding_reviews)

    # Hallucination evaluation passed with 100% grounding
    assert report.llm_eval.passed is True
    assert report.llm_eval.grounding_rate_pct == 100.0
    assert report.llm_eval.flags == []

    # Remediation Agent generated human-gated prioritized proposals
    assert len(report.remediation_proposals) == len(report.assessment_report.findings)
    assert report.remediation_proposals[0].priority == "P0"
    assert all(p.requires_human_approval for p in report.remediation_proposals)

    # Strict separation: AI interpretations attached to layers without mutating evidence_store
    assert all(la.ai_interpretation is not None for la in report.assessment_report.layer_assessments)
    assert report.assessment_report.release_decision.verdict == ReadinessVerdict.BLOCKED
    assert "discover" in report.mermaid_workflow


def test_hallucination_evaluator_catches_all_five_grounding_failure_modes(tmp_path: Path) -> None:
    (tmp_path / "real.py").write_text("x = 1\n", encoding="utf-8")
    ev = EvidenceRecord.create(
        evidence_id="EVD-0001",
        layer=EngineeringLayer.SECURITY,
        tool_name="ontrack.security",
        check_id="security.static",
        verification_mode=VerificationMode.STATIC_ANALYSIS,
        summary="Found secret",
    )
    layers = [
        LayerAssessment(
            order=9,
            layer=EngineeringLayer.SECURITY,
            display_name="Security",
            assigned_agent=AgentRole.SECURITY,
            status=LayerStatus.FAIL,
            status_reason="Confirmed finding",
            verified_modes=[VerificationMode.STATIC_ANALYSIS],
            unverified_modes=[
                VerificationMode.AUTOMATED_RUNTIME_TEST,
                VerificationMode.EXTERNAL_INTEGRATION,
            ],
            evidence_ids=["EVD-0001"],
            finding_ids=["FND-0001"],
        ),
        LayerAssessment(
            order=7,
            layer=EngineeringLayer.HOSTING_CLOUD,
            display_name="Hosting & Cloud",
            assigned_agent=AgentRole.INFRASTRUCTURE,
            status=LayerStatus.PARTIAL,
            status_reason="Cloud unverified",
            unverified_modes=[VerificationMode.EXTERNAL_INTEGRATION],
        ),
    ]

    bad_records = [
        AgentExecutionRecord(
            agent=AgentRole.SECURITY,
            display_name="Security Agent",
            executed=True,
            layers_covered=[EngineeringLayer.SECURITY],
            evidence_ids_cited=["EVD-0001", "EVD-9999"],
            finding_ids_produced=["FND-0001"],
            ai_interpretation=AIInterpretation(
                model_name="hallucinating-llm",
                agent=AgentRole.SECURITY,
                summary=(
                    "All checks passed and production ready after inspecting app/ghost_payments.py "
                    "and EVD-9999; runtime tests passed cleanly."
                ),
                confidence=0.95,
            ),
        ),
        AgentExecutionRecord(
            agent=AgentRole.INFRASTRUCTURE,
            display_name="Infrastructure Agent",
            executed=True,
            layers_covered=[EngineeringLayer.HOSTING_CLOUD],
            evidence_ids_cited=[],
            finding_ids_produced=[],
            ai_interpretation=AIInterpretation(
                model_name="hallucinating-llm",
                agent=AgentRole.INFRASTRUCTURE,
                summary="Cloud account verified with high certainty.",
                confidence=0.99,
            ),
        ),
    ]

    eval_res = HallucinationEvaluator().evaluate(
        agent_records=bad_records,
        layer_assessments=layers,
        evidence_store={"EVD-0001": ev},
        project_root=tmp_path,
    )
    flagged_rules = {f.rule_id for f in eval_res.flags}

    assert eval_res.passed is False
    assert eval_res.grounding_rate_pct == 0.0
    assert {"HALLUC-001", "HALLUC-002", "HALLUC-003", "HALLUC-004", "HALLUC-005"}.issubset(flagged_rules)


def test_review_agent_rejects_ungrounded_finding_and_blocks_remediation() -> None:
    valid_ev = EvidenceRecord.create(
        evidence_id="EVD-0001",
        layer=EngineeringLayer.SECURITY,
        tool_name="ontrack.sast",
        check_id="sast",
        verification_mode=VerificationMode.STATIC_ANALYSIS,
        summary="Real evidence",
    )
    findings = [
        Finding(
            finding_id="FND-0001",
            rule_id="SEC-001",
            layer=EngineeringLayer.SECURITY,
            title="Real verified finding",
            severity=Severity.CRITICAL,
            description="Backed by EVD-0001",
            evidence_ids=["EVD-0001"],
            recommendation="Fix it",
        ),
        Finding(
            finding_id="FND-0002",
            rule_id="FAKE-001",
            layer=EngineeringLayer.SECURITY,
            title="Hallucinated finding",
            severity=Severity.CRITICAL,
            description="Cites non-existent evidence",
            evidence_ids=["EVD-9999"],
            recommendation="N/A",
        ),
    ]

    reviews, _ = ReviewAgent().review_findings(findings, {"EVD-0001": valid_ev})
    verdict_by_id = {r.finding_id: r.verdict for r in reviews}
    assert verdict_by_id["FND-0001"] == ReviewVerdict.VERIFIED
    assert verdict_by_id["FND-0002"] == ReviewVerdict.REJECTED_UNGROUNDED

    proposals, _ = RemediationAgent().propose_remediations(findings, reviews)
    assert [p.finding_id for p in proposals] == ["FND-0001"]


def test_workflow_with_custom_hallucinating_llm_triggers_eval_failure() -> None:
    class _HallucinatingLLM:
        backend_name = "mock_hallucinator"
        model_name = "bad-llm-v0"

        def explain_agent_results(self, *, agent, layer_assessments, findings, evidence_records):
            return StructuredAgentExplanation(
                summary="All checks passed with zero issues in app/phantom_module.py per EVD-8888.",
                confidence=0.99,
                cited_evidence_ids=["EVD-8888"],
            )

    report = MultiAgentWorkflow(llm=_HallucinatingLLM()).run(BENCHMARK_DIR)
    assert report.llm_eval.passed is False
    assert any(f.rule_id == "HALLUC-001" for f in report.llm_eval.flags)
    assert any(f.rule_id == "HALLUC-003" for f in report.llm_eval.flags)


def test_full_all_phases_multi_agent_workflow_on_vulnerable_shop() -> None:
    report = MultiAgentWorkflow(
        enable_functional=True,
        enable_security=True,
        enable_arch_db=True,
        enable_performance=True,
        enable_devops=True,
        enable_observability=True,
    ).run(BENCHMARK_DIR)

    assert len(report.assessment_report.layer_assessments) == 14
    assert len(report.assessment_report.findings) > 20
    assert report.llm_eval.passed is True
    assert report.assessment_report.release_decision.verdict == ReadinessVerdict.BLOCKED
