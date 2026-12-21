"""Phase 9 LangGraph Multi-Agent Workflow Orchestrator (13 specialized agents over StateGraph)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, TypedDict
import uuid

from langgraph.graph import END, START, StateGraph

from ontrack.agents.evaluator import HallucinationEvaluator
from ontrack.agents.llm import DeterministicEvidenceReasoner, StructuredLLMClient
from ontrack.agents.models import (
    AgentExecutionRecord,
    AgentToolSelection,
    FindingReview,
    LLMEvalReport,
    MultiAgentRunReport,
    RemediationProposal,
)
from ontrack.agents.specialists import (
    DOMAIN_AGENT_ROLES,
    RemediationAgent,
    ReviewAgent,
    ToolSelector,
    create_domain_agents,
)
from ontrack.discovery.ingest import open_project_source
from ontrack.discovery.scanner import ProjectDiscoveryEngine
from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.models import ExecutionPlan, UnifiedAssessmentReport
from ontrack.orchestrator.checks.base import LayerCheck
from ontrack.orchestrator.engine import AuditOrchestrator


class _WorkflowState(TypedDict, total=False):
    workflow_id: str
    root_path: Path
    source_target: str
    nodes_executed: list[str]
    profile: ProjectProfile
    execution_plan: ExecutionPlan
    tool_selections: list[AgentToolSelection]
    assessment_report: UnifiedAssessmentReport
    agent_records: list[AgentExecutionRecord]
    finding_reviews: list[FindingReview]
    llm_eval: LLMEvalReport
    remediation_proposals: list[RemediationProposal]


class MultiAgentWorkflow:
    """
    LangGraph StateGraph orchestrating all 13 OnTrack AI agents:
    discover -> select_tools -> execute_tools -> run_domain_agents
      -> review_findings -> evaluate_hallucinations -> propose_remediations.
    """

    def __init__(
        self,
        *,
        llm: StructuredLLMClient | None = None,
        enable_functional: bool = False,
        enable_security: bool = False,
        enable_arch_db: bool = False,
        enable_performance: bool = False,
        enable_devops: bool = False,
        enable_observability: bool = False,
        enable_sandbox: bool = False,
        api_url: str | None = None,
        asgi_app: str | None = None,
        frontend_url: str | None = None,
        error_endpoint: str | None = None,
        custom_checks: list[LayerCheck] | None = None,
    ) -> None:
        self._llm: StructuredLLMClient = llm or DeterministicEvidenceReasoner()
        self._orchestrator = AuditOrchestrator(
            checks=custom_checks,
            enable_sandbox=enable_sandbox,
            enable_functional=enable_functional,
            enable_security=enable_security,
            enable_arch_db=enable_arch_db,
            enable_performance=enable_performance,
            enable_devops=enable_devops,
            enable_observability=enable_observability,
            api_url=api_url,
            asgi_app=asgi_app,
            frontend_url=frontend_url,
            error_endpoint=error_endpoint,
        )
        self._domain_agents = create_domain_agents()
        self._tool_selector = ToolSelector()
        self._review_agent = ReviewAgent()
        self._remediation_agent = RemediationAgent()
        self._evaluator = HallucinationEvaluator()
        self._graph = self._compile_graph()

    def _compile_graph(self) -> Any:
        builder: StateGraph = StateGraph(_WorkflowState)

        builder.add_node("discover", self._node_discover)
        builder.add_node("select_tools", self._node_select_tools)
        builder.add_node("execute_tools", self._node_execute_tools)
        builder.add_node("run_domain_agents", self._node_run_domain_agents)
        builder.add_node("review_findings", self._node_review_findings)
        builder.add_node("evaluate_hallucinations", self._node_evaluate_hallucinations)
        builder.add_node("propose_remediations", self._node_propose_remediations)

        builder.add_edge(START, "discover")
        builder.add_edge("discover", "select_tools")
        builder.add_edge("select_tools", "execute_tools")
        builder.add_edge("execute_tools", "run_domain_agents")
        builder.add_edge("run_domain_agents", "review_findings")
        builder.add_edge("review_findings", "evaluate_hallucinations")
        builder.add_edge("evaluate_hallucinations", "propose_remediations")
        builder.add_edge("propose_remediations", END)

        return builder.compile()

    def _node_discover(self, state: _WorkflowState) -> _WorkflowState:
        with open_project_source(state["source_target"]) as ws:
            structure = ProjectDiscoveryEngine().scan_workspace(ws)
        return {
            "profile": structure.profile,
            "nodes_executed": [*state.get("nodes_executed", []), "discover"],
        }

    def _node_select_tools(self, state: _WorkflowState) -> _WorkflowState:
        plan, selections = self._tool_selector.select(
            state["profile"], self._orchestrator._checks
        )
        return {
            "execution_plan": plan,
            "tool_selections": selections,
            "nodes_executed": [*state.get("nodes_executed", []), "select_tools"],
        }

    def _node_execute_tools(self, state: _WorkflowState) -> _WorkflowState:
        report = self._orchestrator.audit_workspace_path(state["root_path"])
        return {
            "assessment_report": report,
            "nodes_executed": [*state.get("nodes_executed", []), "execute_tools"],
        }

    def _node_run_domain_agents(self, state: _WorkflowState) -> _WorkflowState:
        report = state["assessment_report"]
        sel_by_role = {s.agent: s for s in state["tool_selections"]}
        records: list[AgentExecutionRecord] = []

        for role in DOMAIN_AGENT_ROLES:
            agent = self._domain_agents[role]
            rec = agent.synthesize(
                selection=sel_by_role[role],
                layer_assessments=report.layer_assessments,
                findings=report.findings,
                evidence_store=report.evidence_store,
                llm=self._llm,
            )
            records.append(rec)

        return {
            "agent_records": records,
            "assessment_report": report,
            "nodes_executed": [*state.get("nodes_executed", []), "run_domain_agents"],
        }

    def _node_review_findings(self, state: _WorkflowState) -> _WorkflowState:
        report = state["assessment_report"]
        reviews, rev_record = self._review_agent.review_findings(
            report.findings, report.evidence_store
        )
        return {
            "finding_reviews": reviews,
            "agent_records": [*state.get("agent_records", []), rev_record],
            "nodes_executed": [*state.get("nodes_executed", []), "review_findings"],
        }

    def _node_evaluate_hallucinations(self, state: _WorkflowState) -> _WorkflowState:
        report = state["assessment_report"]
        eval_report = self._evaluator.evaluate(
            agent_records=state.get("agent_records", []),
            layer_assessments=report.layer_assessments,
            evidence_store=report.evidence_store,
            project_root=state["root_path"],
        )
        return {
            "llm_eval": eval_report,
            "nodes_executed": [*state.get("nodes_executed", []), "evaluate_hallucinations"],
        }

    def _node_propose_remediations(self, state: _WorkflowState) -> _WorkflowState:
        report = state["assessment_report"]
        proposals, rem_record = self._remediation_agent.propose_remediations(
            report.findings, state.get("finding_reviews", [])
        )
        return {
            "remediation_proposals": proposals,
            "agent_records": [*state.get("agent_records", []), rem_record],
            "nodes_executed": [*state.get("nodes_executed", []), "propose_remediations"],
        }

    def draw_mermaid(self) -> str:
        """Render the compiled LangGraph workflow as a Mermaid diagram."""
        try:
            return str(self._graph.get_graph().draw_mermaid())
        except Exception:
            return (
                "flowchart TD\n"
                "    START --> discover --> select_tools --> execute_tools\n"
                "    execute_tools --> run_domain_agents --> review_findings\n"
                "    review_findings --> evaluate_hallucinations --> propose_remediations --> END"
            )

    def run(self, target: str | Path) -> MultiAgentRunReport:
        """Execute the full LangGraph 13-agent workflow against a local directory, ZIP, or Git URL."""
        workflow_id = f"WF-{uuid.uuid4().hex[:10].upper()}"
        with open_project_source(target) as workspace:
            initial: _WorkflowState = {
                "workflow_id": workflow_id,
                "root_path": workspace.root_path,
                "source_target": str(workspace.root_path),
                "nodes_executed": [],
            }
            final_state: _WorkflowState = self._graph.invoke(initial)

        return MultiAgentRunReport(
            workflow_id=workflow_id,
            engine="langgraph.StateGraph",
            llm_backend=self._llm.backend_name,
            workflow_nodes_executed=final_state["nodes_executed"],
            tool_selections=final_state["tool_selections"],
            agent_records=final_state["agent_records"],
            finding_reviews=final_state["finding_reviews"],
            remediation_proposals=final_state["remediation_proposals"],
            llm_eval=final_state["llm_eval"],
            assessment_report=final_state["assessment_report"],
            mermaid_workflow=self.draw_mermaid(),
        )
