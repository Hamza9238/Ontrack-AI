"""Phase 9 AI Multi-Agent Orchestration: 13 specialized agents, LangGraph workflow, and hallucination evaluation."""

from ontrack.agents.evaluator import HallucinationEvaluator
from ontrack.agents.llm import (
    DeterministicEvidenceReasoner,
    OpenAICompatibleLLMClient,
    StructuredAgentExplanation,
    StructuredLLMClient,
)
from ontrack.agents.models import (
    AgentExecutionRecord,
    AgentToolSelection,
    FindingReview,
    HallucinationFlag,
    LLMEvalReport,
    MultiAgentRunReport,
    RemediationProposal,
    ReviewVerdict,
)
from ontrack.agents.specialists import (
    DOMAIN_AGENT_ROLES,
    DomainSpecialistAgent,
    RemediationAgent,
    ReviewAgent,
    ToolSelector,
    create_domain_agents,
)
from ontrack.agents.workflow import MultiAgentWorkflow

__all__ = [
    "AgentExecutionRecord",
    "AgentToolSelection",
    "DOMAIN_AGENT_ROLES",
    "DeterministicEvidenceReasoner",
    "DomainSpecialistAgent",
    "FindingReview",
    "HallucinationEvaluator",
    "HallucinationFlag",
    "LLMEvalReport",
    "MultiAgentRunReport",
    "MultiAgentWorkflow",
    "OpenAICompatibleLLMClient",
    "RemediationAgent",
    "RemediationProposal",
    "ReviewAgent",
    "ReviewVerdict",
    "StructuredAgentExplanation",
    "StructuredLLMClient",
    "ToolSelector",
    "create_domain_agents",
]
