"""Structured LLM client protocol, offline deterministic evidence reasoner, and OpenAI-compatible HTTPX adapter."""

from __future__ import annotations

import json
import os
from typing import Protocol

import httpx
from pydantic import BaseModel, Field

from ontrack.domain.layers import AGENT_REGISTRY, AgentRole
from ontrack.domain.models import (
    AIInterpretation,
    EvidenceRecord,
    Finding,
    LayerAssessment,
    LayerStatus,
)


class StructuredAgentExplanation(BaseModel):
    """Strict Pydantic schema enforced for every agent's structured reasoning output."""

    summary: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    cited_evidence_ids: list[str] = Field(default_factory=list)
    caveats: list[str] = Field(default_factory=list)


class StructuredLLMClient(Protocol):
    """Pluggable LLM provider contract producing strictly validated structured outputs."""

    backend_name: str
    model_name: str

    def explain_agent_results(
        self,
        *,
        agent: AgentRole,
        layer_assessments: list[LayerAssessment],
        findings: list[Finding],
        evidence_records: list[EvidenceRecord],
    ) -> StructuredAgentExplanation: ...


class DeterministicEvidenceReasoner:
    """
    Offline, zero-API-key structured reasoner grounded strictly in deterministic EvidenceRecords.

    Guarantees 100% deterministic, hallucination-free explanations and honest caveats
    whenever layers remain PARTIAL or NOT_TESTED.
    """

    backend_name = "deterministic_evidence_reasoner"
    model_name = "ontrack-grounded-v1"

    def explain_agent_results(
        self,
        *,
        agent: AgentRole,
        layer_assessments: list[LayerAssessment],
        findings: list[Finding],
        evidence_records: list[EvidenceRecord],
    ) -> StructuredAgentExplanation:
        agent_name = AGENT_REGISTRY[agent].display_name
        ev_ids = [ev.evidence_id for ev in evidence_records]
        caveats: list[str] = []

        if not layer_assessments:
            return StructuredAgentExplanation(
                summary=f"{agent_name} had no applicable layers assigned for this project.",
                confidence=0.95,
                cited_evidence_ids=[],
                caveats=["No applicable layers to assess."],
            )

        status_parts: list[str] = []
        for la in layer_assessments:
            status_parts.append(f"{la.display_name}={la.status.value}")
            if la.unverified_modes:
                unv = ", ".join(m.value for m in la.unverified_modes)
                caveats.append(f"{la.display_name} still requires verification modes: {unv}.")
            if la.status == LayerStatus.NOT_TESTED:
                caveats.append(f"{la.display_name} was NOT_TESTED in this run.")

        if findings:
            top_rules = ", ".join(sorted({f.rule_id for f in findings})[:6])
            summary = (
                f"{agent_name} evaluated {', '.join(status_parts)} using {len(ev_ids)} evidence record(s) "
                f"and confirmed {len(findings)} issue(s) ({top_rules})."
            )
            confidence = 0.92 if ev_ids else 0.5
        elif any(la.status == LayerStatus.PASS for la in layer_assessments):
            summary = (
                f"{agent_name} verified {', '.join(status_parts)} across {len(ev_ids)} evidence record(s) "
                "with zero confirmed defects."
            )
            confidence = 0.95 if ev_ids else 0.5
        elif all(la.status == LayerStatus.NOT_APPLICABLE for la in layer_assessments):
            summary = f"{agent_name} marked assigned layer(s) NOT_APPLICABLE based on project discovery."
            confidence = 0.9
        else:
            summary = (
                f"{agent_name} completed partial verification ({', '.join(status_parts)}) "
                f"across {len(ev_ids)} evidence record(s); remaining verification modes are still required."
            )
            confidence = 0.75 if ev_ids else 0.45

        return StructuredAgentExplanation(
            summary=summary,
            confidence=confidence,
            cited_evidence_ids=ev_ids,
            caveats=caveats,
        )


class OpenAICompatibleLLMClient:
    """
    Calls any OpenAI-compatible `/chat/completions` endpoint (OpenAI, Ollama, vLLM, OpenRouter, Groq)
    via HTTPX and validates responses into `StructuredAgentExplanation`.

    Falls back gracefully to `DeterministicEvidenceReasoner` if the remote API is unreachable or invalid.
    """

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        model_name: str = "gpt-4o-mini",
        timeout_seconds: float = 30.0,
    ) -> None:
        self.base_url = (base_url or os.getenv("ONTRACK_LLM_URL") or "https://api.openai.com/v1").rstrip("/")
        self.api_key = api_key or os.getenv("ONTRACK_LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or ""
        self.model_name = model_name
        self.backend_name = f"openai_compatible:{model_name}"
        self._timeout = timeout_seconds
        self._fallback = DeterministicEvidenceReasoner()

    def explain_agent_results(
        self,
        *,
        agent: AgentRole,
        layer_assessments: list[LayerAssessment],
        findings: list[Finding],
        evidence_records: list[EvidenceRecord],
    ) -> StructuredAgentExplanation:
        if not self.api_key and "localhost" not in self.base_url and "127.0.0.1" not in self.base_url:
            res = self._fallback.explain_agent_results(
                agent=agent,
                layer_assessments=layer_assessments,
                findings=findings,
                evidence_records=evidence_records,
            )
            res.caveats.append("No LLM API key configured; used deterministic evidence reasoner.")
            return res

        agent_def = AGENT_REGISTRY[agent]
        prompt_payload = {
            "agent": agent_def.display_name,
            "responsibility": agent_def.responsibility,
            "layers": [
                {
                    "name": la.display_name,
                    "status": la.status.value,
                    "unverified_modes": [m.value for m in la.unverified_modes],
                    "reason": la.status_reason,
                }
                for la in layer_assessments
            ],
            "findings": [
                {
                    "id": f.finding_id,
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "title": f.title,
                    "evidence_ids": f.evidence_ids,
                }
                for f in findings[:20]
            ],
            "evidence_records": [
                {
                    "evidence_id": ev.evidence_id,
                    "tool": ev.tool_name,
                    "mode": ev.verification_mode.value,
                    "summary": ev.summary,
                }
                for ev in evidence_records[:25]
            ],
        }

        system_msg = (
            "You are a strict, evidence-grounded software engineering auditor for OnTrack AI. "
            "ONLY reference evidence_ids and files present in the JSON input. Never claim a layer passed "
            "if its status is FAIL, PARTIAL, or NOT_TESTED. Return ONLY valid JSON matching: "
            '{"summary": str, "confidence": float (0..1), "cited_evidence_ids": [str], "caveats": [str]}.'
        )

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        body = {
            "model": self.model_name,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_msg},
                {"role": "user", "content": json.dumps(prompt_payload)},
            ],
        }

        try:
            with httpx.Client(base_url=self.base_url, headers=headers, timeout=self._timeout) as client:
                resp = client.post("/chat/completions", json=body)
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")
                content = resp.json()["choices"][0]["message"]["content"]
                return StructuredAgentExplanation.model_validate_json(content)
        except Exception as exc:
            res = self._fallback.explain_agent_results(
                agent=agent,
                layer_assessments=layer_assessments,
                findings=findings,
                evidence_records=evidence_records,
            )
            res.caveats.append(f"LLM API fallback triggered ({exc}); used deterministic evidence reasoner.")
            return res


def to_ai_interpretation(
    *,
    agent: AgentRole,
    model_name: str,
    explanation: StructuredAgentExplanation,
) -> AIInterpretation:
    """Convert validated structured explanation into domain AIInterpretation (separate from EvidenceRecord)."""
    return AIInterpretation(
        model_name=model_name,
        agent=agent,
        summary=explanation.summary,
        confidence=explanation.confidence,
        caveats=explanation.caveats,
    )
