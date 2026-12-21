"""Phase 9 LLM Evaluation & Hallucination Checker: verifies agent interpretations against real evidence."""

from __future__ import annotations

import os
from pathlib import Path
import re

from ontrack.agents.models import (
    AgentExecutionRecord,
    HallucinationFlag,
    LLMEvalReport,
)
from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.domain.layers import VerificationMode
from ontrack.domain.models import (
    EvidenceRecord,
    LayerAssessment,
    LayerStatus,
)

_EVIDENCE_ID_RE = re.compile(r"\bEVD-\d{4}\b")
_FILE_PATH_RE = re.compile(
    r"\b([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.(?:py|js|ts|tsx|jsx|yml|yaml|json|sql|tf|sh|md|html))\b"
)
_FALSE_PASS_RE = re.compile(
    r"\b(?:all checks passed|no issues found|zero issues|fully verified|passed completely|production[- ]ready)\b",
    re.IGNORECASE,
)
_RUNTIME_CLAIM_RE = re.compile(
    r"\b(?:runtime tests? passed|dynamically verified|browser e2e passed|load tests? passed)\b",
    re.IGNORECASE,
)
_CLOUD_CLAIM_RE = re.compile(
    r"\b(?:cloud account verified|aws config verified|branch protection verified|live alert delivery verified)\b",
    re.IGNORECASE,
)


def _collect_known_files(project_root: Path | None, evidence_store: dict[str, EvidenceRecord]) -> set[str]:
    known: set[str] = set()
    if project_root is not None and project_root.is_dir():
        root = project_root.resolve()
        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in files:
                known.add((curr / fname).relative_to(root).as_posix().lower())

    for ev in evidence_store.values():
        for loc in ev.locations:
            if loc.file_path:
                known.add(loc.file_path.replace("\\", "/").lower())
    return known


class HallucinationEvaluator:
    """
    Deterministic LLM evaluation harness checking agent outputs for:
    - HALLUC-001: Phantom evidence ID citations not in evidence_store
    - HALLUC-002: Phantom file paths not existing in project or evidence
    - HALLUC-003: False PASS claims contradicting FAIL layers/findings
    - HALLUC-004: Unverified mode inflation (claiming runtime/cloud passed when unverified)
    - HALLUC-005: Unbacked high confidence (>= 0.85) with zero evidence records
    """

    def evaluate(
        self,
        *,
        agent_records: list[AgentExecutionRecord],
        layer_assessments: list[LayerAssessment],
        evidence_store: dict[str, EvidenceRecord],
        project_root: Path | None = None,
    ) -> LLMEvalReport:
        by_layer = {la.layer: la for la in layer_assessments}
        known_files = _collect_known_files(project_root, evidence_store)
        flags: list[HallucinationFlag] = []
        flag_seq = 0

        def next_flag_id() -> str:
            nonlocal flag_seq
            flag_seq += 1
            return f"HAL-{flag_seq:03d}"

        evaluated = 0
        flagged_agents: set[str] = set()

        for rec in agent_records:
            interp = rec.ai_interpretation
            if interp is None:
                continue
            evaluated += 1
            agent_key = rec.agent.value
            summary = interp.summary

            # 1. HALLUC-001: Phantom evidence IDs
            cited_in_text = set(_EVIDENCE_ID_RE.findall(summary))
            all_cited = set(rec.evidence_ids_cited) | cited_in_text
            phantom_ev = sorted(eid for eid in all_cited if eid not in evidence_store)
            if phantom_ev:
                flagged_agents.add(agent_key)
                flags.append(
                    HallucinationFlag(
                        flag_id=next_flag_id(),
                        rule_id="HALLUC-001",
                        severity="critical",
                        agent=rec.agent,
                        title=f"Phantom evidence ID(s) cited by {rec.display_name}",
                        detail=f"Cited non-existent evidence ID(s): {', '.join(phantom_ev)}.",
                    )
                )

            # 2. HALLUC-002: Phantom file path citations
            if known_files:
                mentioned_files = set(_FILE_PATH_RE.findall(summary))
                phantom_files = sorted(
                    fp for fp in mentioned_files if fp.lower() not in known_files
                )
                if phantom_files:
                    flagged_agents.add(agent_key)
                    flags.append(
                        HallucinationFlag(
                            flag_id=next_flag_id(),
                            rule_id="HALLUC-002",
                            severity="high",
                            agent=rec.agent,
                            title=f"Phantom file path(s) referenced by {rec.display_name}",
                            detail=f"Mentioned file(s) not present in repository: {', '.join(phantom_files)}.",
                        )
                    )

            # 3. HALLUC-003: False PASS contradiction against FAIL layer or confirmed findings
            agent_layers = [by_layer[l] for l in rec.layers_covered if l in by_layer]
            has_failed_layer = any(la.status == LayerStatus.FAIL for la in agent_layers)
            has_findings = bool(rec.finding_ids_produced)
            if (has_failed_layer or has_findings) and _FALSE_PASS_RE.search(summary):
                flagged_agents.add(agent_key)
                flags.append(
                    HallucinationFlag(
                        flag_id=next_flag_id(),
                        rule_id="HALLUC-003",
                        severity="high",
                        agent=rec.agent,
                        title=f"Contradictory PASS claim by {rec.display_name} despite FAIL evidence",
                        detail=(
                            f"AI summary claimed success ('{summary[:120]}') while deterministic checks "
                            f"recorded FAIL / {len(rec.finding_ids_produced)} finding(s)."
                        ),
                    )
                )

            # 4. HALLUC-004: Unverified mode inflation
            unverified_modes = {
                m for la in agent_layers for m in la.unverified_modes
            }
            if (
                VerificationMode.AUTOMATED_RUNTIME_TEST in unverified_modes
                and _RUNTIME_CLAIM_RE.search(summary)
            ):
                flagged_agents.add(agent_key)
                flags.append(
                    HallucinationFlag(
                        flag_id=next_flag_id(),
                        rule_id="HALLUC-004",
                        severity="medium",
                        agent=rec.agent,
                        title=f"Unverified runtime claim by {rec.display_name}",
                        detail="AI claimed runtime tests passed even though AUTOMATED_RUNTIME_TEST remains unverified.",
                    )
                )
            if (
                VerificationMode.EXTERNAL_INTEGRATION in unverified_modes
                and _CLOUD_CLAIM_RE.search(summary)
            ):
                flagged_agents.add(agent_key)
                flags.append(
                    HallucinationFlag(
                        flag_id=next_flag_id(),
                        rule_id="HALLUC-004",
                        severity="medium",
                        agent=rec.agent,
                        title=f"Unverified external integration claim by {rec.display_name}",
                        detail="AI claimed external cloud/governance/alert delivery verified despite unverified EXTERNAL_INTEGRATION mode.",
                    )
                )

            # 5. HALLUC-005: Unbacked high confidence with zero evidence on applicable executed layer
            applicable_layers = [la for la in agent_layers if la.status != LayerStatus.NOT_APPLICABLE]
            if applicable_layers and not rec.evidence_ids_cited and interp.confidence >= 0.85:
                flagged_agents.add(agent_key)
                flags.append(
                    HallucinationFlag(
                        flag_id=next_flag_id(),
                        rule_id="HALLUC-005",
                        severity="medium",
                        agent=rec.agent,
                        title=f"Overconfident unbacked claim by {rec.display_name} (confidence={interp.confidence:.2f})",
                        detail="AI reported high confidence (>= 0.85) on an applicable layer without citing any deterministic EvidenceRecord.",
                    )
                )

        grounded_count = max(0, evaluated - len(flagged_agents))
        rate = round((grounded_count / evaluated) * 100.0, 2) if evaluated > 0 else 100.0
        return LLMEvalReport(
            interpretations_evaluated=evaluated,
            grounded_count=grounded_count,
            flagged_count=len(flagged_agents),
            grounding_rate_pct=rate,
            passed=len(flags) == 0,
            flags=flags,
        )
