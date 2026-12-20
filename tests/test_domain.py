"""Tests for 14-layer catalog, agent registry, and evidence-separated domain models."""

from ontrack.domain.layers import (
    AGENT_REGISTRY,
    LAYER_BY_ID,
    LAYER_CATALOG,
    AgentRole,
    EngineeringLayer,
    VerificationMode,
)
from ontrack.domain.models import EvidenceRecord


def test_exactly_fourteen_engineering_layers_ordered() -> None:
    assert len(LAYER_CATALOG) == 14
    assert len(EngineeringLayer) == 14
    orders = [defn.order for defn in LAYER_CATALOG]
    assert orders == list(range(1, 15))
    assert set(LAYER_BY_ID.keys()) == set(EngineeringLayer)


def test_all_thirteen_specialized_agents_registered() -> None:
    assert len(AGENT_REGISTRY) == 13
    assert set(AGENT_REGISTRY.keys()) == set(AgentRole)
    for defn in LAYER_CATALOG:
        assert defn.agent in AGENT_REGISTRY


def test_evidence_record_deterministic_sha256() -> None:
    ev1 = EvidenceRecord.create(
        evidence_id="EVD-0001",
        layer=EngineeringLayer.SECURITY,
        tool_name="ontrack.secret_scanner",
        check_id="security.static_secrets_and_sinks",
        verification_mode=VerificationMode.STATIC_ANALYSIS,
        summary="Matched secret",
        raw_output="app/auth.py:10",
    )
    ev2 = EvidenceRecord.create(
        evidence_id="EVD-0002",
        layer=EngineeringLayer.SECURITY,
        tool_name="ontrack.secret_scanner",
        check_id="security.static_secrets_and_sinks",
        verification_mode=VerificationMode.STATIC_ANALYSIS,
        summary="Matched secret",
        raw_output="app/auth.py:10",
    )
    assert len(ev1.content_sha256) == 64
    assert ev1.content_sha256 == ev2.content_sha256
