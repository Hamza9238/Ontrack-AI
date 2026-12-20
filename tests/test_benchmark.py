"""Tests for the self-evaluation benchmark harness (Section 7)."""

from pathlib import Path

from ontrack.benchmark import evaluate_benchmark
from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus, ReadinessVerdict
from ontrack.orchestrator.engine import run_audit

BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_vulnerable_shop_benchmark_precision_recall_and_determinism() -> None:
    metrics = evaluate_benchmark(BENCHMARK_DIR, repeat_runs=2)

    assert metrics.expected_count == 16
    assert metrics.missed_expected_rules == []
    assert metrics.unexpected_rules == []
    assert metrics.severity_mismatches == []
    assert metrics.recall == 1.0
    assert metrics.precision == 1.0
    assert metrics.is_deterministic is True


def test_vulnerable_shop_release_decision_blocked_and_evidence_linked() -> None:
    report = run_audit(BENCHMARK_DIR)
    by_layer = {la.layer: la for la in report.layer_assessments}

    assert report.release_decision.verdict == ReadinessVerdict.BLOCKED
    assert by_layer[EngineeringLayer.AUTH_PERMISSIONS].status == LayerStatus.FAIL
    assert by_layer[EngineeringLayer.SECURITY].status == LayerStatus.FAIL
    assert by_layer[EngineeringLayer.HOSTING_CLOUD].status == LayerStatus.FAIL
    assert by_layer[EngineeringLayer.CICD_VERSION_CONTROL].status == LayerStatus.FAIL
    assert by_layer[EngineeringLayer.FRONTEND].status == LayerStatus.NOT_APPLICABLE
    assert by_layer[EngineeringLayer.SCALING].status == LayerStatus.NOT_TESTED

    # Every finding must point to deterministic evidence in evidence_store
    for finding in report.findings:
        assert finding.evidence_ids, f"Finding {finding.finding_id} lacks evidence IDs"
        for ev_id in finding.evidence_ids:
            assert ev_id in report.evidence_store
            assert finding.ai_interpretation is None
