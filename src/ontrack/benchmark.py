"""Self-testing benchmark harness (Section 7): evaluates precision, recall, and determinism."""

from __future__ import annotations

import json
from pathlib import Path
from pydantic import BaseModel, Field

from ontrack.domain.models import Severity
from ontrack.orchestrator.engine import AuditOrchestrator


class ExpectedFindingSpec(BaseModel):
    """Ground-truth defect planted in a benchmark sample application."""

    rule_id: str
    layer: str
    expected_severity: Severity
    description: str


class BenchmarkManifest(BaseModel):
    """Manifest describing a sample application and its deliberate defects."""

    name: str
    description: str
    expected_findings: list[ExpectedFindingSpec] = Field(default_factory=list)


class BenchmarkMetrics(BaseModel):
    """Measured accuracy and determinism of OnTrack AI on a benchmark fixture."""

    benchmark_name: str
    expected_count: int
    detected_expected_rules: list[str] = Field(default_factory=list)
    missed_expected_rules: list[str] = Field(default_factory=list)
    unexpected_rules: list[str] = Field(default_factory=list)
    severity_mismatches: list[str] = Field(default_factory=list)
    recall: float = 0.0
    precision: float = 0.0
    is_deterministic: bool = True


def evaluate_benchmark(benchmark_dir: Path, repeat_runs: int = 2) -> BenchmarkMetrics:
    """Run OnTrack AI against a benchmark app and compare against its ground-truth manifest."""
    manifest_path = benchmark_dir / "expected_findings.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Benchmark manifest not found: {manifest_path}")

    manifest = BenchmarkManifest.model_validate(
        json.loads(manifest_path.read_text(encoding="utf-8"))
    )

    orchestrator = AuditOrchestrator()
    reports = [
        orchestrator.audit_workspace_path(benchmark_dir)
        for _ in range(max(1, repeat_runs))
    ]

    # Determinism check across repeated runs
    signatures = [
        sorted((f.rule_id, f.layer.value, f.severity.value) for f in r.findings)
        for r in reports
    ]
    is_deterministic = all(sig == signatures[0] for sig in signatures[1:])

    report = reports[0]
    found_by_rule: dict[str, set[Severity]] = {}
    for f in report.findings:
        found_by_rule.setdefault(f.rule_id, set()).add(f.severity)

    expected_rule_ids = {e.rule_id for e in manifest.expected_findings}
    detected_rules: list[str] = []
    missed_rules: list[str] = []
    severity_mismatches: list[str] = []

    for exp in manifest.expected_findings:
        if exp.rule_id in found_by_rule:
            detected_rules.append(exp.rule_id)
            if exp.expected_severity not in found_by_rule[exp.rule_id]:
                got = sorted(s.value for s in found_by_rule[exp.rule_id])
                severity_mismatches.append(
                    f"{exp.rule_id}: expected {exp.expected_severity.value}, got {got}"
                )
        else:
            missed_rules.append(exp.rule_id)

    unexpected_rules = sorted(
        rule_id for rule_id in found_by_rule if rule_id not in expected_rule_ids
    )

    tp = len(detected_rules)
    fn = len(missed_rules)
    fp = len(unexpected_rules)
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0

    return BenchmarkMetrics(
        benchmark_name=manifest.name,
        expected_count=len(manifest.expected_findings),
        detected_expected_rules=sorted(detected_rules),
        missed_expected_rules=sorted(missed_rules),
        unexpected_rules=unexpected_rules,
        severity_mismatches=severity_mismatches,
        recall=recall,
        precision=precision,
        is_deterministic=is_deterministic,
    )
