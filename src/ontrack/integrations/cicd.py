"""Phase 12 CI/CD Release Gate, SARIF 2.1.0 Exporter, and Pipeline Template Generator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ontrack import __version__
from ontrack.domain.models import (
    LayerStatus,
    ReadinessVerdict,
    Severity,
    UnifiedAssessmentReport,
)
from ontrack.integrations.models import ReleaseGatePolicy, ReleaseGateResult

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def evaluate_release_gate(
    report: UnifiedAssessmentReport,
    policy: ReleaseGatePolicy | None = None,
) -> ReleaseGateResult:
    """Evaluate a 14-layer report against structured, non-numeric CI/CD release gate rules."""
    pol = policy or ReleaseGatePolicy()
    by_sev = report.findings_by_severity()
    crit = len(by_sev[Severity.CRITICAL])
    high = len(by_sev[Severity.HIGH])
    med = len(by_sev[Severity.MEDIUM])
    low = len(by_sev[Severity.LOW])

    failed_layers = [
        la.layer.value
        for la in report.layer_assessments
        if la.status == LayerStatus.FAIL
    ]
    layer_status_map = {la.layer: la.status for la in report.layer_assessments}
    reasons: list[str] = []

    if pol.block_on_blocked_verdict and report.release_decision.verdict == ReadinessVerdict.BLOCKED:
        reasons.append(f"Release decision is BLOCKED: {report.release_decision.summary}")
    if pol.block_on_critical and crit > 0:
        reasons.append(f"Found {crit} critical finding(s) (policy requires 0).")
    if pol.block_on_high and high > 0:
        reasons.append(f"Found {high} high-severity finding(s) (policy blocks on high).")
    if pol.require_no_failed_layers and failed_layers:
        reasons.append(f"Failed engineering layer(s): {', '.join(failed_layers)}.")
    if pol.max_medium_findings is not None and med > pol.max_medium_findings:
        reasons.append(
            f"Medium findings ({med}) exceeded policy threshold ({pol.max_medium_findings})."
        )
    for req_layer in pol.required_passing_layers:
        actual = layer_status_map.get(req_layer)
        if actual != LayerStatus.PASS:
            reasons.append(
                f"Required layer '{req_layer.value}' has status '{actual.value if actual else 'MISSING'}' (expected PASS)."
            )

    passed = len(reasons) == 0
    return ReleaseGateResult(
        passed=passed,
        exit_code=0 if passed else 2,
        verdict=report.release_decision.verdict,
        reasons=reasons,
        findings_total=len(report.findings),
        critical_count=crit,
        high_count=high,
        medium_count=med,
        low_count=low,
        failed_layers=failed_layers,
    )


def export_sarif(
    report: UnifiedAssessmentReport,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Export findings from a 14-layer report as a SARIF 2.1.0 document for GitHub/GitLab Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.recommendation},
                "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
                "properties": {
                    "layer": finding.layer.value,
                    "severity": finding.severity.value,
                },
            }

        locations: list[dict[str, Any]] = []
        for loc in finding.affected_locations:
            if loc.file_path:
                phys: dict[str, Any] = {
                    "artifactLocation": {"uri": loc.file_path.replace("\\", "/")},
                }
                if loc.line_start and loc.line_start >= 1:
                    phys["region"] = {"startLine": loc.line_start}
                    if loc.line_end and loc.line_end >= loc.line_start:
                        phys["region"]["endLine"] = loc.line_end
                locations.append({"physicalLocation": phys})

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"[{finding.layer.value}] {finding.title}: {finding.description}"},
                "locations": locations,
                "properties": {
                    "finding_id": finding.finding_id,
                    "evidence_ids": list(finding.evidence_ids),
                    "severity": finding.severity.value,
                },
            }
        )

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "OnTrack AI",
                        "version": __version__,
                        "informationUri": "https://github.com/Hamza9238/Ontrack-AI",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return sarif


def generate_cicd_template(provider: str = "github") -> str:
    """Generate a hardened CI/CD workflow template that enforces OnTrack AI's 14-layer release gate."""
    key = provider.strip().lower()
    if key == "github":
        return """name: OnTrack AI 14-Layer Readiness Gate

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: "0 6 * * 1"

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  ontrack-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - name: Install OnTrack AI
        run: pip install -e .
      - name: Run 14-Layer Release Gate & Export SARIF
        run: |
          ontrack integrate gate . --all-phases --sarif-out ontrack-results.sarif --pr-comment-out ontrack-pr.md
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ontrack-results.sarif
"""
    if key == "gitlab":
        return """stages:
  - audit

ontrack_readiness_gate:
  stage: audit
  image: python:3.13-slim
  script:
    - pip install -e .
    - ontrack integrate gate . --all-phases --sarif-out ontrack-results.sarif --pr-comment-out ontrack-summary.md
  artifacts:
    when: always
    paths:
      - ontrack-results.sarif
      - ontrack-summary.md
"""
    if key == "generic":
        return """#!/usr/bin/env sh
set -eu
ontrack integrate gate . --all-phases --sarif-out ontrack-results.sarif --pr-comment-out ontrack-summary.md
"""
    raise ValueError(f"Unsupported CI provider '{provider}'. Expected: github, gitlab, generic.")
