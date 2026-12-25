"""Central Audit Orchestrator: runs planned checks and produces UnifiedAssessmentReport."""

from __future__ import annotations

from pathlib import Path
import uuid

from typing import TYPE_CHECKING

from ontrack.discovery.ingest import open_project_source
from ontrack.discovery.scanner import ProjectDiscoveryEngine
from ontrack.domain.layers import LAYER_BY_ID, EngineeringLayer
from ontrack.domain.models import (
    EvidenceRecord,
    Finding,
    LayerAssessment,
    LayerStatus,
    ReadinessVerdict,
    ReleaseDecision,
    Severity,
    UnifiedAssessmentReport,
)
from ontrack.domain.parameters import AuditRunConfig, LayerDetectionReport
from ontrack.orchestrator.checks.base import CheckContext, LayerCheck
from ontrack.orchestrator.checks.static_baseline import get_default_checks
from ontrack.orchestrator.planner import ExecutionPlanner
from ontrack.sandbox.artifacts import ArtifactStore
from ontrack.sandbox.docker_runner import DockerSandboxBackend, SandboxBackend

if TYPE_CHECKING:
    from ontrack.devops.models import CloudSnapshot, GitHubGovernanceSnapshot
    from ontrack.observability.models import AlertDeliverySnapshot
    from ontrack.security.auth_engine import AuthTestPolicy

FAILING_SEVERITIES: frozenset[Severity] = frozenset(
    {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}
)


class AuditOrchestrator:
    """Coordinates discovery, 14-layer execution planning, check execution, and release decisions."""

    def __init__(
        self,
        checks: list[LayerCheck] | None = None,
        *,
        enable_sandbox: bool = False,
        enable_functional: bool = False,
        enable_security: bool = False,
        enable_arch_db: bool = False,
        enable_performance: bool = False,
        enable_devops: bool = False,
        enable_observability: bool = False,
        sandbox: SandboxBackend | None = None,
        artifacts_dir: Path | str | None = None,
        api_url: str | None = None,
        asgi_app: str | None = None,
        frontend_url: str | None = None,
        error_endpoint: str | None = None,
        auth_policy: AuthTestPolicy | None = None,
        cloud_snapshot: CloudSnapshot | None = None,
        github_snapshot: GitHubGovernanceSnapshot | None = None,
        alert_delivery_snapshot: AlertDeliverySnapshot | None = None,
        flakiness_runs: int = 1,
        min_coverage_pct: float = 60.0,
        run_config: AuditRunConfig | None = None,
    ) -> None:
        self._run_config: AuditRunConfig = run_config or AuditRunConfig()

        # Propagate adjustable layer parameters into engine defaults unless explicitly overridden
        testing_params = self._run_config.get_effective_parameters(EngineeringLayer.TESTING)
        api_params = self._run_config.get_effective_parameters(EngineeringLayer.APIS_BACKEND)
        fe_params = self._run_config.get_effective_parameters(EngineeringLayer.FRONTEND)

        eff_flakiness = (
            int(testing_params["flakiness_runs"])
            if EngineeringLayer.TESTING in self._run_config.layer_parameters
            and "flakiness_runs" in self._run_config.layer_parameters[EngineeringLayer.TESTING]
            else flakiness_runs
        )
        eff_min_cov = (
            float(testing_params["min_coverage_pct"])
            if EngineeringLayer.TESTING in self._run_config.layer_parameters
            and "min_coverage_pct" in self._run_config.layer_parameters[EngineeringLayer.TESTING]
            else min_coverage_pct
        )
        eff_api_url = api_url or (str(api_params.get("api_url") or "") or None)
        eff_asgi_app = asgi_app or (str(api_params.get("asgi_app") or "") or None)
        eff_frontend_url = frontend_url or (str(fe_params.get("frontend_url") or "") or None)

        self._sandbox: SandboxBackend | None = (
            sandbox
            if sandbox is not None
            else (DockerSandboxBackend() if enable_sandbox else None)
        )
        self._artifacts_dir = Path(artifacts_dir) if artifacts_dir is not None else None
        if checks is not None:
            self._checks: list[LayerCheck] = checks
        else:
            self._checks = list(get_default_checks())
            if self._sandbox is not None:
                from ontrack.sandbox.checks import get_sandbox_checks

                self._checks.extend(get_sandbox_checks())
            if enable_functional:
                from ontrack.testing.checks import get_functional_checks

                self._checks.extend(
                    get_functional_checks(
                        api_url=eff_api_url,
                        asgi_app=eff_asgi_app,
                        frontend_url=eff_frontend_url,
                        flakiness_runs=eff_flakiness,
                        min_coverage_pct=eff_min_cov,
                    )
                )
            if enable_security:
                from ontrack.security.checks import get_security_checks

                self._checks.extend(
                    get_security_checks(
                        api_url=eff_api_url,
                        asgi_app=eff_asgi_app,
                        auth_policy=auth_policy,
                    )
                )
            if enable_arch_db:
                from ontrack.database.checks import get_phase5_checks

                self._checks.extend(get_phase5_checks())
            if enable_performance:
                from ontrack.performance.checks import get_phase6_checks

                self._checks.extend(
                    get_phase6_checks(api_url=eff_api_url, asgi_app=eff_asgi_app)
                )
            if enable_devops:
                from ontrack.devops.checks import get_phase7_checks

                self._checks.extend(
                    get_phase7_checks(
                        api_url=eff_api_url,
                        asgi_app=eff_asgi_app,
                        cloud_snapshot=cloud_snapshot,
                        github_snapshot=github_snapshot,
                    )
                )
            if enable_observability:
                from ontrack.observability.checks import get_phase8_checks

                self._checks.extend(
                    get_phase8_checks(
                        api_url=eff_api_url,
                        asgi_app=eff_asgi_app,
                        error_endpoint=error_endpoint,
                        delivery_snapshot=alert_delivery_snapshot,
                    )
                )
        self._discovery = ProjectDiscoveryEngine()
        self._planner = ExecutionPlanner(self._checks)

    def detect_workspace_layers(
        self,
        target: str | Path,
        *,
        run_config: AuditRunConfig | None = None,
    ) -> LayerDetectionReport:
        """Auto-detect which of the 14 layers exist in `target` along with each layer's editable parameters."""
        cfg = run_config or self._run_config
        with open_project_source(target) as workspace:
            structure = self._discovery.scan_workspace(workspace)
            return self._planner.detect_layers(structure.profile, run_config=cfg)

    def _compute_release_decision(
        self,
        assessments: list[LayerAssessment],
        findings: list[Finding],
    ) -> ReleaseDecision:
        passed = [a.layer for a in assessments if a.status == LayerStatus.PASS]
        failed = [a.layer for a in assessments if a.status == LayerStatus.FAIL]
        partial = [a.layer for a in assessments if a.status == LayerStatus.PARTIAL]
        not_tested = [a.layer for a in assessments if a.status == LayerStatus.NOT_TESTED]
        not_applicable = [
            a.layer for a in assessments if a.status == LayerStatus.NOT_APPLICABLE
        ]

        blocking_reasons: list[str] = []
        verification_gaps: list[str] = []

        critical_or_high = [
            f for f in findings if f.severity in {Severity.CRITICAL, Severity.HIGH}
        ]
        for f in critical_or_high:
            blocking_reasons.append(
                f"[{f.severity.value.upper()}] {f.layer.value}: {f.title} ({f.rule_id})"
            )

        for assessment in assessments:
            defn = LAYER_BY_ID[assessment.layer]
            if assessment.status == LayerStatus.FAIL and defn.is_release_critical:
                reason = f"Release-critical layer '{assessment.display_name}' FAILED."
                if reason not in blocking_reasons:
                    blocking_reasons.append(reason)
            if assessment.status in {LayerStatus.NOT_TESTED, LayerStatus.PARTIAL}:
                unverified_str = ", ".join(m.value for m in assessment.unverified_modes)
                gap = (
                    f"{assessment.display_name} ({assessment.status.value})"
                    + (f" — unverified: {unverified_str}" if unverified_str else "")
                )
                verification_gaps.append(gap)

        if blocking_reasons:
            verdict = ReadinessVerdict.BLOCKED
            summary = (
                f"NOT READY FOR PRODUCTION: {len(critical_or_high)} critical/high finding(s) "
                f"and {len(failed)} failed layer(s) must be resolved and re-verified."
            )
        elif failed:
            verdict = ReadinessVerdict.CONDITIONAL
            summary = (
                f"CONDITIONAL: {len(failed)} non-critical layer(s) have medium findings; "
                f"{len(verification_gaps)} layer(s) still require deeper verification."
            )
        elif verification_gaps:
            verdict = ReadinessVerdict.NEEDS_VERIFICATION
            summary = (
                "No confirmed blockers in executed static checks, but "
                f"{len(verification_gaps)} applicable layer(s) remain PARTIAL or NOT_TESTED "
                "and require runtime, simulation, or integration verification before release."
            )
        else:
            verdict = ReadinessVerdict.READY
            summary = "All applicable engineering layers passed required verification checks with evidence."

        return ReleaseDecision(
            verdict=verdict,
            summary=summary,
            blocking_reasons=blocking_reasons,
            verification_gaps=verification_gaps,
            passed_layers=passed,
            failed_layers=failed,
            partial_layers=partial,
            not_tested_layers=not_tested,
            not_applicable_layers=not_applicable,
        )

    def audit_workspace_path(
        self,
        target: str | Path,
        *,
        run_config: AuditRunConfig | None = None,
    ) -> UnifiedAssessmentReport:
        """Run a full discovery, planning (auto or manual), and evidence-backed 14-layer audit."""
        cfg = run_config or self._run_config
        report_id = f"OTR-{uuid.uuid4().hex[:10].upper()}"
        with open_project_source(target) as workspace:
            structure = self._discovery.scan_workspace(workspace)
            profile = structure.profile
            plan = self._planner.build_plan(profile, run_config=cfg)

            artifact_store = (
                ArtifactStore(self._artifacts_dir or Path(".ontrack-artifacts"))
                if self._sandbox is not None
                else None
            )
            effective_layer_params = {
                lp.layer: dict(lp.parameters_used) for lp in plan.layers
            }
            ctx = CheckContext(
                root_path=workspace.root_path,
                profile=profile,
                run_id=report_id.lower(),
                sandbox=self._sandbox,
                artifact_store=artifact_store,
                layer_parameters=effective_layer_params,
            )
            checks_by_id = {chk.check_id: chk for chk in self._checks}

            evidence_store: dict[str, EvidenceRecord] = {}
            all_findings: list[Finding] = []
            layer_assessments: list[LayerAssessment] = []

            for layer_plan in plan.layers:
                defn = LAYER_BY_ID[layer_plan.layer]
                if not layer_plan.applicable:
                    layer_assessments.append(
                        LayerAssessment(
                            order=layer_plan.order,
                            layer=layer_plan.layer,
                            display_name=layer_plan.display_name,
                            assigned_agent=layer_plan.assigned_agent,
                            status=LayerStatus.NOT_APPLICABLE,
                            status_reason=layer_plan.applicability_reason,
                            parameters_used=dict(layer_plan.parameters_used),
                        )
                    )
                    continue

                if not layer_plan.planned_checks:
                    reason_txt = (
                        layer_plan.applicability_reason
                        if layer_plan.applicability_reason == "Skipped by manual layer selection."
                        else (
                            "Applicable layer, but no automated checks are configured for the "
                            "current verification stage (requires runtime/sandbox or integration tools)."
                        )
                    )
                    layer_assessments.append(
                        LayerAssessment(
                            order=layer_plan.order,
                            layer=layer_plan.layer,
                            display_name=layer_plan.display_name,
                            assigned_agent=layer_plan.assigned_agent,
                            status=LayerStatus.NOT_TESTED,
                            status_reason=reason_txt,
                            checks_not_executed=list(defn.key_checks),
                            unverified_modes=list(defn.required_for_full_pass),
                            parameters_used=dict(layer_plan.parameters_used),
                        )
                    )
                    continue

                checks_executed: list[str] = []
                checks_not_executed: list[str] = []
                verified_modes = set()
                layer_evidence_ids: list[str] = []
                layer_findings: list[Finding] = []

                for chk_id in layer_plan.planned_checks:
                    chk = checks_by_id[chk_id]
                    res = chk.run(ctx)
                    if res.executed:
                        checks_executed.append(chk_id)
                        verified_modes.add(res.verification_mode)
                    else:
                        label = (
                            f"{chk_id} ({res.skip_reason})"
                            if res.skip_reason
                            else chk_id
                        )
                        checks_not_executed.append(label)

                    for ev in res.evidence:
                        evidence_store[ev.evidence_id] = ev
                        layer_evidence_ids.append(ev.evidence_id)
                    for fnd in res.findings:
                        all_findings.append(fnd)
                        layer_findings.append(fnd)

                unverified_modes = [
                    m for m in defn.required_for_full_pass if m not in verified_modes
                ]
                has_failing_finding = any(
                    f.severity in FAILING_SEVERITIES for f in layer_findings
                )

                if has_failing_finding:
                    status = LayerStatus.FAIL
                    status_reason = (
                        f"Confirmed {len(layer_findings)} finding(s) backed by evidence."
                    )
                elif not checks_executed:
                    status = LayerStatus.NOT_TESTED
                    status_reason = "No checks executed for this layer."
                elif unverified_modes:
                    status = LayerStatus.PARTIAL
                    missing = ", ".join(m.value for m in unverified_modes)
                    status_reason = (
                        f"Executed checks passed with no confirmed defects, but full PASS "
                        f"requires additional verification modes: {missing}."
                    )
                else:
                    status = LayerStatus.PASS
                    status_reason = "All required verification checks passed with collected evidence."

                layer_assessments.append(
                    LayerAssessment(
                        order=layer_plan.order,
                        layer=layer_plan.layer,
                        display_name=layer_plan.display_name,
                        assigned_agent=layer_plan.assigned_agent,
                        status=status,
                        status_reason=status_reason,
                        checks_executed=checks_executed,
                        checks_not_executed=checks_not_executed,
                        verified_modes=sorted(verified_modes, key=lambda m: m.value),
                        unverified_modes=unverified_modes,
                        evidence_ids=layer_evidence_ids,
                        finding_ids=[f.finding_id for f in layer_findings],
                        parameters_used=dict(layer_plan.parameters_used),
                    )
                )

            release_decision = self._compute_release_decision(
                layer_assessments, all_findings
            )

            return UnifiedAssessmentReport(
                report_id=report_id,
                project=profile,
                execution_plan=plan,
                layer_assessments=layer_assessments,
                findings=all_findings,
                evidence_store=evidence_store,
                release_decision=release_decision,
            )


def run_audit(
    target: str | Path,
    *,
    enable_sandbox: bool = False,
    enable_functional: bool = False,
    enable_security: bool = False,
    enable_arch_db: bool = False,
    enable_performance: bool = False,
    enable_devops: bool = False,
    enable_observability: bool = False,
    sandbox: SandboxBackend | None = None,
    artifacts_dir: Path | str | None = None,
    api_url: str | None = None,
    asgi_app: str | None = None,
    frontend_url: str | None = None,
    error_endpoint: str | None = None,
    auth_policy: AuthTestPolicy | None = None,
    cloud_snapshot: CloudSnapshot | None = None,
    github_snapshot: GitHubGovernanceSnapshot | None = None,
    alert_delivery_snapshot: AlertDeliverySnapshot | None = None,
    flakiness_runs: int = 1,
    min_coverage_pct: float = 60.0,
    run_config: AuditRunConfig | None = None,
) -> UnifiedAssessmentReport:
    """Convenience entry point to run a 14-layer audit against a target project."""
    return AuditOrchestrator(
        enable_sandbox=enable_sandbox,
        enable_functional=enable_functional,
        enable_security=enable_security,
        enable_arch_db=enable_arch_db,
        enable_performance=enable_performance,
        enable_devops=enable_devops,
        enable_observability=enable_observability,
        sandbox=sandbox,
        artifacts_dir=artifacts_dir,
        api_url=api_url,
        asgi_app=asgi_app,
        frontend_url=frontend_url,
        error_endpoint=error_endpoint,
        auth_policy=auth_policy,
        cloud_snapshot=cloud_snapshot,
        github_snapshot=github_snapshot,
        alert_delivery_snapshot=alert_delivery_snapshot,
        flakiness_runs=flakiness_runs,
        min_coverage_pct=min_coverage_pct,
        run_config=run_config,
    ).audit_workspace_path(target, run_config=run_config)
