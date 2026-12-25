"""Central Orchestrator Execution Planner across all 14 engineering layers."""

from __future__ import annotations

from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import (
    LAYER_CATALOG,
    EngineeringLayer,
    LayerDefinition,
    VerificationMode,
)
from ontrack.domain.models import ExecutionPlan, LayerExecutionPlan
from ontrack.domain.parameters import (
    AuditRunConfig,
    DetectedLayerSpec,
    LayerDetectionReport,
    get_parameter_specs,
)
from ontrack.orchestrator.checks.base import LayerCheck

LAYER_DEPENDENCIES: dict[EngineeringLayer, list[EngineeringLayer]] = {
    EngineeringLayer.SYSTEM_DESIGN: [],
    EngineeringLayer.SYSTEM_ARCHITECTURE: [EngineeringLayer.SYSTEM_DESIGN],
    EngineeringLayer.FRONTEND: [EngineeringLayer.SYSTEM_ARCHITECTURE],
    EngineeringLayer.APIS_BACKEND: [EngineeringLayer.SYSTEM_ARCHITECTURE],
    EngineeringLayer.DATABASES_STORAGE: [EngineeringLayer.SYSTEM_ARCHITECTURE],
    EngineeringLayer.AUTH_PERMISSIONS: [EngineeringLayer.APIS_BACKEND],
    EngineeringLayer.HOSTING_CLOUD: [EngineeringLayer.SYSTEM_ARCHITECTURE],
    EngineeringLayer.CICD_VERSION_CONTROL: [EngineeringLayer.TESTING],
    EngineeringLayer.SECURITY: [
        EngineeringLayer.APIS_BACKEND,
        EngineeringLayer.AUTH_PERMISSIONS,
        EngineeringLayer.HOSTING_CLOUD,
    ],
    EngineeringLayer.CACHING_CDN: [EngineeringLayer.APIS_BACKEND],
    EngineeringLayer.ERROR_TRACKING_LOGS: [EngineeringLayer.APIS_BACKEND],
    EngineeringLayer.MONITORING_ALERTS: [EngineeringLayer.HOSTING_CLOUD],
    EngineeringLayer.TESTING: [EngineeringLayer.SYSTEM_ARCHITECTURE],
    EngineeringLayer.SCALING: [
        EngineeringLayer.APIS_BACKEND,
        EngineeringLayer.DATABASES_STORAGE,
        EngineeringLayer.CACHING_CDN,
    ],
}


class ExecutionPlanner:
    """Determines which of the 14 layers apply to a discovered project and plans checks."""

    def __init__(self, checks: list[LayerCheck]) -> None:
        self._checks = checks

    def _evaluate_applicability(
        self, defn: LayerDefinition, profile: ProjectProfile
    ) -> tuple[bool, str]:
        layer = defn.layer

        if layer == EngineeringLayer.SYSTEM_DESIGN:
            return True, "Applies to all software projects to validate design intent and documentation."

        if layer == EngineeringLayer.SYSTEM_ARCHITECTURE:
            return True, "Applies to all software projects to assess modularity and dependencies."

        if layer == EngineeringLayer.FRONTEND:
            if profile.has_frontend:
                return True, "Frontend framework or UI assets detected in project."
            return False, "No frontend framework or UI assets detected; skipping browser/UI layer."

        if layer == EngineeringLayer.APIS_BACKEND:
            if profile.has_backend_api:
                return True, "Backend API framework or OpenAPI specification detected."
            return False, "No backend web/API framework or service endpoints detected."

        if layer == EngineeringLayer.DATABASES_STORAGE:
            if profile.has_database:
                return True, "Database ORM, driver, SQL files, or migrations detected."
            return False, "No database models, drivers, SQL schemas, or migrations detected."

        if layer == EngineeringLayer.AUTH_PERMISSIONS:
            if profile.has_auth or profile.has_backend_api:
                reason = (
                    "Authentication libraries or auth modules detected."
                    if profile.has_auth
                    else "Backend API detected; authorization posture must be evaluated."
                )
                return True, reason
            return False, "No backend API or authentication components detected."

        if layer == EngineeringLayer.HOSTING_CLOUD:
            if profile.has_containers_or_iac or profile.has_backend_api or profile.has_frontend:
                reason = (
                    "Container or Infrastructure-as-Code artifacts detected."
                    if profile.has_containers_or_iac
                    else "Deployable application detected; hosting configuration should be verified."
                )
                return True, reason
            return False, "Library/local project with no deployment or cloud infrastructure artifacts."

        if layer == EngineeringLayer.CICD_VERSION_CONTROL:
            if profile.has_cicd or profile.has_git_repo:
                return True, "CI/CD pipelines or Git repository detected."
            return True, "Version control and build pipeline readiness applies to all projects."

        if layer == EngineeringLayer.SECURITY:
            return True, "Security hygiene (secrets, dependencies, unsafe patterns) applies to all projects."

        if layer == EngineeringLayer.CACHING_CDN:
            if profile.has_cache_or_cdn:
                return True, "Caching library, Redis, or CDN configuration detected."
            return False, "No caching layer or CDN configuration detected."

        if layer == EngineeringLayer.ERROR_TRACKING_LOGS:
            return True, "Diagnostics, logging, and error handling apply to all projects."

        if layer == EngineeringLayer.MONITORING_ALERTS:
            if (
                profile.has_observability_config
                or profile.has_backend_api
                or profile.has_containers_or_iac
            ):
                return True, "Deployable service or monitoring configuration detected."
            return False, "No deployable service or monitoring configuration detected."

        if layer == EngineeringLayer.TESTING:
            return True, "Test coverage and testing strategy apply to all software projects."

        if layer == EngineeringLayer.SCALING:
            if profile.has_backend_api or profile.has_containers_or_iac:
                return True, "Service workload detected; load and scaling characteristics apply."
            return False, "No networked service or scalable workload detected."

        return True, "Default applicable layer."

    def detect_layers(
        self,
        profile: ProjectProfile,
        *,
        run_config: AuditRunConfig | None = None,
    ) -> LayerDetectionReport:
        """Auto-detect which of the 14 layers are present and return each layer's editable parameter specs."""
        cfg = run_config or AuditRunConfig()
        detected_layers: list[EngineeringLayer] = []
        skipped_layers: list[EngineeringLayer] = []
        specs: list[DetectedLayerSpec] = []

        for defn in LAYER_CATALOG:
            applicable, reason = self._evaluate_applicability(defn, profile)
            if applicable:
                detected_layers.append(defn.layer)
            else:
                skipped_layers.append(defn.layer)
            matching_checks = [
                chk.check_id
                for chk in self._checks
                if chk.layer == defn.layer and chk.is_applicable(profile)
            ]
            specs.append(
                DetectedLayerSpec(
                    order=defn.order,
                    layer=defn.layer,
                    display_name=defn.display_name,
                    agent=defn.agent.value,
                    detected=applicable,
                    detection_reason=reason,
                    planned_checks=matching_checks,
                    parameter_specs=get_parameter_specs(defn.layer),
                    effective_parameters=cfg.get_effective_parameters(defn.layer),
                )
            )

        return LayerDetectionReport(
            project_name=profile.project_name,
            detected_layers=detected_layers,
            skipped_layers=skipped_layers,
            layers=specs,
        )

    def build_plan(
        self,
        profile: ProjectProfile,
        *,
        run_config: AuditRunConfig | None = None,
    ) -> ExecutionPlan:
        cfg = run_config or AuditRunConfig()
        manual_mode = cfg.selection_mode == "manual"
        manual_set = set(cfg.selected_layers)

        layer_plans: list[LayerExecutionPlan] = []
        has_runtime_or_sim = any(
            chk.verification_mode
            in {
                VerificationMode.AUTOMATED_RUNTIME_TEST,
                VerificationMode.DEPLOYMENT_SIMULATION,
            }
            for chk in self._checks
        )
        notes: list[str] = [
            (
                f"Layer selection mode: MANUAL ({len(manual_set)} layer(s) explicitly selected)."
                if manual_mode
                else "Layer selection mode: AUTO (layers automatically detected from discovered project profile)."
            ),
            (
                "Execution plan includes deterministic static/config checks plus Phase 2 Docker sandbox checks."
                if has_runtime_or_sim
                else "Execution plan runs deterministic static analysis and configuration inspection (pass --sandbox to enable Docker sandbox checks)."
            ),
            "Layers requiring runtime execution, deployment simulation, or external cloud integrations will not be marked PASS until those verification modes succeed.",
        ]

        for defn in LAYER_CATALOG:
            auto_applicable, auto_reason = self._evaluate_applicability(defn, profile)
            effective_params = cfg.get_effective_parameters(defn.layer)

            if manual_mode:
                if defn.layer not in manual_set:
                    layer_plans.append(
                        LayerExecutionPlan(
                            order=defn.order,
                            layer=defn.layer,
                            display_name=defn.display_name,
                            assigned_agent=defn.agent,
                            applicable=auto_applicable,
                            applicability_reason="Skipped by manual layer selection.",
                            planned_checks=[],
                            verification_modes_planned=[],
                            verification_modes_unverified=(
                                list(defn.required_for_full_pass) if auto_applicable else []
                            ),
                            depends_on=LAYER_DEPENDENCIES.get(defn.layer, []),
                            parameters_used=effective_params,
                        )
                    )
                    continue
                applicable = True
                reason = (
                    auto_reason
                    if auto_applicable
                    else f"Manually selected by user (auto-detection noted: {auto_reason})"
                )
            else:
                applicable, reason = auto_applicable, auto_reason
                if not applicable:
                    layer_plans.append(
                        LayerExecutionPlan(
                            order=defn.order,
                            layer=defn.layer,
                            display_name=defn.display_name,
                            assigned_agent=defn.agent,
                            applicable=False,
                            applicability_reason=reason,
                            depends_on=LAYER_DEPENDENCIES.get(defn.layer, []),
                            parameters_used=effective_params,
                        )
                    )
                    continue

            matching_checks = [
                chk
                for chk in self._checks
                if chk.layer == defn.layer and (manual_mode or chk.is_applicable(profile))
            ]
            planned_ids = [chk.check_id for chk in matching_checks]
            planned_modes = sorted(
                {chk.verification_mode for chk in matching_checks},
                key=lambda m: m.value,
            )
            unverified_modes = [
                mode
                for mode in defn.required_for_full_pass
                if mode not in planned_modes
            ]

            layer_plans.append(
                LayerExecutionPlan(
                    order=defn.order,
                    layer=defn.layer,
                    display_name=defn.display_name,
                    assigned_agent=defn.agent,
                    applicable=applicable,
                    applicability_reason=reason,
                    planned_checks=planned_ids,
                    verification_modes_planned=planned_modes,
                    verification_modes_unverified=unverified_modes,
                    depends_on=LAYER_DEPENDENCIES.get(defn.layer, []),
                    parameters_used=effective_params,
                )
            )

        return ExecutionPlan(
            project_name=profile.project_name,
            selection_mode=cfg.selection_mode,
            layers=layer_plans,
            notes=notes,
        )
