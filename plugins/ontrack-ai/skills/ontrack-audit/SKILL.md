---
name: ontrack-audit
description: Inspect and test a workspace across all 14 engineering layers using OnTrack AI MCP tools, including auto-detecting present layers, selecting specific layers manually, inspecting/adjusting per-layer testing parameters, and previewing or applying human-approved remediation diffs.
---

# OnTrack AI 14-Layer Audit Workflow

1. **Auto-detect layers & inspect testing parameters**:
   - Call `ontrack_detect_layers` with `target` set to the workspace path.
   - Present the detected vs. not-applicable layers and show the user the testing parameters (and defaults) that will be evaluated on each layer.
2. **Respect manual layer selection & parameter adjustments**:
   - If the user wants to test only specific layers, call `ontrack_run_audit` with `selection_mode: "manual"` and `selected_layers: [...]`.
   - If the user wants to tune thresholds (e.g. `testing.min_coverage_pct`, `system_architecture.max_efferent_coupling`, `security.entropy_threshold`, `scaling.base_concurrency`), pass them in `layer_parameters`.
3. **Report honest 6-state verdicts & separated evidence**:
   - Always report exact layer statuses (`PASS`, `FAIL`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, `INCONCLUSIVE`) and never claim a layer passed if required runtime/simulation/external modes were unverified.
4. **Human-gated remediation**:
   - Always run `ontrack_plan_remediation` first to show unified diffs.
   - Only call `ontrack_apply_remediation` with explicit `approved_rules` after the user approves the patches.
