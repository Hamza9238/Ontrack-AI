"""Phase 10 Remediation Engine: human approval gates, safe apply, QA regression rollback, and re-verification."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import py_compile
from typing import Callable
import uuid

from ontrack.domain.models import Finding, Severity, UnifiedAssessmentReport
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.remediation.models import (
    ApprovalStatus,
    GeneratedPatch,
    PatchApprovalRecord,
    PatchVerificationOutcome,
    PatchVerificationStatus,
    RemediationSessionReport,
)
from ontrack.remediation.patcher import PatchGenerator
from ontrack.testing.runner import FunctionalTestRunner, compare_regression

ApprovalCallback = Callable[[GeneratedPatch], PatchApprovalRecord]


def _finding_signature(finding: Finding) -> tuple[str, str]:
    file_part = ""
    for loc in finding.affected_locations:
        if loc.file_path:
            file_part = loc.file_path.replace("\\", "/").lower()
            break
    return (finding.rule_id, file_part)


class RemediationEngine:
    """
    Closed-loop remediation orchestrator:
    Audit -> Generate Unified Diff -> Human Approval Gate -> Safe Apply
      -> QA Regression Test (auto-rollback on regression)
      -> Security/Layer Re-Verification (auto-rollback if defect persists)
      -> Patch Success Measurement.
    """

    def __init__(
        self,
        *,
        patcher: PatchGenerator | None = None,
        enable_functional: bool = False,
        enable_security: bool = False,
        enable_arch_db: bool = False,
        enable_performance: bool = False,
        enable_devops: bool = False,
        enable_observability: bool = False,
    ) -> None:
        self._patcher = patcher or PatchGenerator()
        self._audit_flags = {
            "enable_functional": enable_functional,
            "enable_security": enable_security,
            "enable_arch_db": enable_arch_db,
            "enable_performance": enable_performance,
            "enable_devops": enable_devops,
            "enable_observability": enable_observability,
        }

    def _run_audit(self, project_root: Path) -> UnifiedAssessmentReport:
        return AuditOrchestrator(**self._audit_flags).audit_workspace_path(project_root)

    def _safe_resolve_inside(self, root: Path, rel_path: str) -> Path:
        root_res = root.resolve()
        target = (root_res / rel_path).resolve()
        if not str(target).startswith(str(root_res)):
            raise ValueError(f"Patch target escapes workspace root: {rel_path}")
        return target

    def _restore_snapshots(self, snapshots: dict[Path, bytes]) -> None:
        for fpath, orig_bytes in snapshots.items():
            fpath.write_bytes(orig_bytes)

    def plan_patches(self, project_root: Path | str) -> RemediationSessionReport:
        """Dry-run mode: audit project and propose unified diffs without modifying any files."""
        return self.run_session(project_root, dry_run=True)

    def run_session(
        self,
        project_root: Path | str,
        *,
        dry_run: bool = False,
        approve_all: bool = False,
        approved_rules: set[str] | None = None,
        approved_finding_ids: set[str] | None = None,
        approver: ApprovalCallback | None = None,
        run_regression_tests: bool = True,
        reviewer: str = "human",
    ) -> RemediationSessionReport:
        """
        Execute a remediation session against a local project directory.

        Never writes to disk unless `dry_run=False` AND a patch is explicitly approved via
        `approver`, `approved_rules`, `approved_finding_ids`, or `approve_all=True`.
        """
        root = Path(project_root).expanduser().resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Remediation requires a writable local project directory: {root}")

        session_id = f"REM-SES-{uuid.uuid4().hex[:8].upper()}"
        started_at = datetime.now(timezone.utc)

        initial_report = self._run_audit(root)
        findings_before = len(initial_report.findings)

        # Prioritize CRITICAL -> HIGH -> MEDIUM -> LOW
        sev_rank = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        ordered_findings = sorted(
            initial_report.findings,
            key=lambda f: (sev_rank[f.severity], f.layer.value, f.rule_id),
        )

        # Deduplicate by (rule_id, file_path) so we generate one clean patch per distinct defect
        unique_findings: list[Finding] = []
        seen_sigs: set[tuple[str, str]] = set()
        for f in ordered_findings:
            sig = _finding_signature(f)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                unique_findings.append(f)

        # Dry-run or no approval mechanism supplied -> preview only, zero disk mutations
        has_any_approver = bool(
            approve_all or approved_rules or approved_finding_ids or approver is not None
        )
        effective_dry_run = dry_run or not has_any_approver

        if effective_dry_run:
            preview_patches = self._patcher.generate_patches(root, unique_findings)
            outcomes = [
                PatchVerificationOutcome(
                    patch_id=p.patch_id,
                    finding_id=p.finding_id,
                    rule_id=p.rule_id,
                    layer=p.layer,
                    approval=PatchApprovalRecord(
                        patch_id=p.patch_id,
                        finding_id=p.finding_id,
                        rule_id=p.rule_id,
                        status=ApprovalStatus.PENDING,
                        reviewer=reviewer,
                        reason="Awaiting human approval (dry-run preview).",
                    ),
                    status=PatchVerificationStatus.AWAITING_APPROVAL,
                    detail="Preview generated; pass --approve-all, --approve <rule/id>, or --interactive to apply.",
                )
                for p in preview_patches
            ]
            return RemediationSessionReport(
                session_id=session_id,
                project_name=root.name,
                started_at=started_at,
                finished_at=datetime.now(timezone.utc),
                dry_run=True,
                findings_before=findings_before,
                findings_after=findings_before,
                net_findings_resolved=0,
                patches_proposed=len(preview_patches),
                patches=preview_patches,
                outcomes=outcomes,
            )

        # Capture QA baseline test suite once BEFORE any patches are applied
        has_python_tests = any(f.lower().endswith(".py") for f in initial_report.project.test_files)
        test_runner = FunctionalTestRunner()
        baseline_suite = (
            test_runner.run_suite(root, measure_coverage=False)
            if (run_regression_tests and has_python_tests)
            else None
        )

        current_report = initial_report
        patches_generated: list[GeneratedPatch] = []
        outcomes: list[PatchVerificationOutcome] = []
        patch_seq = 0

        for finding in unique_findings:
            # Generate patch freshly against current on-disk file so multi-patch files stack cleanly
            patch_id = f"PAT-{patch_seq + 1:04d}"
            patch = self._patcher.generate_for_finding(root, finding, patch_id)
            if patch is None:
                continue
            patch_seq += 1
            patches_generated.append(patch)

            # 1. Human Approval Gate
            if approver is not None:
                approval = approver(patch)
            elif approve_all:
                approval = PatchApprovalRecord(
                    patch_id=patch.patch_id,
                    finding_id=patch.finding_id,
                    rule_id=patch.rule_id,
                    status=ApprovalStatus.APPROVED,
                    reviewer=reviewer,
                    reason="Approved via explicit --approve-all opt-in.",
                )
            elif (
                (approved_rules and patch.rule_id in approved_rules)
                or (approved_finding_ids and patch.finding_id in approved_finding_ids)
            ):
                approval = PatchApprovalRecord(
                    patch_id=patch.patch_id,
                    finding_id=patch.finding_id,
                    rule_id=patch.rule_id,
                    status=ApprovalStatus.APPROVED,
                    reviewer=reviewer,
                    reason="Explicitly approved by rule/finding allowlist.",
                )
            else:
                approval = PatchApprovalRecord(
                    patch_id=patch.patch_id,
                    finding_id=patch.finding_id,
                    rule_id=patch.rule_id,
                    status=ApprovalStatus.REJECTED,
                    reviewer=reviewer,
                    reason="Not included in approved set.",
                )

            if approval.status != ApprovalStatus.APPROVED:
                outcomes.append(
                    PatchVerificationOutcome(
                        patch_id=patch.patch_id,
                        finding_id=patch.finding_id,
                        rule_id=patch.rule_id,
                        layer=patch.layer,
                        approval=approval,
                        status=PatchVerificationStatus.REJECTED,
                        detail=approval.reason or "Rejected by human reviewer.",
                    )
                )
                continue

            # 2. Safe Snapshot + Apply + Syntax Smoke Check
            snapshots: dict[Path, bytes] = {}
            try:
                for edit in patch.edits:
                    target_path = self._safe_resolve_inside(root, edit.file_path)
                    snapshots[target_path] = target_path.read_bytes()
                for edit in patch.edits:
                    target_path = self._safe_resolve_inside(root, edit.file_path)
                    target_path.write_text(edit.patched_content, encoding="utf-8")
                    if target_path.suffix.lower() == ".py":
                        py_compile.compile(str(target_path), doraise=True)
            except Exception as exc:
                self._restore_snapshots(snapshots)
                outcomes.append(
                    PatchVerificationOutcome(
                        patch_id=patch.patch_id,
                        finding_id=patch.finding_id,
                        rule_id=patch.rule_id,
                        layer=patch.layer,
                        approval=approval,
                        status=PatchVerificationStatus.APPLY_FAILED,
                        applied=False,
                        rolled_back=True,
                        detail=f"Patch apply/syntax check failed and was rolled back: {exc}",
                    )
                )
                continue

            # 3. QA Agent Regression Testing
            reg_run = False
            reg_detected = False
            newly_failing: list[str] = []
            if baseline_suite is not None:
                reg_run = True
                post_suite = test_runner.run_suite(root, measure_coverage=False)
                diff = compare_regression(baseline_suite, post_suite)
                if diff.has_regressions or diff.newly_failing_tests:
                    reg_detected = True
                    newly_failing = list(diff.newly_failing_tests)
                    self._restore_snapshots(snapshots)
                    outcomes.append(
                        PatchVerificationOutcome(
                            patch_id=patch.patch_id,
                            finding_id=patch.finding_id,
                            rule_id=patch.rule_id,
                            layer=patch.layer,
                            approval=approval,
                            status=PatchVerificationStatus.REGRESSION_ROLLED_BACK,
                            applied=True,
                            rolled_back=True,
                            regression_tests_run=True,
                            regression_detected=True,
                            newly_failing_tests=newly_failing,
                            detail=f"QA regression detected ({', '.join(newly_failing[:5])}); patch automatically rolled back.",
                        )
                    )
                    continue

            # 4. Security & Layer Re-Verification
            post_report = self._run_audit(root)
            target_sig = _finding_signature(finding)
            before_sigs = {_finding_signature(f) for f in current_report.findings}
            after_sigs = {_finding_signature(f) for f in post_report.findings}

            finding_resolved = target_sig not in after_sigs
            edited_files = {e.file_path.replace("\\", "/").lower() for e in patch.edits}
            new_high_crit = [
                f"{f.rule_id} ({f.severity.value})"
                for f in post_report.findings
                if _finding_signature(f) not in before_sigs
                and _finding_signature(f)[1] in edited_files
                and f.severity in {Severity.CRITICAL, Severity.HIGH}
            ]

            if not finding_resolved or new_high_crit:
                self._restore_snapshots(snapshots)
                outcomes.append(
                    PatchVerificationOutcome(
                        patch_id=patch.patch_id,
                        finding_id=patch.finding_id,
                        rule_id=patch.rule_id,
                        layer=patch.layer,
                        approval=approval,
                        status=PatchVerificationStatus.FIX_INCOMPLETE,
                        applied=True,
                        rolled_back=True,
                        regression_tests_run=reg_run,
                        regression_detected=False,
                        security_reverified=True,
                        finding_resolved=finding_resolved,
                        new_findings_introduced=new_high_crit,
                        detail=(
                            f"Re-verification failed (resolved={finding_resolved}, new_issues={new_high_crit}); rolled back."
                        ),
                    )
                )
                continue

            # Verified fixed! Update baseline audit state and keep patch on disk
            current_report = post_report
            outcomes.append(
                PatchVerificationOutcome(
                    patch_id=patch.patch_id,
                    finding_id=patch.finding_id,
                    rule_id=patch.rule_id,
                    layer=patch.layer,
                    approval=approval,
                    status=PatchVerificationStatus.VERIFIED_FIXED,
                    applied=True,
                    rolled_back=False,
                    regression_tests_run=reg_run,
                    regression_detected=False,
                    security_reverified=True,
                    finding_resolved=True,
                    detail=(
                        f"Verified resolved via re-audit"
                        + (" with zero QA regressions." if reg_run else ".")
                    ),
                )
            )

        findings_after = len(current_report.findings)
        approved_cnt = sum(1 for o in outcomes if o.approval.status == ApprovalStatus.APPROVED)
        rejected_cnt = sum(1 for o in outcomes if o.approval.status == ApprovalStatus.REJECTED)
        verified_cnt = sum(1 for o in outcomes if o.status == PatchVerificationStatus.VERIFIED_FIXED)
        rolled_back_cnt = sum(1 for o in outcomes if o.status == PatchVerificationStatus.REGRESSION_ROLLED_BACK)
        incomplete_cnt = sum(1 for o in outcomes if o.status in {PatchVerificationStatus.FIX_INCOMPLETE, PatchVerificationStatus.APPLY_FAILED})
        success_rate = round((verified_cnt / approved_cnt) * 100.0, 2) if approved_cnt > 0 else 0.0

        return RemediationSessionReport(
            session_id=session_id,
            project_name=root.name,
            started_at=started_at,
            finished_at=datetime.now(timezone.utc),
            dry_run=False,
            findings_before=findings_before,
            findings_after=findings_after,
            net_findings_resolved=max(0, findings_before - findings_after),
            patches_proposed=len(patches_generated),
            patches_approved=approved_cnt,
            patches_rejected=rejected_cnt,
            patches_verified_fixed=verified_cnt,
            patches_rolled_back=rolled_back_cnt,
            patches_incomplete=incomplete_cnt,
            patch_success_rate_pct=success_rate,
            patches=patches_generated,
            outcomes=outcomes,
        )
