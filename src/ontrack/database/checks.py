"""Phase 5 LayerCheck plugins for Layer 1 (System Design), Layer 2 (Architecture), and Layer 5 (Databases & Storage)."""

from __future__ import annotations

import sqlite3

from ontrack.architecture.analyzer import ArchitectureAnalyzer
from ontrack.architecture.design import DesignConsistencyAnalyzer
from ontrack.database.analyzer import DatabaseAnalyzer
from ontrack.domain.discovery import ProjectProfile
from ontrack.domain.layers import EngineeringLayer, VerificationMode
from ontrack.domain.models import (
    AffectedLocation,
    EvidenceRecord,
    Finding,
    Severity,
)
from ontrack.orchestrator.checks.base import CheckContext, CheckResult

_SEV_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class SystemDesignConsistencyCheck:
    """Layer 1 (Static Analysis): Verify documented design requirements against implementation evidence."""

    check_id = "design.requirements_consistency"
    name = "Documented Requirements vs. Implementation Consistency Check"
    layer = EngineeringLayer.SYSTEM_DESIGN
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return True

    def run(self, ctx: CheckContext) -> CheckResult:
        res = DesignConsistencyAnalyzer().analyze(ctx.root_path)
        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.design_consistency",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Analyzed {len(res.docs_analyzed)} doc(s); checked {len(res.requirements_checked)} stated requirement(s), "
                f"found {len(res.missing_workflows)} unimplemented workflow(s)."
            ),
            raw_output="\n".join(
                f"[{'OK' if r.implemented else 'MISSING'}] {r.requirement_id} {r.capability}: {r.detail}"
                for r in res.requirements_checked
            )
            or "No explicit requirement keywords matched in documentation.",
            structured_data=res.model_dump(),
        )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id="DESIGN-002",
                layer=self.layer,
                title=f"Documented requirement '{miss.capability}' has no detected implementation",
                severity=Severity.HIGH,
                description=miss.detail,
                evidence_ids=[ev_id],
                affected_locations=[AffectedLocation(file_path=doc) for doc in miss.documented_in],
                reproduction_steps=[
                    f"Review requirement in {', '.join(miss.documented_in)} and search source code for '{miss.capability}'."
                ],
                recommendation=f"Implement the documented '{miss.capability}' workflow with automated tests or update the specification.",
            )
            for miss in res.missing_workflows
        ]

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class ArchitectureDeepAnalysisCheck:
    """Layer 2 (Architectural Evidence): Coupling metrics, layering violations, god modules, and Mermaid diagram."""

    check_id = "architecture.coupling_and_layering"
    name = "Architecture Coupling (Ca/Ce), Layer Violation & Mermaid Graph Analysis"
    layer = EngineeringLayer.SYSTEM_ARCHITECTURE
    verification_mode = VerificationMode.ARCHITECTURAL_EVIDENCE

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return any(stat.language == "Python" for stat in profile.languages)

    def run(self, ctx: CheckContext) -> CheckResult:
        max_ce = int(ctx.get_param(self.layer, "max_efferent_coupling", 12))
        max_lines = int(ctx.get_param(self.layer, "max_module_lines", 800))
        res = ArchitectureAnalyzer(
            max_efferent_coupling=max_ce,
            max_module_lines=max_lines,
        ).analyze(ctx.root_path)
        ev_id = ctx.next_evidence_id()
        # Exclude ARCH-001 cycles here because Phase 1's PythonDependencyGraphCheck already reports cycles
        non_cycle_issues = [i for i in res.issues if i.rule_id != "ARCH-001"]

        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.architecture_analyzer",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Detected style '{res.detected_style}' across {res.module_count} module(s) "
                f"and {res.edge_count} edge(s); found {len(non_cycle_issues)} coupling/layering issue(s)."
            ),
            raw_output=res.mermaid_diagram or "No Python modules graphed.",
            structured_data=res.model_dump(),
        )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                description=iss.description,
                evidence_ids=[ev_id],
                affected_locations=(
                    [AffectedLocation(file_path=iss.file_path)] if iss.file_path else []
                ),
                reproduction_steps=[f"Run `ontrack arch analyze <project>` and inspect {iss.file_path or iss.modules}."],
                recommendation=iss.recommendation,
            )
            for iss in non_cycle_issues
        ]

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class DatabaseSchemaAndN1Check:
    """Layer 5 (Static Analysis): Schema keys/indexes, N+1 loops, pooling, migrations, and object storage."""

    check_id = "database.schema_index_n1_audit"
    name = "Database Schema, Indexing, N+1 Query, Migration & Storage Audit"
    layer = EngineeringLayer.DATABASES_STORAGE
    verification_mode = VerificationMode.STATIC_ANALYSIS

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_database

    def run(self, ctx: CheckContext) -> CheckResult:
        res = DatabaseAnalyzer().analyze(ctx.root_path, run_query_benchmark=False)
        static_issues = [i for i in res.issues if i.rule_id not in {"DB-008", "DB-010"}]

        ev_id = ctx.next_evidence_id()
        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.database_analyzer",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Inspected {len(res.tables)} table(s) and {len(res.migration_files)} migration file(s); "
                f"found {len(static_issues)} schema/index/N+1/storage issue(s)."
            ),
            raw_output="\n".join(
                f"[{i.rule_id}] {i.title} ({i.file_path or i.table_name})"
                for i in static_issues
            )
            or f"Inspected {len(res.tables)} table(s); no static schema or N+1 issues detected.",
            structured_data={
                "tables": [t.model_dump() for t in res.tables],
                "migration_files": res.migration_files,
                "issues": [i.model_dump() for i in static_issues],
            },
        )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id=iss.rule_id,
                layer=self.layer,
                title=iss.title,
                severity=_SEV_MAP.get(iss.severity.lower(), Severity.MEDIUM),
                description=iss.description,
                evidence_ids=[ev_id],
                affected_locations=(
                    [AffectedLocation(file_path=iss.file_path, line_start=iss.line)]
                    if iss.file_path
                    else []
                ),
                reproduction_steps=[f"Run `ontrack db audit <project>` and inspect {iss.file_path or iss.table_name}."],
                recommendation=iss.recommendation,
            )
            for iss in static_issues
        ]

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class DatabaseQueryBenchmarkCheck:
    """Layer 5 (Automated Runtime Test): Isolated SQLite EXPLAIN QUERY PLAN & latency benchmark."""

    check_id = "database.explain_query_benchmark"
    name = "Database EXPLAIN QUERY PLAN & Index Performance Benchmark"
    layer = EngineeringLayer.DATABASES_STORAGE
    verification_mode = VerificationMode.AUTOMATED_RUNTIME_TEST

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_database

    def run(self, ctx: CheckContext) -> CheckResult:
        res = DatabaseAnalyzer().analyze(ctx.root_path, run_query_benchmark=True)
        ev_id = ctx.next_evidence_id()
        scans = [qr for qr in res.explain_results if qr.full_table_scan]

        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.sqlite_explain_bench",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Benchmarked {len(res.explain_results)} lookup/FK query plan(s) across {len(res.tables)} table(s); "
                f"{len(scans)} full table scan(s) confirmed."
                if res.explain_results
                else "No lookup/FK query plans generated (no SQLAlchemy/SQL tables discovered)."
            ),
            raw_output="\n".join(
                f"{qr.table_name}.{qr.column_name}: {qr.plan_text} ({qr.execution_ms:.3f}ms, index={qr.uses_index})"
                for qr in res.explain_results
            )
            or "No benchmark queries executed.",
            structured_data={"explain_results": [qr.model_dump() for qr in res.explain_results]},
        )

        if not res.explain_results:
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=False,
                skip_reason="No ORM/SQL tables with lookup or FK columns found to benchmark.",
                evidence=[evidence],
            )

        findings = [
            Finding(
                finding_id=ctx.next_finding_id(),
                rule_id="DB-010",
                layer=self.layer,
                title=f"EXPLAIN QUERY PLAN confirmed full table scan on '{qr.table_name}.{qr.column_name}'",
                severity=Severity.HIGH,
                description=(
                    f"Simulated {qr.rows_tested}-row lookup `{qr.query_sql}` ran `{qr.plan_text}` "
                    f"({qr.execution_ms:.3f}ms) without an index."
                ),
                evidence_ids=[ev_id],
                reproduction_steps=[f"Run `ontrack db audit <project>` to replay EXPLAIN QUERY PLAN."],
                recommendation=f"Create an index on `{qr.table_name}({qr.column_name})`.",
            )
            for qr in scans
        ]

        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=findings,
        )


class DatabaseBackupStorageCheck:
    """Layer 5 (Deployment Simulation): Verify backup/restore configuration and isolated backup roundtrip."""

    check_id = "database.backup_and_restore_audit"
    name = "Database Backup Configuration & Isolated Restore Simulation"
    layer = EngineeringLayer.DATABASES_STORAGE
    verification_mode = VerificationMode.DEPLOYMENT_SIMULATION

    def is_applicable(self, profile: ProjectProfile) -> bool:
        return profile.has_database

    def run(self, ctx: CheckContext) -> CheckResult:
        res = DatabaseAnalyzer().analyze(ctx.root_path, run_query_benchmark=False)
        ev_id = ctx.next_evidence_id()
        findings: list[Finding] = []

        if not res.backup_artifacts:
            evidence = EvidenceRecord.create(
                evidence_id=ev_id,
                layer=self.layer,
                tool_name="ontrack.backup_auditor",
                check_id=self.check_id,
                verification_mode=self.verification_mode,
                summary="No database backup/restore scripts or IaC retention policies found.",
                raw_output="Checked project for backup scripts, pg_dump, velero, backup_retention_period: none found.",
                structured_data={"backup_artifacts": []},
            )
            findings.append(
                Finding(
                    finding_id=ctx.next_finding_id(),
                    rule_id="DB-008",
                    layer=self.layer,
                    title="No database backup or restore configuration detected",
                    severity=Severity.MEDIUM,
                    description=(
                        "Database models or schemas were detected, but no backup configuration, "
                        "retention policy, or restore procedure was found in the repository."
                    ),
                    evidence_ids=[ev_id],
                    reproduction_steps=["Search repository for backup scripts, cron jobs, or IaC retention configs."],
                    recommendation="Configure automated encrypted backups and periodically test restores in an isolated environment.",
                )
            )
            return CheckResult(
                check_id=self.check_id,
                layer=self.layer,
                verification_mode=self.verification_mode,
                executed=True,
                evidence=[evidence],
                findings=findings,
            )

        # Perform isolated SQLite schema backup & restore roundtrip verification
        restored_tables = 0
        src_conn = sqlite3.connect(":memory:")
        dst_conn = sqlite3.connect(":memory:")
        try:
            for tbl in res.tables:
                if tbl.columns:
                    cols = ", ".join(f'"{c.name}" {c.data_type}' for c in tbl.columns)
                    try:
                        src_conn.execute(f'CREATE TABLE "{tbl.table_name}" ({cols})')
                    except sqlite3.Error:
                        continue
            src_conn.commit()
            src_conn.backup(dst_conn)
            restored_tables = dst_conn.execute(
                "SELECT count(*) FROM sqlite_master WHERE type='table'"
            ).fetchone()[0]
        finally:
            src_conn.close()
            dst_conn.close()

        evidence = EvidenceRecord.create(
            evidence_id=ev_id,
            layer=self.layer,
            tool_name="ontrack.backup_simulator",
            check_id=self.check_id,
            verification_mode=self.verification_mode,
            summary=(
                f"Detected {len(res.backup_artifacts)} backup artifact(s) ({', '.join(res.backup_artifacts[:3])}); "
                f"isolated schema backup/restore roundtrip verified {restored_tables} table(s)."
            ),
            raw_output=f"Backup artifacts: {res.backup_artifacts}\nSimulated restore tables verified: {restored_tables}",
            structured_data={
                "backup_artifacts": res.backup_artifacts,
                "restored_tables_verified": restored_tables,
            },
        )
        return CheckResult(
            check_id=self.check_id,
            layer=self.layer,
            verification_mode=self.verification_mode,
            executed=True,
            evidence=[evidence],
            findings=[],
        )


def get_phase5_checks() -> list:
    """Return all Phase 5 checks across Layers 1, 2, and 5."""
    return [
        SystemDesignConsistencyCheck(),
        ArchitectureDeepAnalysisCheck(),
        DatabaseSchemaAndN1Check(),
        DatabaseQueryBenchmarkCheck(),
        DatabaseBackupStorageCheck(),
    ]
