"""Phase 5 Database Schema, N+1 Query, Migration, Pooling, EXPLAIN Benchmark, and Backup/Storage Analyzer."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import sqlite3
import time

from ontrack.database.models import (
    ColumnSpec,
    DatabaseAuditResult,
    DatabaseIssue,
    QueryExplainResult,
    TableSpec,
)
from ontrack.discovery.scanner import IGNORED_DIRS

_HOT_LOOKUP_COLUMNS: frozenset[str] = frozenset(
    {
        "email",
        "user_email",
        "username",
        "slug",
        "tenant_id",
        "org_id",
        "organization_id",
        "status",
        "external_id",
        "order_number",
        "created_at",
    }
)

_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"']?([A-Za-z_][A-Za-z0-9_]*)[`\"']?\s*\((.*?)\);",
    re.IGNORECASE | re.DOTALL,
)
_CREATE_INDEX_RE = re.compile(
    r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"']?[A-Za-z0-9_]+[`\"']?\s+ON\s+[`\"']?([A-Za-z_][A-Za-z0-9_]*)[`\"']?\s*\(([^)]+)\)",
    re.IGNORECASE,
)
_BACKUP_SIGNAL_RE = re.compile(
    r"\b(?:pg_dump|pg_restore|mysqldump|mongodump|wal-g|pgbackrest|velero|backup_retention_period|automated_backup)\b",
    re.IGNORECASE,
)
_S3_PUBLIC_UPLOAD_RE = re.compile(
    r"""ACL\s*=\s*["']public-read(?:-write)?["']""",
    re.IGNORECASE,
)


def _is_test_rel(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    if any(seg in {"tests", "test", "__tests__", "spec", "benchmarks"} for seg in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py")


def _extract_const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_kw_bool(call: ast.Call, kw_name: str, default: bool = False) -> bool:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
            return kw.value.value
    return default


def _extract_foreign_key(call: ast.Call) -> str | None:
    for arg in call.args:
        if isinstance(arg, ast.Call):
            fn = arg.func.id if isinstance(arg.func, ast.Name) else (arg.func.attr if isinstance(arg.func, ast.Attribute) else "")
            if fn == "ForeignKey" and arg.args:
                fk_target = _extract_const_str(arg.args[0])
                if fk_target:
                    return fk_target
    return None


def _extract_table_args_indexed_cols(node: ast.AST) -> list[str]:
    cols: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            fn = sub.func.id if isinstance(sub.func, ast.Name) else (sub.func.attr if isinstance(sub.func, ast.Attribute) else "")
            if fn in {"Index", "UniqueConstraint"}:
                start_idx = 1 if fn == "Index" else 0
                for arg in sub.args[start_idx:]:
                    s = _extract_const_str(arg)
                    if s:
                        cols.append(s)
    return cols


class DatabaseAnalyzer:
    """Inspects ORM/SQL schemas, N+1 loops, migrations, pooling, EXPLAIN query plans, and backups/storage."""

    def _parse_sqlalchemy_file(self, rel: str, content: str) -> list[TableSpec]:
        tables: list[TableSpec] = []
        try:
            tree = ast.parse(content, filename=rel)
        except SyntaxError:
            return tables

        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue

            table_name: str | None = None
            columns: list[ColumnSpec] = []
            explicit_indexes: list[str] = []

            for stmt in node.body:
                # __tablename__ = "orders"
                if isinstance(stmt, ast.Assign):
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            if tgt.id == "__tablename__":
                                table_name = _extract_const_str(stmt.value)
                            elif tgt.id == "__table_args__":
                                explicit_indexes.extend(_extract_table_args_indexed_cols(stmt.value))
                            elif isinstance(stmt.value, ast.Call):
                                col = self._parse_column_call(tgt.id, stmt.value, stmt.lineno)
                                if col is not None:
                                    columns.append(col)
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    col_name = stmt.target.id
                    if col_name == "__tablename__":
                        table_name = _extract_const_str(stmt.value)
                        continue
                    if col_name.startswith("_"):
                        continue
                    inferred_type = self._infer_mapped_type(stmt.annotation)
                    if isinstance(stmt.value, ast.Call):
                        col = self._parse_column_call(col_name, stmt.value, stmt.lineno, inferred_type)
                        if col is not None:
                            columns.append(col)
                    elif inferred_type is not None:
                        # SQLAlchemy 2.0 `col: Mapped[str]` without explicit mapped_column(...)
                        columns.append(
                            ColumnSpec(
                                name=col_name,
                                data_type=inferred_type,
                                line=stmt.lineno,
                            )
                        )

            if table_name:
                indexed_set = set(explicit_indexes)
                for c in columns:
                    if c.name in indexed_set:
                        c.indexed = True
                tables.append(
                    TableSpec(
                        table_name=table_name,
                        model_name=node.name,
                        source_file=rel,
                        columns=columns,
                        explicit_indexes=sorted(indexed_set),
                    )
                )
        return tables

    def _infer_mapped_type(self, annotation: ast.AST) -> str | None:
        if isinstance(annotation, ast.Subscript):
            outer = (
                annotation.value.id
                if isinstance(annotation.value, ast.Name)
                else (annotation.value.attr if isinstance(annotation.value, ast.Attribute) else "")
            )
            if outer == "Mapped":
                inner_src = ast.unparse(annotation.slice) if hasattr(ast, "unparse") else "str"
                lower = inner_src.lower()
                if "int" in lower:
                    return "INTEGER"
                if "float" in lower or "decimal" in lower:
                    return "REAL"
                if "bool" in lower:
                    return "INTEGER"
                return "TEXT"
        return None

    def _parse_column_call(
        self,
        col_name: str,
        call: ast.Call,
        lineno: int,
        fallback_type: str | None = None,
    ) -> ColumnSpec | None:
        fn = (
            call.func.id
            if isinstance(call.func, ast.Name)
            else (call.func.attr if isinstance(call.func, ast.Attribute) else "")
        )
        if fn not in {"Column", "mapped_column", "Field"}:
            return None

        pk = _extract_kw_bool(call, "primary_key", False)
        unique = _extract_kw_bool(call, "unique", False)
        indexed = _extract_kw_bool(call, "index", False) or pk or unique
        nullable = _extract_kw_bool(call, "nullable", not pk)
        fk = _extract_foreign_key(call)

        dtype = fallback_type or "TEXT"
        for arg in call.args:
            arg_str = ast.unparse(arg).lower() if hasattr(ast, "unparse") else ""
            if any(k in arg_str for k in ("integer", "bigint", "smallint")):
                dtype = "INTEGER"
                break
            if any(k in arg_str for k in ("float", "numeric", "decimal")):
                dtype = "REAL"
                break

        return ColumnSpec(
            name=col_name,
            data_type=dtype,
            primary_key=pk,
            unique=unique,
            indexed=indexed,
            nullable=nullable,
            foreign_key=fk,
            line=lineno,
        )

    def _parse_sql_file(self, rel: str, content: str) -> list[TableSpec]:
        tables_by_name: dict[str, TableSpec] = {}
        for m in _CREATE_TABLE_RE.finditer(content):
            tname = m.group(1)
            body = m.group(2)
            cols: list[ColumnSpec] = []
            table_pks: set[str] = set()
            table_fks: dict[str, str] = {}

            for raw_line in body.split(","):
                line = raw_line.strip()
                if not line or line.startswith("--"):
                    continue
                upper = line.upper()
                if upper.startswith("PRIMARY KEY"):
                    pk_m = re.search(r"\(([^)]+)\)", line)
                    if pk_m:
                        for c in pk_m.group(1).split(","):
                            table_pks.add(c.strip().strip('`"\''))
                    continue
                if upper.startswith("FOREIGN KEY"):
                    fk_m = re.search(
                        r"FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([A-Za-z0-9_.\"`']+)",
                        line,
                        re.IGNORECASE,
                    )
                    if fk_m:
                        col_nm = fk_m.group(1).strip().strip('`"\'')
                        table_fks[col_nm] = fk_m.group(2).strip().strip('`"\'')
                    continue
                if upper.startswith(("CONSTRAINT", "UNIQUE", "CHECK", "INDEX", "KEY")):
                    continue

                parts = line.split()
                if len(parts) >= 2:
                    cname = parts[0].strip('`"\'')
                    ctype = parts[1].upper()
                    is_pk = "PRIMARY KEY" in upper
                    is_uniq = "UNIQUE" in upper
                    fk_inline = None
                    ref_m = re.search(r"REFERENCES\s+([A-Za-z0-9_.\"`']+)", line, re.IGNORECASE)
                    if ref_m:
                        fk_inline = ref_m.group(1).strip('`"\'')
                    cols.append(
                        ColumnSpec(
                            name=cname,
                            data_type="INTEGER" if "INT" in ctype else ("REAL" if any(x in ctype for x in ("REAL", "FLOAT", "DEC", "NUM")) else "TEXT"),
                            primary_key=is_pk,
                            unique=is_uniq,
                            indexed=is_pk or is_uniq,
                            foreign_key=fk_inline,
                        )
                    )

            for c in cols:
                if c.name in table_pks:
                    c.primary_key = True
                    c.indexed = True
                if c.name in table_fks and not c.foreign_key:
                    c.foreign_key = table_fks[c.name]

            tables_by_name[tname.lower()] = TableSpec(
                table_name=tname,
                source_file=rel,
                columns=cols,
            )

        for idx_m in _CREATE_INDEX_RE.finditer(content):
            tname = idx_m.group(1).lower()
            idx_cols = [c.strip().strip('`"\'').split()[0] for c in idx_m.group(2).split(",")]
            if tname in tables_by_name:
                tbl = tables_by_name[tname]
                for col_nm in idx_cols:
                    if col_nm not in tbl.explicit_indexes:
                        tbl.explicit_indexes.append(col_nm)
                    for c in tbl.columns:
                        if c.name.lower() == col_nm.lower():
                            c.indexed = True

        return list(tables_by_name.values())

    def _detect_n_plus_one_and_pooling(self, rel: str, content: str) -> list[DatabaseIssue]:
        issues: list[DatabaseIssue] = []
        try:
            tree = ast.parse(content, filename=rel)
        except SyntaxError:
            return issues

        # Walk loops to spot DB calls inside loop bodies
        for node in ast.walk(tree):
            if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                for inner in ast.walk(node):
                    if not isinstance(inner, ast.Call) or not isinstance(inner.func, ast.Attribute):
                        continue
                    attr = inner.func.attr
                    owner_src = ast.unparse(inner.func.value).lower() if hasattr(ast, "unparse") else ""
                    is_db_owner = any(
                        tok in owner_src for tok in ("session", "db", "cursor", "conn", "engine", "objects")
                    )
                    if is_db_owner and attr in {"execute", "query", "scalars", "scalar", "get", "filter", "fetchall", "fetchone"}:
                        ln = getattr(inner, "lineno", node.lineno)
                        issues.append(
                            DatabaseIssue(
                                rule_id="DB-005",
                                severity="medium",
                                category="n_plus_one",
                                title=f"Potential N+1 database query inside loop at {rel}:{ln}",
                                description=(
                                    f"Database call `{owner_src}.{attr}()` executes inside a loop at {rel}:{ln}, "
                                    "which can trigger O(N) round-trips under production data volumes."
                                ),
                                file_path=rel,
                                line=ln,
                                recommendation="Batch queries with `IN (...)`, SQL JOINs, or ORM eager loading (`selectinload` / `joinedload`).",
                            )
                        )
                        break

            # Connection pool check: create_engine(...) without pool_pre_ping
            if isinstance(node, ast.Call):
                fn = (
                    node.func.id
                    if isinstance(node.func, ast.Name)
                    else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
                )
                if fn in {"create_engine", "create_async_engine"}:
                    kw_names = {kw.arg for kw in node.keywords}
                    if "pool_pre_ping" not in kw_names:
                        issues.append(
                            DatabaseIssue(
                                rule_id="DB-006",
                                severity="medium",
                                category="pooling",
                                title=f"Database engine created without `pool_pre_ping=True` in {rel}:{node.lineno}",
                                description=(
                                    f"`{fn}()` at {rel}:{node.lineno} does not enable `pool_pre_ping=True`, "
                                    "leaving connections vulnerable to stale/closed DB socket errors."
                                ),
                                file_path=rel,
                                line=node.lineno,
                                recommendation="Pass `pool_pre_ping=True` and configure `pool_size` / `max_overflow` appropriately.",
                            )
                        )

        return issues

    def _check_alembic_downgrade(self, rel: str, content: str) -> list[DatabaseIssue]:
        issues: list[DatabaseIssue] = []
        if "def upgrade(" not in content or "def downgrade(" not in content:
            return issues
        try:
            tree = ast.parse(content, filename=rel)
        except SyntaxError:
            return issues
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "downgrade":
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    issues.append(
                        DatabaseIssue(
                            rule_id="DB-007",
                            severity="medium",
                            category="migration",
                            title=f"Irreversible database migration (empty downgrade) in {rel}",
                            description=f"Migration '{rel}' implements `downgrade()` as `pass`, preventing safe schema rollbacks.",
                            file_path=rel,
                            line=node.lineno,
                            recommendation="Implement a tested `downgrade()` migration or document a verified rollback strategy.",
                        )
                    )
        return issues

    def benchmark_tables_sqlite(
        self,
        tables: list[TableSpec],
        *,
        seed_rows: int = 1500,
    ) -> list[QueryExplainResult]:
        """
        Materialize discovered TableSpecs in an isolated in-memory SQLite DB, seed synthetic rows,
        and run EXPLAIN QUERY PLAN + latency measurements on lookup & FK columns.
        """
        if not tables:
            return []

        results: list[QueryExplainResult] = []
        conn = sqlite3.connect(":memory:")
        try:
            cur = conn.cursor()
            for tbl in tables:
                if not tbl.columns:
                    continue
                col_defs: list[str] = []
                for c in tbl.columns:
                    pk_sql = " PRIMARY KEY" if c.primary_key else ""
                    uniq_sql = " UNIQUE" if (c.unique and not c.primary_key) else ""
                    col_defs.append(f'"{c.name}" {c.data_type}{pk_sql}{uniq_sql}')
                ddl = f'CREATE TABLE "{tbl.table_name}" ({", ".join(col_defs)})'
                try:
                    cur.execute(ddl)
                except sqlite3.Error:
                    continue

                for c in tbl.columns:
                    if c.indexed and not c.primary_key and not c.unique:
                        try:
                            cur.execute(
                                f'CREATE INDEX "idx_{tbl.table_name}_{c.name}" ON "{tbl.table_name}" ("{c.name}")'
                            )
                        except sqlite3.Error:
                            pass

                # Seed synthetic rows
                col_names = [f'"{c.name}"' for c in tbl.columns]
                placeholders = ", ".join("?" for _ in tbl.columns)
                insert_sql = f'INSERT INTO "{tbl.table_name}" ({", ".join(col_names)}) VALUES ({placeholders})'
                rows = []
                for i in range(1, seed_rows + 1):
                    row_vals = []
                    for c in tbl.columns:
                        if c.data_type == "INTEGER":
                            row_vals.append(i)
                        elif c.data_type == "REAL":
                            row_vals.append(float(i) * 1.5)
                        else:
                            row_vals.append(f"val_{i}@example.com" if "email" in c.name.lower() else f"val_{i}")
                    rows.append(tuple(row_vals))
                try:
                    cur.executemany(insert_sql, rows)
                    conn.commit()
                except sqlite3.Error:
                    continue

                # Run EXPLAIN QUERY PLAN on lookup and foreign-key columns
                target_cols = [
                    c
                    for c in tbl.columns
                    if not c.primary_key
                    and (
                        c.foreign_key is not None
                        or c.name.lower().endswith("_id")
                        or c.name.lower() in _HOT_LOOKUP_COLUMNS
                    )
                ]
                for c in target_cols:
                    probe_val = (
                        seed_rows // 2
                        if c.data_type in {"INTEGER", "REAL"}
                        else (f"val_{seed_rows // 2}@example.com" if "email" in c.name.lower() else f"val_{seed_rows // 2}")
                    )
                    q_sql = f'SELECT * FROM "{tbl.table_name}" WHERE "{c.name}" = ?'
                    plan_rows = cur.execute(f"EXPLAIN QUERY PLAN {q_sql}", (probe_val,)).fetchall()
                    plan_text = " | ".join(str(r[-1]) for r in plan_rows)
                    plan_upper = plan_text.upper()
                    uses_index = "USING INDEX" in plan_upper or "USING COVERING INDEX" in plan_upper
                    full_scan = "SCAN " in plan_upper and not uses_index

                    t0 = time.perf_counter()
                    for _ in range(10):
                        cur.execute(q_sql, (probe_val,)).fetchall()
                    elapsed_ms = round(((time.perf_counter() - t0) / 10.0) * 1000.0, 3)

                    results.append(
                        QueryExplainResult(
                            engine="sqlite_simulated",
                            table_name=tbl.table_name,
                            column_name=c.name,
                            query_sql=q_sql,
                            plan_text=plan_text,
                            uses_index=uses_index,
                            full_table_scan=full_scan,
                            rows_tested=seed_rows,
                            execution_ms=elapsed_ms,
                        )
                    )
        finally:
            conn.close()
        return results

    def analyze(
        self,
        project_root: Path,
        *,
        run_query_benchmark: bool = True,
    ) -> DatabaseAuditResult:
        root = project_root.resolve()
        tables: list[TableSpec] = []
        migration_files: list[str] = []
        backup_artifacts: list[str] = []
        issues: list[DatabaseIssue] = []

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                rel = fpath.relative_to(root).as_posix()
                lower = rel.lower()
                if _is_test_rel(rel):
                    continue

                if "migration" in lower or fname.lower() == "alembic.ini":
                    migration_files.append(rel)

                try:
                    if fpath.stat().st_size > 500_000:
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

                if _BACKUP_SIGNAL_RE.search(content) or "backup" in fname.lower():
                    backup_artifacts.append(rel)

                if fpath.suffix.lower() == ".py":
                    if "__tablename__" in content:
                        tables.extend(self._parse_sqlalchemy_file(rel, content))
                    issues.extend(self._detect_n_plus_one_and_pooling(rel, content))
                    if "migration" in lower:
                        issues.extend(self._check_alembic_downgrade(rel, content))
                    if _S3_PUBLIC_UPLOAD_RE.search(content):
                        issues.append(
                            DatabaseIssue(
                                rule_id="DB-009",
                                severity="high",
                                category="storage",
                                title=f"Public object storage ACL configured in {rel}",
                                description=f"Code in {rel} sets `ACL='public-read'` on uploaded objects, risking unintended sensitive file exposure.",
                                file_path=rel,
                                recommendation="Store objects privately and serve authorized downloads via short-lived pre-signed URLs.",
                            )
                        )
                elif fpath.suffix.lower() == ".sql":
                    tables.extend(self._parse_sql_file(rel, content))

        # Evaluate schema rules across all discovered tables
        for tbl in tables:
            has_pk = any(c.primary_key for c in tbl.columns)
            if tbl.columns and not has_pk:
                issues.append(
                    DatabaseIssue(
                        rule_id="DB-002",
                        severity="high",
                        category="schema",
                        title=f"Table '{tbl.table_name}' has no primary key defined",
                        description=f"Table '{tbl.table_name}' in {tbl.source_file} defines no primary key column, risking duplicate rows and broken replication.",
                        file_path=tbl.source_file,
                        table_name=tbl.table_name,
                        recommendation="Add an explicit primary key column (e.g., UUID or bigint identity).",
                    )
                )

            for col in tbl.columns:
                if col.primary_key:
                    continue
                lower_col = col.name.lower()
                is_fk_named = lower_col.endswith("_id") and lower_col not in {"external_id", "trace_id", "request_id"}

                if is_fk_named and not col.foreign_key:
                    issues.append(
                        DatabaseIssue(
                            rule_id="DB-004",
                            severity="medium",
                            category="schema",
                            title=f"Column '{tbl.table_name}.{col.name}' lacks ForeignKey referential integrity constraint",
                            description=(
                                f"Column '{col.name}' in '{tbl.table_name}' ({tbl.source_file}) looks like a foreign key "
                                "reference but declares no FOREIGN KEY constraint."
                            ),
                            file_path=tbl.source_file,
                            line=col.line,
                            table_name=tbl.table_name,
                            recommendation="Add an explicit ForeignKey constraint with appropriate ON DELETE behavior.",
                        )
                    )

                if not col.indexed and (col.foreign_key is not None or is_fk_named or lower_col in _HOT_LOOKUP_COLUMNS):
                    issues.append(
                        DatabaseIssue(
                            rule_id="DB-003",
                            severity="high",
                            category="index",
                            title=f"Frequently queried/FK column '{tbl.table_name}.{col.name}' has no index",
                            description=(
                                f"Column '{col.name}' on table '{tbl.table_name}' ({tbl.source_file}) is a lookup or "
                                "foreign-key column without an index, causing full table scans as data grows."
                            ),
                            file_path=tbl.source_file,
                            line=col.line,
                            table_name=tbl.table_name,
                            recommendation=f"Add `index=True` (or `CREATE INDEX idx_{tbl.table_name}_{col.name} ON {tbl.table_name}({col.name})`).",
                        )
                    )

        # Backup readiness check when database tables exist
        if tables and not backup_artifacts:
            issues.append(
                DatabaseIssue(
                    rule_id="DB-008",
                    severity="medium",
                    category="backup",
                    title="No database backup or restore configuration detected",
                    description=(
                        f"Discovered {len(tables)} database table(s), but found no backup scripts, "
                        "IaC backup retention policies, or restore verification procedures."
                    ),
                    recommendation="Configure automated encrypted backups (e.g., RDS backup_retention_period or pg_dump/pgBackRest) and periodically test restores.",
                )
            )

        explain_results: list[QueryExplainResult] = []
        if run_query_benchmark and tables:
            explain_results = self.benchmark_tables_sqlite(tables)
            for qr in explain_results:
                if qr.full_table_scan:
                    issues.append(
                        DatabaseIssue(
                            rule_id="DB-010",
                            severity="high",
                            category="query_plan",
                            title=f"EXPLAIN QUERY PLAN confirmed full table scan on '{qr.table_name}.{qr.column_name}'",
                            description=(
                                f"Simulated {qr.rows_tested}-row query `{qr.query_sql}` produced plan "
                                f"`{qr.plan_text}` ({qr.execution_ms:.3f}ms) without an index."
                            ),
                            table_name=qr.table_name,
                            recommendation=f"Create an index on `{qr.table_name}({qr.column_name})` and verify EXPLAIN uses SEARCH USING INDEX.",
                        )
                    )

        return DatabaseAuditResult(
            project_name=root.name,
            tables=tables,
            migration_files=sorted(set(migration_files)),
            backup_artifacts=sorted(set(backup_artifacts)),
            explain_results=explain_results,
            issues=issues,
            query_benchmark_executed=bool(explain_results),
        )
