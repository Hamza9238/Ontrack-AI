"""Pydantic models for Phase 5 Database Schema, Query Performance, and Storage/Backup analysis."""

from __future__ import annotations

from pydantic import BaseModel, Field


class ColumnSpec(BaseModel):
    """Normalized column definition parsed from SQLAlchemy models or SQL DDL."""

    name: str
    data_type: str = "TEXT"
    primary_key: bool = False
    unique: bool = False
    indexed: bool = False
    nullable: bool = True
    foreign_key: str | None = None
    line: int | None = None


class TableSpec(BaseModel):
    """Normalized database table definition."""

    table_name: str
    model_name: str = ""
    source_file: str
    columns: list[ColumnSpec] = Field(default_factory=list)
    explicit_indexes: list[str] = Field(default_factory=list)


class DatabaseIssue(BaseModel):
    """Schema, index, N+1, migration, pooling, backup, or storage finding."""

    rule_id: str
    severity: str  # critical, high, medium, low
    category: str  # schema, index, n_plus_one, pooling, migration, query_plan, backup, storage
    title: str
    description: str
    file_path: str | None = None
    line: int | None = None
    table_name: str | None = None
    recommendation: str = ""


class QueryExplainResult(BaseModel):
    """Measured query plan and execution timing from SQLite EXPLAIN QUERY PLAN or PostgreSQL EXPLAIN ANALYZE."""

    engine: str  # sqlite_simulated, sqlite_live, postgres_live
    table_name: str
    column_name: str
    query_sql: str
    plan_text: str
    uses_index: bool
    full_table_scan: bool
    rows_tested: int = 0
    execution_ms: float = 0.0


class DatabaseAuditResult(BaseModel):
    """Complete Phase 5 Database & Storage audit output."""

    project_name: str
    tables: list[TableSpec] = Field(default_factory=list)
    migration_files: list[str] = Field(default_factory=list)
    backup_artifacts: list[str] = Field(default_factory=list)
    explain_results: list[QueryExplainResult] = Field(default_factory=list)
    issues: list[DatabaseIssue] = Field(default_factory=list)
    query_benchmark_executed: bool = False
