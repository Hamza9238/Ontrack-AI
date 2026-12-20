"""Tests for Phase 5 System Design, System Architecture, and Database & Storage Engines."""

from __future__ import annotations

from pathlib import Path

from ontrack.architecture.analyzer import ArchitectureAnalyzer
from ontrack.architecture.design import DesignConsistencyAnalyzer
from ontrack.database.analyzer import DatabaseAnalyzer
from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.models import LayerStatus
from ontrack.orchestrator.engine import AuditOrchestrator

BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_shop"


def test_architecture_analyzer_detects_cycles_layer_violation_and_builds_mermaid() -> None:
    res = ArchitectureAnalyzer().analyze(BENCHMARK_DIR)
    rule_ids = {i.rule_id for i in res.issues}

    assert res.module_count >= 4
    assert "ARCH-001" in rule_ids  # circular import app.auth <-> app.orders
    assert "ARCH-004" in rule_ids  # API layer app.main directly calls db.execute(...)
    assert res.mermaid_diagram.startswith("flowchart LR")
    assert "-->" in res.mermaid_diagram


def test_architecture_analyzer_catches_domain_to_api_inversion_and_high_coupling(tmp_path: Path) -> None:
    proj = tmp_path / "bad_arch"
    (proj / "app").mkdir(parents=True)
    (proj / "app" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "app" / "routes.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/x')\n"
        "def x(): return {}\n",
        encoding="utf-8",
    )
    (proj / "app" / "domain.py").write_text(
        "from app import routes\n"
        "def entity(): return routes\n",
        encoding="utf-8",
    )

    res = ArchitectureAnalyzer(max_efferent_coupling=0).analyze(proj)
    rule_ids = {i.rule_id for i in res.issues}
    assert "ARCH-005" in rule_ids  # domain imports api layer
    assert "ARCH-002" in rule_ids  # Ce > 0


def test_design_consistency_catches_missing_email_verification_workflow(tmp_path: Path) -> None:
    proj = tmp_path / "design_gap"
    proj.mkdir()
    (proj / "README.md").write_text(
        "# Shop\n\n"
        "## Requirements\n"
        "- The system must require email verification for all newly registered users.\n"
        "- The API must enforce rate limiting on login endpoints.\n"
        "- The service must expose a health check endpoint.\n",
        encoding="utf-8",
    )
    (proj / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/health')\n"
        "def health(): return {'ok': True}\n",
        encoding="utf-8",
    )

    res = DesignConsistencyAnalyzer().analyze(proj)
    missing_ids = {m.requirement_id for m in res.missing_workflows}
    checked_map = {r.requirement_id: r.implemented for r in res.requirements_checked}

    assert "REQ-EMAIL-VERIFY" in missing_ids
    assert "REQ-RATE-LIMIT" in missing_ids
    assert checked_map["REQ-HEALTH-CHECK"] is True
    assert "flowchart LR" in res.mermaid_dataflow

    # Implementing email verification resolves the gap
    (proj / "auth.py").write_text("def verify_email(token: str) -> bool:\n    return True\n", encoding="utf-8")
    res_after = DesignConsistencyAnalyzer().analyze(proj)
    missing_after = {m.requirement_id for m in res_after.missing_workflows}
    assert "REQ-EMAIL-VERIFY" not in missing_after


def test_database_analyzer_catches_unindexed_lookup_and_confirms_full_table_scan() -> None:
    res = DatabaseAnalyzer().analyze(BENCHMARK_DIR, run_query_benchmark=True)
    rule_ids = {i.rule_id for i in res.issues}

    assert len(res.tables) == 1
    assert res.tables[0].table_name == "orders"
    assert "DB-003" in rule_ids  # orders.user_email missing index
    assert "DB-008" in rule_ids  # missing backup configuration
    assert "DB-010" in rule_ids  # EXPLAIN QUERY PLAN confirmed full table scan
    assert res.query_benchmark_executed is True
    assert any(qr.full_table_scan and qr.column_name == "user_email" for qr in res.explain_results)


def test_database_analyzer_detects_missing_pk_fk_n1_pooling_downgrade_and_public_s3(tmp_path: Path) -> None:
    proj = tmp_path / "db_issues"
    (proj / "migrations").mkdir(parents=True)
    (proj / "schema.sql").write_text(
        "CREATE TABLE audit_events (user_id INTEGER, email TEXT, payload TEXT);\n",
        encoding="utf-8",
    )
    (proj / "repo.py").write_text(
        "from sqlalchemy import create_engine\n"
        "engine = create_engine('postgresql://localhost/app')\n\n"
        "def load_all(session, user_ids):\n"
        "    out = []\n"
        "    for uid in user_ids:\n"
        "        out.append(session.execute('SELECT 1'))\n"
        "    return out\n\n"
        "def upload(s3, key, body):\n"
        "    s3.put_object(Bucket='b', Key=key, Body=body, ACL='public-read')\n",
        encoding="utf-8",
    )
    (proj / "migrations" / "001_init.py").write_text(
        "def upgrade():\n    pass\n\ndef downgrade():\n    pass\n",
        encoding="utf-8",
    )

    res = DatabaseAnalyzer().analyze(proj, run_query_benchmark=True)
    rule_ids = {i.rule_id for i in res.issues}
    assert {"DB-002", "DB-003", "DB-004", "DB-005", "DB-006", "DB-007", "DB-008", "DB-009", "DB-010"}.issubset(rule_ids)


def test_orchestrator_phase5_upgrades_architecture_and_database_layers_to_pass(tmp_path: Path) -> None:
    proj = tmp_path / "clean_db_arch"
    (proj / "app").mkdir(parents=True)
    (proj / "migrations").mkdir(parents=True)
    (proj / "scripts").mkdir(parents=True)
    (proj / "README.md").write_text("# Clean Service\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("sqlalchemy>=2.0.0\n", encoding="utf-8")
    (proj / "alembic.ini").write_text("[alembic]\nscript_location = migrations\n", encoding="utf-8")
    (proj / "migrations" / "001_create_orders.py").write_text(
        "def upgrade():\n    op = 'create'\n    return op\n\n"
        "def downgrade():\n    op = 'drop'\n    return op\n",
        encoding="utf-8",
    )
    (proj / "scripts" / "backup.sh").write_text(
        "#!/bin/sh\npg_dump \"$DATABASE_URL\" > backup.sql\n",
        encoding="utf-8",
    )
    (proj / "app" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "app" / "models.py").write_text(
        "from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column\n\n"
        "class Base(DeclarativeBase):\n    pass\n\n"
        "class Order(Base):\n"
        "    __tablename__ = 'orders'\n"
        "    id: Mapped[int] = mapped_column(primary_key=True)\n"
        "    user_email: Mapped[str] = mapped_column(index=True)\n"
        "    total_cents: Mapped[int] = mapped_column()\n",
        encoding="utf-8",
    )
    (proj / "app" / "service.py").write_text(
        "from app.models import Order\n\n"
        "def summarize(order: Order) -> int:\n    return order.total_cents\n",
        encoding="utf-8",
    )

    report = AuditOrchestrator(enable_arch_db=True).audit_workspace_path(proj)
    by_layer = {la.layer: la for la in report.layer_assessments}

    assert by_layer[EngineeringLayer.SYSTEM_ARCHITECTURE].status == LayerStatus.PASS
    assert by_layer[EngineeringLayer.DATABASES_STORAGE].status == LayerStatus.PASS
