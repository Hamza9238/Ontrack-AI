"""Background scan execution engine with Celery/Redis integration and local fallback."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import os
from pathlib import Path

from celery import Celery

from ontrack.agents.workflow import MultiAgentWorkflow
from ontrack.discovery.ingest import git_auth_token
from ontrack.domain.layers import EngineeringLayer
from ontrack.domain.parameters import AuditRunConfig, merge_layer_parameters
from ontrack.integrations.scheduler import CronExpression
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.web.database import (
    OAuthAccountModel,
    ProjectModel,
    ScanModel,
    ScanScheduleModel,
    build_engine,
    create_session_factory,
)
from ontrack.web.storage import persist_assessment_report, persist_multi_agent_report

logger = logging.getLogger(__name__)

_REDIS_URL = os.environ.get("ONTRACK_REDIS_URL", "redis://localhost:6379/0")
celery_app = Celery(
    "ontrack_web",
    broker=_REDIS_URL,
    backend=_REDIS_URL,
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    beat_schedule={
        "ontrack-dispatch-due-scans": {
            "task": "ontrack.run_due_schedules_task",
            "schedule": 60.0,
        }
    },
)


def execute_scan_job(scan_id: str, database_url: str, artifact_dir: str) -> str:
    """Execute a queued scan synchronously (called directly, via FastAPI BackgroundTasks, or by Celery)."""
    engine = build_engine(database_url)
    SessionLocal = create_session_factory(engine)
    try:
        with SessionLocal() as db:
            scan = db.get(ScanModel, scan_id)
            if scan is None:
                logger.error("Scan %s not found when starting execution.", scan_id)
                return "missing"
            project = db.get(ProjectModel, scan.project_id)
            if project is None:
                scan.status = "failed"
                scan.error_message = f"Project {scan.project_id} no longer exists."
                scan.finished_at = datetime.now(timezone.utc)
                db.commit()
                return "failed"

            scan.status = "running"
            db.commit()

            opts = dict(scan.options_json or {})
            all_phases = bool(opts.get("all_phases", False))
            phase_flags = {
                "enable_functional": all_phases or bool(opts.get("functional", False)),
                "enable_security": all_phases or bool(opts.get("security", False)),
                "enable_arch_db": all_phases or bool(opts.get("arch_db", False)),
                "enable_performance": all_phases or bool(opts.get("performance", False)),
                "enable_devops": all_phases or bool(opts.get("devops", False)),
                "enable_observability": all_phases or bool(opts.get("observability", False)),
            }

            try:
                sel_mode = str(opts.get("selection_mode") or "auto")
                sel_layers = [
                    EngineeringLayer(str(l))
                    for l in (opts.get("selected_layers") or [])
                ]
                raw_lp = opts.get("layer_parameters") or {}
                layer_params = {
                    EngineeringLayer(str(k)): merge_layer_parameters(EngineeringLayer(str(k)), v)
                    for k, v in raw_lp.items()
                    if isinstance(v, dict)
                }
                run_cfg = AuditRunConfig(
                    selection_mode="manual" if sel_mode == "manual" else "auto",
                    selected_layers=sel_layers,
                    layer_parameters=layer_params,
                )
                gh_token: str | None = None
                if project.source_type == "git" and "github.com" in project.source_uri.lower():
                    from sqlalchemy import select as sa_select

                    gh_acct = db.scalar(
                        sa_select(OAuthAccountModel).where(
                            OAuthAccountModel.user_id == project.owner_id,
                            OAuthAccountModel.provider == "github",
                        )
                    )
                    if gh_acct and gh_acct.access_token:
                        gh_token = gh_acct.access_token

                art_path = Path(artifact_dir)
                with git_auth_token(gh_token):
                    if scan.mode == "multi_agent":
                        workflow = MultiAgentWorkflow(**phase_flags)
                        ma_report = workflow.run(project.source_uri)
                        persist_multi_agent_report(db, scan, ma_report, art_path)
                    else:
                        orch = AuditOrchestrator(**phase_flags, run_config=run_cfg)
                        report = orch.audit_workspace_path(project.source_uri, run_config=run_cfg)
                        persist_assessment_report(db, scan, report, art_path)
                return "completed"
            except Exception as exc:
                logger.exception("Scan %s failed during execution", scan_id)
                scan.status = "failed"
                scan.error_message = str(exc)
                scan.finished_at = datetime.now(timezone.utc)
                db.commit()
                return "failed"
    finally:
        engine.dispose()


@celery_app.task(name="ontrack.run_scan_task")
def run_scan_task(scan_id: str, database_url: str, artifact_dir: str) -> str:
    """Celery worker entry point for asynchronous long-running 14-layer assessments."""
    return execute_scan_job(scan_id, database_url, artifact_dir)


def execute_due_schedules(
    database_url: str,
    artifact_dir: str,
    *,
    now: datetime | None = None,
    allowed_project_ids: set[str] | None = None,
) -> list[str]:
    """Find enabled ScanScheduleModel rows due at `now`, trigger scans, and advance next_run_at."""
    import uuid
    from sqlalchemy import select

    ref_now = now or datetime.now(timezone.utc)
    engine = build_engine(database_url)
    SessionLocal = create_session_factory(engine)
    triggered_scan_ids: list[str] = []
    try:
        with SessionLocal() as db:
            schedules = db.scalars(
                select(ScanScheduleModel).where(ScanScheduleModel.enabled.is_(True))
            ).all()
            for sched in schedules:
                if allowed_project_ids is not None and sched.project_id not in allowed_project_ids:
                    continue
                cron = CronExpression.parse(sched.cron_expression)
                if not cron.is_due(sched.last_run_at, ref_now):
                    continue
                scan = ScanModel(
                    id=f"SCN-{uuid.uuid4().hex[:10].upper()}",
                    project_id=sched.project_id,
                    mode=sched.mode,
                    status="queued",
                    options_json={"all_phases": sched.all_phases, "scheduled": True},
                )
                db.add(scan)
                sched.last_run_at = ref_now
                sched.next_run_at = cron.next_run_after(ref_now)
                db.commit()
                execute_scan_job(scan.id, database_url, artifact_dir)
                triggered_scan_ids.append(scan.id)
    finally:
        engine.dispose()
    return triggered_scan_ids


@celery_app.task(name="ontrack.run_due_schedules_task")
def run_due_schedules_task(database_url: str | None = None, artifact_dir: str | None = None) -> list[str]:
    """Celery Beat periodic worker task that runs all due scheduled scans."""
    from ontrack.web.config import WebSettings

    cfg = WebSettings()
    return execute_due_schedules(
        database_url or cfg.database_url,
        artifact_dir or str(cfg.artifact_dir),
    )
