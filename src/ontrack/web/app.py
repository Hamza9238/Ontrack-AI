"""Phase 11 FastAPI Web Backend with JWT Auth, RBAC, IDOR Protection, Scan History, and Remediation API."""

from __future__ import annotations

from collections import Counter
from collections.abc import Generator
from datetime import datetime, timezone
import logging
from pathlib import Path
import time
from typing import Any
import uuid

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ontrack import __version__
from ontrack.domain.layers import AGENT_REGISTRY, LAYER_CATALOG
from ontrack.domain.models import UnifiedAssessmentReport
from ontrack.domain.parameters import export_parameter_catalog
from ontrack.integrations.github import parse_github_webhook, verify_github_signature
from ontrack.integrations.scheduler import CronExpression
from ontrack.orchestrator.engine import AuditOrchestrator
from ontrack.remediation.engine import RemediationEngine
from ontrack.reporting.exporters import format_agent_fix_brief
from ontrack.web.auth import (
    create_token,
    decode_and_verify_token,
    hash_password,
    revoke_token,
    verify_password,
)
from ontrack.web.config import WebSettings
from ontrack.web.database import (
    AIInterpretationModel,
    EvidenceRecordModel,
    FindingModel,
    LayerResultModel,
    NotificationChannelModel,
    ProjectModel,
    RemediationSessionModel,
    ScanModel,
    ScanScheduleModel,
    UserModel,
    build_engine,
    create_session_factory,
    init_db,
)
from ontrack.web.schemas import (
    AIInterpretationResponse,
    EvidenceRecordResponse,
    FindingResponse,
    FleetOverviewResponse,
    LayerResultResponse,
    LoginRequest,
    NotificationChannelCreateRequest,
    NotificationChannelResponse,
    ProjectCreateRequest,
    ProjectResponse,
    ProjectUpdateRequest,
    RefreshRequest,
    RegisterRequest,
    RemediationApplyRequest,
    RemediationPlanRequest,
    RemediationSessionResponse,
    ScanDetailResponse,
    ScanDiffResponse,
    ScanSummaryResponse,
    ScanTriggerRequest,
    ScheduleCreateRequest,
    ScheduleResponse,
    TokenResponse,
    UserResponse,
)
from ontrack.web.storage import persist_remediation_session
from ontrack.web.tasks import execute_due_schedules, execute_scan_job, run_scan_task

logger = logging.getLogger(__name__)
_STATIC_DIR = Path(__file__).resolve().parent / "static"
_bearer = HTTPBearer(auto_error=False)


def _user_to_response(user: UserModel) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
    )


def _scan_to_summary(scan: ScanModel) -> ScanSummaryResponse:
    return ScanSummaryResponse(
        id=scan.id,
        project_id=scan.project_id,
        mode=scan.mode,
        status=scan.status,
        verdict=scan.verdict,
        verdict_rationale=scan.verdict_rationale,
        findings_total=scan.findings_total,
        critical_count=scan.critical_count,
        high_count=scan.high_count,
        medium_count=scan.medium_count,
        low_count=scan.low_count,
        hallucination_passed=scan.hallucination_passed,
        grounding_rate_pct=scan.grounding_rate_pct,
        error_message=scan.error_message,
        created_at=scan.created_at,
        finished_at=scan.finished_at,
    )


def _project_to_response(db: Session, project: ProjectModel) -> ProjectResponse:
    scan_count = db.scalar(
        select(func.count(ScanModel.id)).where(ScanModel.project_id == project.id)
    ) or 0
    latest = db.scalar(
        select(ScanModel)
        .where(ScanModel.project_id == project.id)
        .order_by(ScanModel.created_at.desc())
        .limit(1)
    )
    return ProjectResponse(
        id=project.id,
        owner_id=project.owner_id,
        name=project.name,
        source_type=project.source_type,
        source_uri=project.source_uri,
        description=project.description,
        default_branch=project.default_branch,
        created_at=project.created_at,
        updated_at=project.updated_at,
        scan_count=int(scan_count),
        latest_scan_id=latest.id if latest else None,
        latest_verdict=latest.verdict if latest else None,
    )


def _remediation_to_response(row: RemediationSessionModel) -> RemediationSessionResponse:
    return RemediationSessionResponse(
        id=row.id,
        project_id=row.project_id,
        dry_run=row.dry_run,
        findings_before=row.findings_before,
        findings_after=row.findings_after,
        net_findings_resolved=row.net_findings_resolved,
        patches_proposed=row.patches_proposed,
        patches_approved=row.patches_approved,
        patches_verified_fixed=row.patches_verified_fixed,
        patches_rolled_back=row.patches_rolled_back,
        patch_success_rate_pct=row.patch_success_rate_pct,
        created_at=row.created_at,
        report=dict(row.report_json or {}),
    )


def create_app(settings: WebSettings | None = None) -> FastAPI:
    """Create and configure the OnTrack AI Phase 11 FastAPI application."""
    cfg = settings or WebSettings()
    cfg.artifact_dir.mkdir(parents=True, exist_ok=True)
    engine = build_engine(cfg.database_url)
    init_db(engine)
    SessionLocal = create_session_factory(engine)

    app = FastAPI(
        title=cfg.app_name,
        version=__version__,
        description="OnTrack AI 14-Layer Software Engineering Audit, Testing, and Production Readiness API.",
    )
    app.state.settings = cfg
    app.state.db_engine = engine
    app.state.session_factory = SessionLocal
    app.state.metrics = {
        "requests_total": 0,
        "errors_5xx_total": 0,
        "duration_seconds_sum": 0.0,
    }

    # Explicit CORS allowlist (never wildcard with credentials)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    @app.middleware("http")
    async def security_and_observability_middleware(request: Request, call_next: Any) -> Response:
        req_id = request.headers.get("X-Request-ID") or f"req-{uuid.uuid4().hex[:12]}"
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            app.state.metrics["errors_5xx_total"] += 1
            logger.exception("Unhandled error for request_id=%s path=%s", req_id, request.url.path)
            raise
        finally:
            elapsed = time.perf_counter() - started
            app.state.metrics["requests_total"] += 1
            app.state.metrics["duration_seconds_sum"] += elapsed

        if response.status_code >= 500:
            app.state.metrics["errors_5xx_total"] += 1

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "public, max-age=60"
        return response

    # ---- Dependencies ----
    def get_db() -> Generator[Session, None, None]:
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    def get_current_user_and_payload(
        creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
        db: Session = Depends(get_db),
    ) -> tuple[UserModel, dict[str, Any]]:
        if creds is None or not creds.credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication credentials were not provided.",
            )
        try:
            payload = decode_and_verify_token(
                creds.credentials,
                expected_type="access",
                settings=cfg,
                db=db,
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired token: {exc}",
            ) from exc

        user = db.get(UserModel, str(payload["sub"]))
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account not found or inactive.",
            )
        return user, payload

    def get_current_user(
        pair: tuple[UserModel, dict[str, Any]] = Depends(get_current_user_and_payload),
    ) -> UserModel:
        return pair[0]

    def require_roles(*allowed_roles: str) -> Any:
        def _checker(user: UserModel = Depends(get_current_user)) -> UserModel:
            if user.role not in allowed_roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Role '{user.role}' is not authorized for this action.",
                )
            return user

        return _checker

    def _get_authorized_project(
        db: Session,
        project_id: str,
        user: UserModel,
        *,
        require_write: bool = False,
    ) -> ProjectModel:
        project = db.get(ProjectModel, project_id)
        if project is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
        if user.role != "admin" and project.owner_id != user.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this project.",
            )
        if require_write and user.role == "viewer":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Viewer role is read-only.",
            )
        return project

    def _get_authorized_scan(db: Session, scan_id: str, user: UserModel) -> ScanModel:
        scan = db.get(ScanModel, scan_id)
        if scan is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
        _get_authorized_project(db, scan.project_id, user, require_write=False)
        return scan

    # ---- Built-in Zero-Node Dashboard UI ----
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_dashboard() -> HTMLResponse:
        index_file = _STATIC_DIR / "index.html"
        if index_file.is_file():
            return HTMLResponse(content=index_file.read_text(encoding="utf-8"))
        return HTMLResponse(
            content="<!DOCTYPE html><html lang='en'><head><title>OnTrack AI</title></head>"
            "<body><main><h1>OnTrack AI API</h1><p>Visit <a href='/docs'>/docs</a>.</p></main></body></html>"
        )

    # ---- Health & Prometheus Metrics ----
    @app.get("/health")
    def health(db: Session = Depends(get_db)) -> dict[str, Any]:
        db.execute(text("SELECT 1"))
        return {
            "status": "ok",
            "service": "ontrack-ai-web",
            "version": __version__,
            "database": "connected",
            "celery_enabled": cfg.celery_enabled,
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics(db: Session = Depends(get_db)) -> str:
        projects_cnt = db.scalar(select(func.count(ProjectModel.id))) or 0
        scans_cnt = db.scalar(select(func.count(ScanModel.id))) or 0
        m = app.state.metrics
        lines = [
            "# HELP ontrack_http_requests_total Total HTTP requests handled by OnTrack AI web backend.",
            "# TYPE ontrack_http_requests_total counter",
            f"ontrack_http_requests_total {m['requests_total']}",
            "# HELP ontrack_http_errors_5xx_total Total HTTP 5xx errors.",
            "# TYPE ontrack_http_errors_5xx_total counter",
            f"ontrack_http_errors_5xx_total {m['errors_5xx_total']}",
            "# HELP ontrack_http_request_duration_seconds_sum Cumulative HTTP latency seconds.",
            "# TYPE ontrack_http_request_duration_seconds_sum counter",
            f"ontrack_http_request_duration_seconds_sum {m['duration_seconds_sum']:.6f}",
            "# HELP ontrack_projects_total Registered projects in database.",
            "# TYPE ontrack_projects_total gauge",
            f"ontrack_projects_total {projects_cnt}",
            "# HELP ontrack_scans_total Stored 14-layer scans in database.",
            "# TYPE ontrack_scans_total gauge",
            f"ontrack_scans_total {scans_cnt}",
        ]
        return "\n".join(lines) + "\n"

    # ---- Catalog Endpoints (14 Layers & 13 Agents) ----
    @app.get("/api/v1/catalog/layers")
    def catalog_layers() -> list[dict[str, Any]]:
        return [
            {
                "order": d.order,
                "layer": d.layer.value,
                "display_name": d.display_name,
                "agent": d.agent.value,
                "agent_display_name": AGENT_REGISTRY[d.agent].display_name,
                "evaluates": d.evaluates,
                "required_modes": [m.value for m in d.required_for_full_pass],
            }
            for d in LAYER_CATALOG
        ]

    @app.get("/api/v1/catalog/agents")
    def catalog_agents() -> list[dict[str, Any]]:
        return [
            {
                "role": d.role.value,
                "display_name": d.display_name,
                "responsibility": d.responsibility,
                "layers": [l.value for l in d.layers],
            }
            for d in AGENT_REGISTRY.values()
        ]

    @app.get("/api/v1/catalog/parameters")
    def catalog_parameters() -> list[dict[str, Any]]:
        """Return adjustable testing parameter schemas for all 14 engineering layers."""
        return export_parameter_catalog()

    # ---- Authentication & RBAC ----
    @app.post("/api/v1/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
    def register(req: RegisterRequest, db: Session = Depends(get_db)) -> TokenResponse:
        existing = db.scalar(select(UserModel).where(UserModel.email == req.email))
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        if req.role == "admin":
            existing_admin = db.scalar(select(UserModel.id).where(UserModel.role == "admin").limit(1))
            if existing_admin is not None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Self-registration as admin is disabled once an admin account exists.",
                )

        user = UserModel(
            id=f"USR-{uuid.uuid4().hex[:10].upper()}",
            email=req.email,
            full_name=req.full_name.strip(),
            password_hash=hash_password(req.password),
            role=req.role,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        access_tok, _, _ = create_token(user=user, token_type="access", settings=cfg)
        refresh_tok, _, _ = create_token(user=user, token_type="refresh", settings=cfg)
        return TokenResponse(
            access_token=access_tok,
            refresh_token=refresh_tok,
            expires_in_seconds=cfg.access_token_ttl_minutes * 60,
            user=_user_to_response(user),
        )

    @app.post("/api/v1/auth/login", response_model=TokenResponse)
    def login(req: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
        user = db.scalar(select(UserModel).where(UserModel.email == req.email))
        if user is None or not verify_password(req.password, user.password_hash) or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )
        access_tok, _, _ = create_token(user=user, token_type="access", settings=cfg)
        refresh_tok, _, _ = create_token(user=user, token_type="refresh", settings=cfg)
        return TokenResponse(
            access_token=access_tok,
            refresh_token=refresh_tok,
            expires_in_seconds=cfg.access_token_ttl_minutes * 60,
            user=_user_to_response(user),
        )

    @app.post("/api/v1/auth/refresh", response_model=TokenResponse)
    def refresh_tokens(req: RefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
        try:
            payload = decode_and_verify_token(
                req.refresh_token,
                expected_type="refresh",
                settings=cfg,
                db=db,
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or revoked refresh token: {exc}",
            ) from exc

        user = db.get(UserModel, str(payload["sub"]))
        if user is None or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive.")

        # Rotate refresh token by revoking the consumed JTI
        revoke_token(
            jti=str(payload["jti"]),
            user_id=user.id,
            exp_timestamp=int(payload["exp"]),
            db=db,
        )
        access_tok, _, _ = create_token(user=user, token_type="access", settings=cfg)
        refresh_tok, _, _ = create_token(user=user, token_type="refresh", settings=cfg)
        return TokenResponse(
            access_token=access_tok,
            refresh_token=refresh_tok,
            expires_in_seconds=cfg.access_token_ttl_minutes * 60,
            user=_user_to_response(user),
        )

    @app.post("/api/v1/auth/logout")
    def logout(
        pair: tuple[UserModel, dict[str, Any]] = Depends(get_current_user_and_payload),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        user, payload = pair
        revoke_token(
            jti=str(payload["jti"]),
            user_id=user.id,
            exp_timestamp=int(payload["exp"]),
            db=db,
        )
        return {"status": "logged_out"}

    @app.get("/api/v1/auth/me", response_model=UserResponse)
    def me(user: UserModel = Depends(get_current_user)) -> UserResponse:
        return _user_to_response(user)

    @app.get("/api/v1/admin/overview")
    def admin_overview(
        _admin: UserModel = Depends(require_roles("admin")),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        return {
            "users_total": int(db.scalar(select(func.count(UserModel.id))) or 0),
            "projects_total": int(db.scalar(select(func.count(ProjectModel.id))) or 0),
            "scans_total": int(db.scalar(select(func.count(ScanModel.id))) or 0),
            "findings_total": int(db.scalar(select(func.count(FindingModel.id))) or 0),
            "evidence_records_total": int(db.scalar(select(func.count(EvidenceRecordModel.id))) or 0),
            "ai_interpretations_total": int(db.scalar(select(func.count(AIInterpretationModel.id))) or 0),
        }

    # ---- Project Management ----
    @app.post("/api/v1/projects", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
    def create_project(
        req: ProjectCreateRequest,
        user: UserModel = Depends(require_roles("admin", "member")),
        db: Session = Depends(get_db),
    ) -> ProjectResponse:
        if req.source_type == "local" and not cfg.allow_local_paths:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Local filesystem project paths are disabled by server policy.",
            )
        project = ProjectModel(
            id=f"PRJ-{uuid.uuid4().hex[:10].upper()}",
            owner_id=user.id,
            name=req.name.strip(),
            source_type=req.source_type,
            source_uri=req.source_uri.strip(),
            description=req.description.strip(),
            default_branch=req.default_branch.strip() or "main",
        )
        db.add(project)
        db.commit()
        db.refresh(project)
        return _project_to_response(db, project)

    @app.get("/api/v1/projects", response_model=list[ProjectResponse])
    def list_projects(
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[ProjectResponse]:
        stmt = select(ProjectModel).order_by(ProjectModel.created_at.desc())
        if user.role != "admin":
            stmt = stmt.where(ProjectModel.owner_id == user.id)
        rows = db.scalars(stmt).all()
        return [_project_to_response(db, p) for p in rows]

    @app.get("/api/v1/projects/{project_id}", response_model=ProjectResponse)
    def get_project(
        project_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> ProjectResponse:
        project = _get_authorized_project(db, project_id, user, require_write=False)
        return _project_to_response(db, project)

    @app.patch("/api/v1/projects/{project_id}", response_model=ProjectResponse)
    def update_project(
        project_id: str,
        req: ProjectUpdateRequest,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> ProjectResponse:
        project = _get_authorized_project(db, project_id, user, require_write=True)
        if req.name is not None:
            project.name = req.name.strip()
        if req.description is not None:
            project.description = req.description.strip()
        if req.default_branch is not None:
            project.default_branch = req.default_branch.strip()
        db.commit()
        db.refresh(project)
        return _project_to_response(db, project)

    @app.delete("/api/v1/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_project(
        project_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> Response:
        project = _get_authorized_project(db, project_id, user, require_write=True)
        db.delete(project)
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/api/v1/projects/{project_id}/detect-layers")
    def detect_project_layers(
        project_id: str,
        all_phases: bool = Query(default=False),
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Auto-detect which of the 14 engineering layers exist in a project plus editable test parameters."""
        project = _get_authorized_project(db, project_id, user, require_write=False)
        orch = AuditOrchestrator(
            enable_functional=all_phases,
            enable_security=all_phases,
            enable_arch_db=all_phases,
            enable_performance=all_phases,
            enable_devops=all_phases,
            enable_observability=all_phases,
        )
        return orch.detect_workspace_layers(project.source_uri).model_dump(mode="json")

    # ---- Scans & Interactive 14-Layer Reports ----
    @app.post(
        "/api/v1/projects/{project_id}/scans",
        response_model=ScanSummaryResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def trigger_scan(
        project_id: str,
        req: ScanTriggerRequest,
        background_tasks: BackgroundTasks,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> ScanSummaryResponse:
        project = _get_authorized_project(db, project_id, user, require_write=True)
        scan = ScanModel(
            id=f"SCN-{uuid.uuid4().hex[:10].upper()}",
            project_id=project.id,
            triggered_by_id=user.id,
            mode=req.mode,
            status="queued",
            options_json=req.model_dump(exclude={"run_async"}),
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)

        if req.run_async:
            if cfg.celery_enabled:
                run_scan_task.delay(scan.id, cfg.database_url, str(cfg.artifact_dir))
            else:
                background_tasks.add_task(
                    execute_scan_job, scan.id, cfg.database_url, str(cfg.artifact_dir)
                )
            return _scan_to_summary(scan)

        execute_scan_job(scan.id, cfg.database_url, str(cfg.artifact_dir))
        db.expire_all()
        refreshed = db.get(ScanModel, scan.id)
        return _scan_to_summary(refreshed or scan)

    @app.get("/api/v1/projects/{project_id}/scans", response_model=list[ScanSummaryResponse])
    def list_project_scans(
        project_id: str,
        limit: int = Query(default=25, ge=1, le=200),
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[ScanSummaryResponse]:
        _get_authorized_project(db, project_id, user, require_write=False)
        rows = db.scalars(
            select(ScanModel)
            .where(ScanModel.project_id == project_id)
            .order_by(ScanModel.created_at.desc())
            .limit(limit)
        ).all()
        return [_scan_to_summary(s) for s in rows]

    @app.get("/api/v1/scans/{scan_id}", response_model=ScanDetailResponse)
    def get_scan_detail(
        scan_id: str,
        layer: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> ScanDetailResponse:
        scan = _get_authorized_scan(db, scan_id, user)
        layer_rows = db.scalars(
            select(LayerResultModel)
            .where(LayerResultModel.scan_id == scan.id)
            .order_by(LayerResultModel.id.asc())
        ).all()

        f_stmt = select(FindingModel).where(FindingModel.scan_id == scan.id)
        if layer:
            f_stmt = f_stmt.where(FindingModel.layer == layer)
        if severity:
            f_stmt = f_stmt.where(FindingModel.severity == severity.lower())
        finding_rows = db.scalars(f_stmt.order_by(FindingModel.id.asc())).all()

        ev_cnt = int(
            db.scalar(select(func.count(EvidenceRecordModel.id)).where(EvidenceRecordModel.scan_id == scan.id))
            or 0
        )
        ai_cnt = int(
            db.scalar(select(func.count(AIInterpretationModel.id)).where(AIInterpretationModel.scan_id == scan.id))
            or 0
        )

        return ScanDetailResponse(
            **_scan_to_summary(scan).model_dump(),
            options=dict(scan.options_json or {}),
            summary=dict(scan.summary_json or {}),
            layers=[
                LayerResultResponse(
                    layer=lr.layer,
                    display_name=lr.display_name,
                    agent=lr.agent,
                    status=lr.status,
                    status_reason=lr.status_reason,
                    verified_modes=list(lr.verified_modes or []),
                    unverified_modes=list(lr.unverified_modes or []),
                    checks_executed=lr.checks_executed,
                    finding_count=lr.finding_count,
                )
                for lr in layer_rows
            ],
            findings=[
                FindingResponse(
                    finding_id=f.finding_id,
                    rule_id=f.rule_id,
                    layer=f.layer,
                    severity=f.severity,
                    title=f.title,
                    description=f.description,
                    recommendation=f.recommendation,
                    evidence_ids=list(f.evidence_ids or []),
                    locations=list(f.locations_json or []),
                    reproduction_steps=list(f.reproduction_steps or []),
                )
                for f in finding_rows
            ],
            evidence_count=ev_cnt,
            ai_interpretation_count=ai_cnt,
            has_markdown_artifact=bool(scan.artifact_md_path and Path(scan.artifact_md_path).is_file()),
            has_json_artifact=bool(scan.artifact_json_path and Path(scan.artifact_json_path).is_file()),
            has_txt_artifact=bool(scan.full_report_json is not None),
        )

    @app.get("/api/v1/scans/{scan_id}/evidence", response_model=list[EvidenceRecordResponse])
    def get_scan_evidence(
        scan_id: str,
        layer: str | None = Query(default=None),
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[EvidenceRecordResponse]:
        """Return strictly deterministic tool evidence records (separated from AI commentary)."""
        scan = _get_authorized_scan(db, scan_id, user)
        stmt = select(EvidenceRecordModel).where(EvidenceRecordModel.scan_id == scan.id)
        if layer:
            stmt = stmt.where(EvidenceRecordModel.layer == layer)
        rows = db.scalars(stmt.order_by(EvidenceRecordModel.id.asc())).all()
        return [
            EvidenceRecordResponse(
                evidence_id=r.evidence_id,
                layer=r.layer,
                tool_name=r.tool_name,
                check_id=r.check_id,
                verification_mode=r.verification_mode,
                sha256_digest=r.sha256_digest,
                summary=r.summary,
                raw_output=r.raw_output,
                structured_data=dict(r.structured_data or {}),
                collected_at=r.collected_at,
            )
            for r in rows
        ]

    @app.get("/api/v1/scans/{scan_id}/ai-interpretations", response_model=list[AIInterpretationResponse])
    def get_scan_ai_interpretations(
        scan_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[AIInterpretationResponse]:
        """Return AI-generated agent interpretations stored separately from deterministic tool evidence."""
        scan = _get_authorized_scan(db, scan_id, user)
        rows = db.scalars(
            select(AIInterpretationModel)
            .where(AIInterpretationModel.scan_id == scan.id)
            .order_by(AIInterpretationModel.id.asc())
        ).all()
        return [
            AIInterpretationResponse(
                agent=r.agent,
                layer=r.layer,
                model_name=r.model_name,
                confidence=r.confidence,
                summary=r.summary,
                cited_evidence_ids=list(r.cited_evidence_ids or []),
                caveats=list(r.caveats or []),
                generated_at=r.generated_at,
            )
            for r in rows
        ]

    @app.get("/api/v1/scans/{scan_id}/artifacts/markdown", response_class=PlainTextResponse)
    def get_scan_markdown(
        scan_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> str:
        scan = _get_authorized_scan(db, scan_id, user)
        if not scan.artifact_md_path or not Path(scan.artifact_md_path).is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Markdown artifact not found.")
        return Path(scan.artifact_md_path).read_text(encoding="utf-8")

    @app.get("/api/v1/scans/{scan_id}/artifacts/prompt", response_class=PlainTextResponse)
    def get_scan_fix_prompt(
        scan_id: str,
        download: bool = Query(default=False),
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> PlainTextResponse:
        scan = _get_authorized_scan(db, scan_id, user)
        summary_data = dict(scan.summary_json or {})
        txt_path_str = summary_data.get("artifact_txt_path")
        txt_content: str | None = None
        if txt_path_str:
            cand = Path(str(txt_path_str))
            if cand.is_file():
                txt_content = cand.read_text(encoding="utf-8")
        if txt_content is None:
            if scan.full_report_json is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Fix prompt not yet available for this scan.",
                )
            rep = UnifiedAssessmentReport.model_validate(scan.full_report_json)
            txt_content = format_agent_fix_brief(rep)

        headers: dict[str, str] = {}
        if download:
            headers["Content-Disposition"] = (
                f'attachment; filename="ontrack-fix-prompt-{scan.id}.txt"'
            )
        return PlainTextResponse(content=txt_content, headers=headers)

    @app.get("/api/v1/scans/{scan_id}/artifacts/json")
    def get_scan_json(
        scan_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        scan = _get_authorized_scan(db, scan_id, user)
        if scan.full_report_json is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="JSON report not yet available.")
        return dict(scan.full_report_json)

    @app.get("/api/v1/scans/{base_scan_id}/diff/{target_scan_id}", response_model=ScanDiffResponse)
    def diff_scans(
        base_scan_id: str,
        target_scan_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> ScanDiffResponse:
        base = _get_authorized_scan(db, base_scan_id, user)
        target = _get_authorized_scan(db, target_scan_id, user)
        if base.project_id != target.project_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot diff scans belonging to different projects.",
            )

        base_f = {
            f"{r.rule_id}:{r.layer}:{r.title}"
            for r in db.scalars(select(FindingModel).where(FindingModel.scan_id == base.id)).all()
        }
        target_f = {
            f"{r.rule_id}:{r.layer}:{r.title}"
            for r in db.scalars(select(FindingModel).where(FindingModel.scan_id == target.id)).all()
        }
        base_layers = {
            r.layer: r.status
            for r in db.scalars(select(LayerResultModel).where(LayerResultModel.scan_id == base.id)).all()
        }
        target_layers = {
            r.layer: r.status
            for r in db.scalars(select(LayerResultModel).where(LayerResultModel.scan_id == target.id)).all()
        }
        changes = {
            layer_key: {"before": base_layers.get(layer_key, ""), "after": target_layers.get(layer_key, "")}
            for layer_key in sorted(set(base_layers) | set(target_layers))
            if base_layers.get(layer_key) != target_layers.get(layer_key)
        }
        return ScanDiffResponse(
            base_scan_id=base.id,
            target_scan_id=target.id,
            new_findings=sorted(target_f - base_f),
            resolved_findings=sorted(base_f - target_f),
            layer_status_changes=changes,
            verdict_before=base.verdict,
            verdict_after=target.verdict,
        )

    # ---- Remediation API (Dry-Run Plan + Human-Approved Apply) ----
    @app.post(
        "/api/v1/projects/{project_id}/remediation/plan",
        response_model=RemediationSessionResponse,
    )
    def plan_remediation(
        project_id: str,
        req: RemediationPlanRequest,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> RemediationSessionResponse:
        project = _get_authorized_project(db, project_id, user, require_write=False)
        if project.source_type != "local":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Remediation requires a writable local project workspace.",
            )
        rem_engine = RemediationEngine(
            enable_functional=req.all_phases or req.functional,
            enable_security=req.all_phases or req.security,
            enable_arch_db=req.all_phases or req.arch_db,
            enable_performance=req.all_phases or req.performance,
            enable_devops=req.all_phases or req.devops,
            enable_observability=req.all_phases or req.observability,
        )
        try:
            report = rem_engine.plan_patches(project.source_uri)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        saved = persist_remediation_session(db, project_id=project.id, user_id=user.id, report=report)
        return _remediation_to_response(saved)

    @app.post(
        "/api/v1/projects/{project_id}/remediation/apply",
        response_model=RemediationSessionResponse,
    )
    def apply_remediation(
        project_id: str,
        req: RemediationApplyRequest,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> RemediationSessionResponse:
        project = _get_authorized_project(db, project_id, user, require_write=True)
        if project.source_type != "local":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Remediation requires a writable local project workspace.",
            )
        rem_engine = RemediationEngine(
            enable_functional=req.all_phases or req.functional,
            enable_security=req.all_phases or req.security,
            enable_arch_db=req.all_phases or req.arch_db,
            enable_performance=req.all_phases or req.performance,
            enable_devops=req.all_phases or req.devops,
            enable_observability=req.all_phases or req.observability,
        )
        try:
            report = rem_engine.run_session(
                project.source_uri,
                dry_run=False,
                approve_all=req.approve_all,
                approved_rules=set(req.approved_rules) or None,
                approved_finding_ids=set(req.approved_finding_ids) or None,
                run_regression_tests=req.run_regression_tests,
                reviewer=user.email,
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        saved = persist_remediation_session(db, project_id=project.id, user_id=user.id, report=report)
        return _remediation_to_response(saved)

    @app.get(
        "/api/v1/projects/{project_id}/remediation",
        response_model=list[RemediationSessionResponse],
    )
    def list_remediation_sessions(
        project_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[RemediationSessionResponse]:
        _get_authorized_project(db, project_id, user, require_write=False)
        rows = db.scalars(
            select(RemediationSessionModel)
            .where(RemediationSessionModel.project_id == project_id)
            .order_by(RemediationSessionModel.created_at.desc())
        ).all()
        return [_remediation_to_response(r) for r in rows]

    # ---- Phase 12 Production Integrations: Webhooks, Schedules, Notifications & Fleet ----
    @app.post("/api/v1/webhooks/github")
    async def github_webhook(
        request: Request,
        background_tasks: BackgroundTasks,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        """Receive HMAC-SHA256 verified GitHub push/PR webhooks and trigger scans for matching projects."""
        if not cfg.github_webhook_secret:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="GitHub webhook secret is not configured on this server.",
            )
        raw_body = await request.body()
        sig_header = request.headers.get("X-Hub-Signature-256")
        if not verify_github_signature(raw_body, sig_header, cfg.github_webhook_secret):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid GitHub webhook signature.",
            )

        payload = await request.json()
        event_type = request.headers.get("X-GitHub-Event", "push")
        delivery_id = request.headers.get("X-GitHub-Delivery", "")
        event = parse_github_webhook(event_type, payload, delivery_id=delivery_id)
        if event.event_type == "ping":
            return {"status": "pong", "repository": event.repository}

        all_projects = db.scalars(select(ProjectModel)).all()
        repo_lower = event.repository.lower()
        matched = [
            p
            for p in all_projects
            if repo_lower and (repo_lower in p.source_uri.lower() or repo_lower == p.name.lower())
        ]
        triggered: list[str] = []
        for proj in matched:
            scan = ScanModel(
                id=f"SCN-{uuid.uuid4().hex[:10].upper()}",
                project_id=proj.id,
                mode="standard",
                status="queued",
                options_json={
                    "trigger": f"github:{event.event_type}",
                    "commit_sha": event.commit_sha,
                    "pr_number": event.pr_number,
                    "branch": event.branch,
                },
            )
            db.add(scan)
            db.commit()
            if cfg.celery_enabled:
                run_scan_task.delay(scan.id, cfg.database_url, str(cfg.artifact_dir))
            elif proj.source_type == "local" and Path(proj.source_uri).exists():
                execute_scan_job(scan.id, cfg.database_url, str(cfg.artifact_dir))
            else:
                background_tasks.add_task(
                    execute_scan_job, scan.id, cfg.database_url, str(cfg.artifact_dir)
                )
            triggered.append(scan.id)

        return {
            "status": "accepted",
            "event": event.event_type,
            "repository": event.repository,
            "branch": event.branch,
            "commit_sha": event.commit_sha,
            "matched_projects": len(matched),
            "triggered_scans": triggered,
        }

    @app.post(
        "/api/v1/projects/{project_id}/schedules",
        response_model=ScheduleResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_schedule(
        project_id: str,
        req: ScheduleCreateRequest,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> ScheduleResponse:
        project = _get_authorized_project(db, project_id, user, require_write=True)
        try:
            cron = CronExpression.parse(req.cron_expression)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        now_utc = datetime.now(timezone.utc)
        sched = ScanScheduleModel(
            id=f"SCH-{uuid.uuid4().hex[:10].upper()}",
            project_id=project.id,
            cron_expression=req.cron_expression.strip(),
            mode=req.mode,
            all_phases=req.all_phases,
            enabled=req.enabled,
            next_run_at=cron.next_run_after(now_utc),
        )
        db.add(sched)
        db.commit()
        db.refresh(sched)
        return ScheduleResponse(
            id=sched.id,
            project_id=sched.project_id,
            cron_expression=sched.cron_expression,
            mode=sched.mode,
            all_phases=sched.all_phases,
            enabled=sched.enabled,
            last_run_at=sched.last_run_at,
            next_run_at=sched.next_run_at,
            created_at=sched.created_at,
        )

    @app.get(
        "/api/v1/projects/{project_id}/schedules",
        response_model=list[ScheduleResponse],
    )
    def list_schedules(
        project_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[ScheduleResponse]:
        _get_authorized_project(db, project_id, user, require_write=False)
        rows = db.scalars(
            select(ScanScheduleModel)
            .where(ScanScheduleModel.project_id == project_id)
            .order_by(ScanScheduleModel.created_at.desc())
        ).all()
        return [
            ScheduleResponse(
                id=s.id,
                project_id=s.project_id,
                cron_expression=s.cron_expression,
                mode=s.mode,
                all_phases=s.all_phases,
                enabled=s.enabled,
                last_run_at=s.last_run_at,
                next_run_at=s.next_run_at,
                created_at=s.created_at,
            )
            for s in rows
        ]

    @app.delete("/api/v1/projects/{project_id}/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_schedule(
        project_id: str,
        schedule_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> Response:
        _get_authorized_project(db, project_id, user, require_write=True)
        sched = db.get(ScanScheduleModel, schedule_id)
        if sched is None or sched.project_id != project_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found.")
        db.delete(sched)
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.post("/api/v1/schedules/run-due")
    def trigger_due_schedules(
        user: UserModel = Depends(require_roles("admin", "member")),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        stmt = select(ProjectModel.id)
        if user.role != "admin":
            stmt = stmt.where(ProjectModel.owner_id == user.id)
        allowed_ids = set(db.scalars(stmt).all())
        scan_ids = execute_due_schedules(
            cfg.database_url,
            str(cfg.artifact_dir),
            allowed_project_ids=allowed_ids,
        )
        return {"triggered_count": len(scan_ids), "scan_ids": scan_ids}

    @app.post(
        "/api/v1/projects/{project_id}/notifications",
        response_model=NotificationChannelResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_notification_channel(
        project_id: str,
        req: NotificationChannelCreateRequest,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> NotificationChannelResponse:
        project = _get_authorized_project(db, project_id, user, require_write=True)
        ch = NotificationChannelModel(
            id=f"NTF-{uuid.uuid4().hex[:10].upper()}",
            project_id=project.id,
            channel_type=req.channel_type,
            target=req.target.strip(),
            trigger=req.trigger,
            enabled=req.enabled,
        )
        db.add(ch)
        db.commit()
        db.refresh(ch)
        return NotificationChannelResponse(
            id=ch.id,
            project_id=ch.project_id,
            channel_type=ch.channel_type,
            target=ch.target,
            trigger=ch.trigger,
            enabled=ch.enabled,
            created_at=ch.created_at,
        )

    @app.get(
        "/api/v1/projects/{project_id}/notifications",
        response_model=list[NotificationChannelResponse],
    )
    def list_notification_channels(
        project_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> list[NotificationChannelResponse]:
        _get_authorized_project(db, project_id, user, require_write=False)
        rows = db.scalars(
            select(NotificationChannelModel)
            .where(NotificationChannelModel.project_id == project_id)
            .order_by(NotificationChannelModel.created_at.desc())
        ).all()
        return [
            NotificationChannelResponse(
                id=c.id,
                project_id=c.project_id,
                channel_type=c.channel_type,
                target=c.target,
                trigger=c.trigger,
                enabled=c.enabled,
                created_at=c.created_at,
            )
            for c in rows
        ]

    @app.delete(
        "/api/v1/projects/{project_id}/notifications/{channel_id}",
        status_code=status.HTTP_204_NO_CONTENT,
    )
    def delete_notification_channel(
        project_id: str,
        channel_id: str,
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> Response:
        _get_authorized_project(db, project_id, user, require_write=True)
        ch = db.get(NotificationChannelModel, channel_id)
        if ch is None or ch.project_id != project_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification channel not found.")
        db.delete(ch)
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/api/v1/fleet/overview", response_model=FleetOverviewResponse)
    def fleet_overview(
        user: UserModel = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> FleetOverviewResponse:
        """Multi-project fleet readiness matrix across all projects authorized for the current user."""
        stmt = select(ProjectModel).order_by(ProjectModel.created_at.desc())
        if user.role != "admin":
            stmt = stmt.where(ProjectModel.owner_id == user.id)
        projects = db.scalars(stmt).all()

        verdict_counts: Counter[str] = Counter()
        layer_failures: Counter[str] = Counter()
        total_findings = total_crit = total_high = scanned = 0
        proj_responses: list[ProjectResponse] = []

        for proj in projects:
            resp = _project_to_response(db, proj)
            proj_responses.append(resp)
            if resp.latest_scan_id:
                latest_scan = db.get(ScanModel, resp.latest_scan_id)
                if latest_scan and latest_scan.status == "completed":
                    scanned += 1
                    if latest_scan.verdict:
                        verdict_counts[latest_scan.verdict] += 1
                    total_findings += latest_scan.findings_total
                    total_crit += latest_scan.critical_count
                    total_high += latest_scan.high_count
                    failed_lr = db.scalars(
                        select(LayerResultModel.layer).where(
                            LayerResultModel.scan_id == latest_scan.id,
                            LayerResultModel.status == "FAIL",
                        )
                    ).all()
                    for layer_name in failed_lr:
                        layer_failures[layer_name] += 1

        return FleetOverviewResponse(
            total_projects=len(projects),
            scanned_projects=scanned,
            unscanned_projects=len(projects) - scanned,
            verdict_counts=dict(verdict_counts),
            total_findings=total_findings,
            total_critical=total_crit,
            total_high=total_high,
            layer_failure_heatmap=dict(layer_failures.most_common()),
            projects=proj_responses,
        )

    return app
