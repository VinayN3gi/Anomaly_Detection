"""FastAPI REST API for Universal Website Monitoring Platform.

Provides endpoints for registering websites, querying telemetry metrics,
retrieving uptime statistics, and triggering on-demand performance probes.

Phase 9: Hardened with JWT authentication, RBAC, rate limiting, versioned API,
centralized middleware, error envelopes, and health endpoints.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware

import config
from api.alerting_router import (
    alerting_router,
    alerts_router,
    incidents_router,
    notifications_router,
    rules_router,
    set_alerting_components,
)
from api.anomaly_router import (
    anomaly_router,
    model_router,
    set_anomaly_components,
)
from api.auth_repository import AuthRepository
from api.chaos_router import router as chaos_router, set_chaos_engine
from api.evaluation_router import (
    evaluation_router,
    mlflow_router,
    set_evaluation_components,
)
from api.exceptions import register_exception_handlers
from api.feature_router import router as feature_router, set_feature_repository
from api.middleware import (
    SecurityAndObservabilityMiddleware,
    install_request_id_log_filter,
)
from api.rate_limit import rate_limiter
from api.auth_security import AuthPrincipal
from api.dependencies import (
    get_auth_repository,
    get_current_principal,
    rate_limit_dependency,
    require_roles,
    set_auth_repository,
    verify_website_access,
)
from api.v1.router import v1_router
from alerting.alert_repository import AlertRepository
from alerting.alert_service import AlertProcessingPipeline
from anomaly_detection.anomaly_repository import AnomalyRepository
from anomaly_detection.detection_engine import AnomalyDetectionEngine
from anomaly_detection.model_manager import ModelManager
from chaos.engine import ChaosEngine
from chaos.scheduler import ChaosScheduler
from config.logging_config import get_logger, setup_logging
from database.chaos_repository import ChaosRepository
from database.db import init_db
from database.feature_repository import FeatureRepository
from evaluation.evaluation_repository import EvaluationRepository
from models.schemas import (
    CheckResultResponse,
    WebsiteCreate,
    WebsiteResponse,
    WebsiteStatsResponse,
    WebsiteUpdate,
)
from monitoring.security import SecurityValidationError
from scheduler.alerting_scheduler import AlertingScheduler
from scheduler.anomaly_scheduler import AnomalyDetectionScheduler
from scheduler.feature_scheduler import FeatureProcessingScheduler
from scheduler.monitor_scheduler import MonitoringScheduler
from services.website_service import (
    WebsiteAlreadyExistsError,
    WebsiteNotFoundError,
    WebsiteService,
)

# Initialize structured logging and request-ID filter
setup_logging(default_level=config.LOG_LEVEL, log_format=config.LOG_FORMAT)
logger = get_logger("aiops.api")
install_request_id_log_filter()

# Shared global service and scheduler instances
service = WebsiteService()
scheduler = MonitoringScheduler()
chaos_engine = ChaosEngine(repository=ChaosRepository())
chaos_scheduler = ChaosScheduler(
    engine=chaos_engine,
    apscheduler_instance=scheduler.scheduler,
)
set_chaos_engine(chaos_engine)

# Phase 5: shared feature repository and optional background scheduler
_feature_repo = FeatureRepository()
set_feature_repository(_feature_repo)
feature_scheduler = FeatureProcessingScheduler(
    apscheduler_instance=scheduler.scheduler,
)

# Phase 6: shared anomaly repository, model manager, detection engine, and scheduler
_anomaly_repo = AnomalyRepository()
_anomaly_model_manager = ModelManager(repository=_anomaly_repo)
anomaly_engine = AnomalyDetectionEngine(
    repository=_anomaly_repo, model_manager=_anomaly_model_manager
)
set_anomaly_components(_anomaly_repo, _anomaly_model_manager, anomaly_engine)
anomaly_scheduler = AnomalyDetectionScheduler(
    engine=anomaly_engine,
    apscheduler_instance=scheduler.scheduler,
)

# Phase 7: shared evaluation repository and runner
_eval_repo = EvaluationRepository()
set_evaluation_components(_eval_repo)

# Phase 8: shared alerting repository, pipeline, and scheduler
_alert_repo = AlertRepository()
alert_pipeline = AlertProcessingPipeline(repository=_alert_repo)
set_alerting_components(_alert_repo, pipeline=alert_pipeline)
alerting_scheduler = AlertingScheduler(
    pipeline=alert_pipeline,
    apscheduler_instance=scheduler.scheduler,
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifecycle management for database and background schedulers."""
    config.validate_runtime_configuration()
    rate_limiter.reset()
    logger.info("Initializing %s v%s...", config.PROJECT_NAME, config.PROJECT_VERSION)
    if service.db_path is not None or not config.DATABASE_URL.startswith(
        ("postgresql://", "postgresql+psycopg://")
    ):
        init_db(db_path=service.db_path)
    config.ensure_directories_exist()

    # Point chaos, feature, and anomaly repositories to isolated test DB if overridden
    if service.db_path is not None:
        chaos_engine.repository = ChaosRepository(db_url_or_path=service.db_path)
        active_feature_repo = FeatureRepository(db_url_or_path=service.db_path)
        active_anomaly_repo = AnomalyRepository(db_url_or_path=service.db_path)
        active_eval_repo = EvaluationRepository(db_url_or_path=service.db_path)
        active_alert_repo = AlertRepository(db_url_or_path=service.db_path)
        active_auth_repo = AuthRepository(db_url_or_path=service.db_path)
    else:
        chaos_engine.repository = ChaosRepository()
        active_feature_repo = FeatureRepository()
        active_anomaly_repo = AnomalyRepository()
        active_eval_repo = EvaluationRepository()
        active_alert_repo = AlertRepository()
        active_auth_repo = AuthRepository()

    set_auth_repository(active_auth_repo)

    set_feature_repository(active_feature_repo)
    feature_scheduler.pipeline.repository = active_feature_repo

    active_model_mgr = ModelManager(repository=active_anomaly_repo)
    anomaly_engine.repository = active_anomaly_repo
    anomaly_engine.model_manager = active_model_mgr
    set_anomaly_components(active_anomaly_repo, active_model_mgr, anomaly_engine)
    set_evaluation_components(active_eval_repo)

    active_alert_pipeline = AlertProcessingPipeline(repository=active_alert_repo)
    alerting_scheduler.pipeline = active_alert_pipeline
    set_alerting_components(active_alert_repo, pipeline=active_alert_pipeline)

    scheduler.start()
    if config.CHAOS_ENABLED:
        await chaos_scheduler.startup()
    if config.FEATURE_SCHEDULER_ENABLED:
        feature_scheduler.start()
    if config.ANOMALY_DETECTION_SCHEDULER_ENABLED:
        anomaly_scheduler.start()
    if config.ALERTING_SCHEDULER_ENABLED:
        alerting_scheduler.start()
    logger.info("Background monitoring and chaos schedulers started successfully.")
    yield
    logger.info("Shutting down background schedulers...")
    await chaos_scheduler.shutdown()
    await feature_scheduler.stop()
    await anomaly_scheduler.stop()
    await alerting_scheduler.stop()
    if chaos_engine.repository.engine is not None:
        await chaos_engine.repository.engine.dispose()
    if feature_scheduler.pipeline.repository.engine is not None:
        await feature_scheduler.pipeline.repository.engine.dispose()
    if anomaly_engine.repository.engine is not None:
        await anomaly_engine.repository.engine.dispose()
    if active_eval_repo.engine is not None:
        await active_eval_repo.engine.dispose()
    if active_alert_repo.engine is not None:
        await active_alert_repo.engine.dispose()
    if active_auth_repo.engine is not None:
        await active_auth_repo.engine.dispose()
    await scheduler.stop()
    scheduler.repository.engine.dispose()
    service.close()
    logger.info("Platform shutdown complete.")


app = FastAPI(
    title=config.PROJECT_NAME,
    version=config.PROJECT_VERSION,
    description=(
        "AIOps Website Monitoring & Anomaly Detection Platform: "
        "Monitors uptime, TTFB, DNS, SSL; detects anomalies via ML; "
        "alerts and manages incidents intelligently. "
        "Secured with JWT authentication and role-based access control."
    ),
    openapi_tags=[
        {
            "name": "Authentication",
            "description": "JWT auth: register, login, refresh, logout",
        },
        {
            "name": "User Management",
            "description": "Admin-only user CRUD and role assignment",
        },
        {
            "name": "Health & Readiness",
            "description": "Liveness, readiness, and component health",
        },
        {"name": "Websites", "description": "Website registry and configuration"},
        {"name": "Monitoring", "description": "On-demand probes and metric history"},
        {
            "name": "Feature Engineering",
            "description": "Phase 5 feature extraction pipeline",
        },
        {
            "name": "Anomaly Detection",
            "description": "Phase 6 ML anomaly detection (IF, Z-score, EWMA, STL, CUSUM)",
        },
        {"name": "ML Models", "description": "Phase 6 model training and management"},
        {
            "name": "Model Evaluation",
            "description": "Phase 7 detector evaluation and comparison",
        },
        {
            "name": "MLflow Tracking",
            "description": "Phase 7 experiment and run tracking",
        },
        {
            "name": "Alert Rules",
            "description": "Phase 8 configurable alert rule engine",
        },
        {"name": "Alerts", "description": "Phase 8 confirmed alert management"},
        {"name": "Incidents", "description": "Phase 8 incident lifecycle management"},
        {
            "name": "Notifications",
            "description": "Phase 8 notification channels and delivery",
        },
        {"name": "Alerting Engine", "description": "Phase 8 alerting pipeline control"},
        {
            "name": "Chaos Engineering",
            "description": "Phase 4 controlled fault injection",
        },
        {"name": "Health", "description": "Legacy health check"},
    ],
    lifespan=lifespan,
)

# Phase 9: Centralized exception handlers (register before middleware)
register_exception_handlers(app)

# Phase 9: Security & Observability middleware (must be added BEFORE CORSMiddleware
# so request-IDs and body-size enforcement run on every request including CORS preflight)
app.add_middleware(SecurityAndObservabilityMiddleware)

# CORS middleware — origins restricted by config (defaults to ["*"] for backward compat)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Phase 9: Versioned /api/v1 router (auth, health, plus v1 aliases for Phases 4–8)
app.include_router(v1_router)

# Legacy Phase 4–8 routers kept at their original /api/* paths for backward compatibility
# Register Chaos Engineering Router (Phase 4)
app.include_router(chaos_router)

# Register Feature Engineering Router (Phase 5)
app.include_router(feature_router)

# Register Anomaly Detection & ML Model Routers (Phase 6)
app.include_router(anomaly_router)
app.include_router(model_router)

# Register Model Evaluation & MLflow Tracking Routers (Phase 7)
app.include_router(evaluation_router)
app.include_router(mlflow_router)

# Register Smart Alerting, Incident Management & Notification Routers (Phase 8)
app.include_router(rules_router)
app.include_router(alerts_router)
app.include_router(incidents_router)
app.include_router(notifications_router)
app.include_router(alerting_router)


@app.get("/health", tags=["Health"])
async def health_check() -> dict[str, str]:
    """Health check endpoint to verify API and monitoring operational status."""
    return {
        "status": "healthy",
        "service": config.PROJECT_NAME,
        "version": config.PROJECT_VERSION,
    }


@app.post(
    "/api/v1/websites",
    response_model=WebsiteResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Websites"],
    dependencies=[
        Depends(require_roles("ADMIN", "USER")),
        Depends(rate_limit_dependency("website_register", "RATE_LIMIT_WRITE_PER_MIN")),
    ],
)
async def register_website(
    payload: WebsiteCreate,
    principal: AuthPrincipal = Depends(require_roles("ADMIN", "USER")),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Register a new website for continuous monitoring with anti-SSRF verification."""
    try:
        logger.info("Registering website URL: %s", payload.url)
        created = await service.register_website(
            url=payload.url,
            name=payload.name,
            check_interval=payload.check_interval,
            perform_initial_check=True,
        )
        if principal.user_id is not None and created.get("id") is not None:
            await auth_repo.set_website_owner(int(created["id"]), principal.user_id)
        logger.info("Successfully registered website ID: %s", created.get("id"))
        return created
    except SecurityValidationError as exc:
        logger.warning("SSRF / security validation failed for %s: %s", payload.url, exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Security Validation Error: {exc}",
        ) from exc
    except WebsiteAlreadyExistsError as exc:
        logger.warning("Website already exists: %s", payload.url)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc


@app.get(
    "/api/v1/websites",
    response_model=list[WebsiteResponse],
    tags=["Websites"],
)
async def list_websites(
    active_only: bool = Query(False, description="Filter for active websites only"),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Retrieve all registered websites with their latest status and stats."""
    websites = service.list_websites(active_only=active_only)
    if principal.role.upper() == "ADMIN" or principal.user_id is None:
        return websites
    owned_ids = set(await auth_repo.list_owned_website_ids(principal.user_id))
    return [site for site in websites if site.get("id") in owned_ids]


@app.get(
    "/api/v1/websites/{website_id}",
    response_model=WebsiteResponse,
    tags=["Websites"],
)
async def get_website(
    website_id: int,
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Retrieve detailed metadata, latest check, and performance stats for a website."""
    try:
        await verify_website_access(website_id, principal, auth_repo)
        return service.get_website(website_id)
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@app.patch(
    "/api/v1/websites/{website_id}",
    response_model=WebsiteResponse,
    tags=["Websites"],
    dependencies=[
        Depends(rate_limit_dependency("website_write", "RATE_LIMIT_WRITE_PER_MIN"))
    ],
)
async def update_website(
    website_id: int,
    payload: WebsiteUpdate,
    principal: AuthPrincipal = Depends(require_roles("ADMIN", "USER")),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Update website name, monitoring check interval, or active status."""
    try:
        await verify_website_access(website_id, principal, auth_repo)
        return service.update_website(
            website_id=website_id,
            name=payload.name,
            check_interval=payload.check_interval,
            is_active=payload.is_active,
        )
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@app.delete(
    "/api/v1/websites/{website_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["Websites"],
    dependencies=[
        Depends(rate_limit_dependency("website_write", "RATE_LIMIT_WRITE_PER_MIN"))
    ],
)
async def delete_website(
    website_id: int,
    principal: AuthPrincipal = Depends(require_roles("ADMIN", "USER")),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> None:
    """Permanently delete a website and all associated historical metric records."""
    try:
        await verify_website_access(website_id, principal, auth_repo)
        service.delete_website(website_id)
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@app.post(
    "/api/v1/websites/{website_id}/check",
    response_model=CheckResultResponse,
    tags=["Monitoring"],
    dependencies=[
        Depends(rate_limit_dependency("website_check", "RATE_LIMIT_WRITE_PER_MIN"))
    ],
)
async def trigger_manual_check(
    website_id: int,
    principal: AuthPrincipal = Depends(require_roles("ADMIN", "USER")),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Execute an immediate, on-demand health and performance probe."""
    try:
        await verify_website_access(website_id, principal, auth_repo)
        logger.info("Executing on-demand probe for website ID: %s", website_id)
        result = await service.trigger_check(website_id)
        return result.to_dict()
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@app.get(
    "/api/v1/websites/{website_id}/metrics",
    response_model=list[CheckResultResponse],
    tags=["Monitoring"],
)
async def get_website_metrics(
    website_id: int,
    limit: int = Query(50, ge=1, le=500, description="Maximum check records to return"),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Retrieve historical check records and telemetry metrics for a website."""
    # Ensure website exists
    try:
        await verify_website_access(website_id, principal, auth_repo)
        service.get_website(website_id)
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    return service.get_metrics_history(website_id, limit=limit)


@app.get(
    "/api/v1/websites/{website_id}/stats",
    response_model=WebsiteStatsResponse,
    tags=["Monitoring"],
)
async def get_website_statistics(
    website_id: int,
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Calculate aggregate uptime percentage, average response time, TTFB, and DNS."""
    try:
        await verify_website_access(website_id, principal, auth_repo)
        site = service.get_website(website_id)
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    stats = service.get_aggregate_stats(website_id)
    stats["website_id"] = website_id
    stats["url"] = site["url"]
    return stats
