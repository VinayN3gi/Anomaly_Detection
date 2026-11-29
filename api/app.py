"""FastAPI REST API for Universal Website Monitoring Platform.

Provides endpoints for registering websites, querying telemetry metrics,
retrieving uptime statistics, and triggering on-demand performance probes.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import time
from typing import Any, AsyncGenerator

from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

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
from api.chaos_router import router as chaos_router, set_chaos_engine
from api.evaluation_router import (
    evaluation_router,
    mlflow_router,
    set_evaluation_components,
)
from api.feature_router import router as feature_router, set_feature_repository
from alerting.alert_repository import AlertRepository
from alerting.alert_service import AlertProcessingPipeline
from anomaly_detection.anomaly_repository import AnomalyRepository
from anomaly_detection.detection_engine import AnomalyDetectionEngine
from anomaly_detection.model_manager import ModelManager
from chaos.engine import ChaosEngine
from chaos.scheduler import ChaosScheduler
from config.logging_config import get_logger, setup_logging
from database.chaos_repository import ChaosRepository
from database.db import get_aggregate_stats, init_db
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

# Initialize structured logging
setup_logging(default_level=config.LOG_LEVEL, log_format=config.LOG_FORMAT)
logger = get_logger("aiops.api")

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
    logger.info("Initializing %s v%s...", config.PROJECT_NAME, config.PROJECT_VERSION)
    init_db(db_path=service.db_path)
    config.ensure_directories_exist()

    # Point chaos, feature, and anomaly repositories to isolated test DB if overridden
    if service.db_path is not None:
        chaos_engine.repository = ChaosRepository(db_url_or_path=service.db_path)
        active_feature_repo = FeatureRepository(db_url_or_path=service.db_path)
        active_anomaly_repo = AnomalyRepository(db_url_or_path=service.db_path)
        active_eval_repo = EvaluationRepository(db_url_or_path=service.db_path)
        active_alert_repo = AlertRepository(db_url_or_path=service.db_path)
    else:
        chaos_engine.repository = ChaosRepository()
        active_feature_repo = FeatureRepository()
        active_anomaly_repo = AnomalyRepository()
        active_eval_repo = EvaluationRepository()
        active_alert_repo = AlertRepository()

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
    await scheduler.stop()
    logger.info("Platform shutdown complete.")


app = FastAPI(
    title=config.PROJECT_NAME,
    version=config.PROJECT_VERSION,
    description=(
        "Universal Website Monitoring Platform: Continuously inspects uptime, "
        "TTFB, latency, DNS, and SSL metrics across any hosting provider."
    ),
    lifespan=lifespan,
)

# Enable permissive CORS for frontend/dashboard access
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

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


@app.middleware("http")
async def request_logging_middleware(request: Request, call_next: Any) -> Response:
    """Log incoming HTTP request details, execution duration, and status code."""
    start_time = time.perf_counter()
    method = request.method
    path = request.url.path
    client_ip = request.client.host if request.client else "unknown"

    try:
        response = await call_next(request)
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        logger.info(
            "%s %s %d - %.2fms (client=%s)",
            method,
            path,
            response.status_code,
            duration_ms,
            client_ip,
        )
        return response
    except Exception as exc:
        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        logger.exception(
            "Unhandled exception during %s %s after %.2fms: %s",
            method,
            path,
            duration_ms,
            exc,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error occurred."},
        )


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
)
async def register_website(payload: WebsiteCreate) -> Any:
    """Register a new website for continuous monitoring with anti-SSRF verification."""
    try:
        logger.info("Registering website URL: %s", payload.url)
        created = await service.register_website(
            url=payload.url,
            name=payload.name,
            check_interval=payload.check_interval,
            perform_initial_check=True,
        )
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
    active_only: bool = Query(False, description="Filter for active websites only")
) -> Any:
    """Retrieve all registered websites with their latest status and stats."""
    return service.list_websites(active_only=active_only)


@app.get(
    "/api/v1/websites/{website_id}",
    response_model=WebsiteResponse,
    tags=["Websites"],
)
async def get_website(website_id: int) -> Any:
    """Retrieve detailed metadata, latest check, and performance stats for a website."""
    try:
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
)
async def update_website(website_id: int, payload: WebsiteUpdate) -> Any:
    """Update website name, monitoring check interval, or active status."""
    try:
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
)
async def delete_website(website_id: int) -> None:
    """Permanently delete a website and all associated historical metric records."""
    try:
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
)
async def trigger_manual_check(website_id: int) -> Any:
    """Execute an immediate, on-demand health and performance probe."""
    try:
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
) -> Any:
    """Retrieve historical check records and telemetry metrics for a website."""
    # Ensure website exists
    try:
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
async def get_website_statistics(website_id: int) -> Any:
    """Calculate aggregate uptime percentage, average response time, TTFB, and DNS."""
    try:
        site = service.get_website(website_id)
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    stats = get_aggregate_stats(website_id, db_path=service.db_path)
    stats["website_id"] = website_id
    stats["url"] = site["url"]
    return stats
