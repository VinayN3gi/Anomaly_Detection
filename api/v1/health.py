"""Liveness, Readiness & Component Health Endpoints (Phase 9)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import text

import config
from database.db import get_db

health_router = APIRouter(prefix="/health", tags=["Health & Readiness"])


@health_router.get("/live", summary="Liveness probe confirming API process is running")
async def liveness_probe() -> dict[str, Any]:
    return {
        "status": "alive",
        "service": config.PROJECT_NAME,
        "version": config.PROJECT_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@health_router.get(
    "/ready",
    summary="Readiness probe verifying database and core initialization",
)
async def readiness_probe() -> dict[str, Any]:
    try:
        if config.DATABASE_URL.startswith(("postgresql://", "postgresql+asyncpg://")):
            from database.connection import create_async_db_engine

            engine = create_async_db_engine(config.DATABASE_URL)
            try:
                async with engine.connect() as conn:
                    await conn.execute(text("SELECT 1"))
            finally:
                await engine.dispose()
        else:
            from api.app import service

            with get_db(service.db_path) as conn:
                conn.execute("SELECT 1;")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database readiness check failed.",
        ) from exc

    return {
        "status": "ready",
        "database": "connected",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@health_router.get(
    "/components",
    summary="Detailed status of required and optional platform subsystems",
)
async def component_health() -> dict[str, Any]:
    """Report accurate health of required & optional components without exposing secrets."""
    from api.app import (
        anomaly_engine,
        feature_scheduler,
        scheduler,
        service,
    )

    components: dict[str, dict[str, Any]] = {}

    # 1. Required: Database
    try:
        if config.DATABASE_URL.startswith(("postgresql://", "postgresql+asyncpg://")):
            from database.connection import create_async_db_engine

            engine = create_async_db_engine(config.DATABASE_URL)
            try:
                async with engine.connect() as conn:
                    await conn.execute(text("SELECT 1"))
            finally:
                await engine.dispose()
        else:
            with get_db(service.db_path) as conn:
                conn.execute("SELECT 1;")
        components["database"] = {"status": "healthy", "required": True}
    except Exception:
        components["database"] = {"status": "unhealthy", "required": True}

    # 2. Optional: TimescaleDB
    ts_status = "unavailable"
    if config.DATABASE_URL.startswith(("postgresql://", "postgresql+asyncpg://")):
        ts_status = (
            "healthy"
            if components["database"]["status"] == "healthy"
            else "unavailable"
        )
    components["timescaledb"] = {
        "status": ts_status,
        "required": False,
        "dialect": (
            "postgresql" if config.DATABASE_URL.startswith("postgresql") else "sqlite"
        ),
    }

    # 3. Scheduler
    components["scheduler"] = {
        "status": "running" if scheduler.scheduler.running else "stopped",
        "required": False,
    }

    # 4. ML Models (check if active model exists on disk)
    model_files = (
        list(config.ANOMALY_MODEL_DIR.glob("*.joblib"))
        if config.ANOMALY_MODEL_DIR.exists()
        else []
    )
    components["ml_models"] = {
        "status": "ready" if model_files else "untrained",
        "required": False,
        "artifact_count": len(model_files),
    }

    # 5. MLflow Connectivity (only report healthy if verified!)
    mlflow_status = "unverified"
    try:
        from evaluation.mlflow_tracker import MLflowTracker

        exps = MLflowTracker().list_experiments()
        mlflow_status = "healthy" if exps.get("available") else "unavailable"
    except Exception:
        mlflow_status = "unavailable"
    components["mlflow"] = {"status": mlflow_status, "required": False}

    # 6. Notification subsystem (do not claim external channels healthy unless configured)
    notification_status = (
        "configured"
        if (
            config.NOTIFICATIONS_IN_APP_ENABLED
            or config.NOTIFICATIONS_EMAIL_ENABLED
            or config.NOTIFICATIONS_SLACK_ENABLED
        )
        else "disabled"
    )
    components["notifications"] = {
        "status": notification_status,
        "required": False,
        "in_app_enabled": config.NOTIFICATIONS_IN_APP_ENABLED,
        "email_configured": bool(
            config.NOTIFICATIONS_EMAIL_ENABLED and config.SMTP_HOST
        ),
        "slack_configured": bool(
            config.NOTIFICATIONS_SLACK_ENABLED
            and config.SLACK_WEBHOOK_URL.startswith("https://")
        ),
    }

    # 7. Feature processing subsystem
    components["feature_processing"] = {
        "status": "healthy" if feature_scheduler is not None else "unavailable",
        "required": False,
        "scheduler_enabled": config.FEATURE_SCHEDULER_ENABLED,
    }
    components["anomaly_detection"] = {
        "status": "healthy" if anomaly_engine is not None else "unavailable",
        "required": False,
        "scheduler_enabled": config.ANOMALY_DETECTION_SCHEDULER_ENABLED,
    }

    overall = "healthy" if components["database"]["status"] == "healthy" else "degraded"
    return {
        "status": overall,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "components": components,
    }
