"""Central Versioned API v1 Router (Phase 9)."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.routing import APIRoute

from api.alerting_router import (
    alerting_router,
    alerts_router,
    incidents_router,
    notifications_router,
    rules_router,
)
from api.anomaly_router import anomaly_router, model_router
from api.chaos_router import router as chaos_router
from api.evaluation_router import evaluation_router, mlflow_router
from api.feature_router import router as feature_router
from api.v1.auth import auth_router, users_router
from api.v1.health import health_router

v1_router = APIRouter(prefix="/api/v1")

# Phase 9 Native v1 Modules
v1_router.include_router(auth_router)
v1_router.include_router(users_router)
v1_router.include_router(health_router)

# Versioned /api/v1 aliases for Phases 4–8 modules
for sub_router in (
    chaos_router,
    feature_router,
    anomaly_router,
    model_router,
    evaluation_router,
    mlflow_router,
    rules_router,
    alerts_router,
    incidents_router,
    notifications_router,
    alerting_router,
):
    for route in sub_router.routes:
        if isinstance(route, APIRoute):
            v1_path = route.path.removeprefix("/api")
            v1_router.add_api_route(
                path=v1_path,
                endpoint=route.endpoint,
                methods=list(route.methods or ["GET"]),
                response_model=route.response_model,
                status_code=route.status_code,
                tags=list(route.tags or []),
                summary=route.summary,
                description=route.description,
                dependencies=list(route.dependencies or []),
                include_in_schema=True,
            )
