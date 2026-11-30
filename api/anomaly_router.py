"""FastAPI Routers for Phase 6 Anomaly Detection and ML Model Management."""

from __future__ import annotations

from datetime import datetime
import logging
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from anomaly_detection.anomaly_repository import AnomalyRepository
from anomaly_detection.anomaly_schemas import (
    AnomalyDetectionResponse,
    AnomalyDetectRequest,
    AnomalyDetectRunResponse,
    AnomalyStatisticsResponse,
    IsolationForestTrainRequest,
    ModelMetadataResponse,
    ModelStatusResponse,
)
from anomaly_detection.detection_engine import AnomalyDetectionEngine
from anomaly_detection.model_manager import (
    InsufficientTrainingDataError,
    ModelManager,
)
from database.repository import WebsiteNotFoundError
from api.dependencies import (
    get_auth_repository,
    get_current_principal,
    require_roles,
    verify_website_access,
)
from api.auth_repository import AuthRepository
from api.auth_security import AuthPrincipal

logger = logging.getLogger("aiops.api.anomalies")

anomaly_router = APIRouter(
    prefix="/api/anomalies",
    tags=["Anomaly Detection"],
    dependencies=[Depends(get_current_principal)],
)
model_router = APIRouter(
    prefix="/api/models",
    tags=["ML Models"],
    dependencies=[Depends(get_current_principal)],
)

_anomaly_repository: AnomalyRepository | None = None
_model_manager: ModelManager | None = None
_detection_engine: AnomalyDetectionEngine | None = None


def set_anomaly_components(
    repository: AnomalyRepository,
    model_manager: ModelManager | None = None,
    engine: AnomalyDetectionEngine | None = None,
) -> None:
    """Bind shared repository, model manager, and detection engine (used by app & tests)."""
    global _anomaly_repository, _model_manager, _detection_engine
    _anomaly_repository = repository
    _model_manager = model_manager or ModelManager(repository=repository)
    _detection_engine = engine or AnomalyDetectionEngine(
        repository=repository, model_manager=_model_manager
    )


def get_anomaly_repository() -> AnomalyRepository:
    if _anomaly_repository is None:
        set_anomaly_components(AnomalyRepository())
    return _anomaly_repository  # type: ignore[return-value]


def get_model_manager() -> ModelManager:
    if _model_manager is None:
        set_anomaly_components(get_anomaly_repository())
    return _model_manager  # type: ignore[return-value]


def get_detection_engine() -> AnomalyDetectionEngine:
    if _detection_engine is None:
        set_anomaly_components(get_anomaly_repository())
    return _detection_engine  # type: ignore[return-value]


_require_anomaly_admin = require_roles("ADMIN", strict=True)


# ---------------------------------------------------------------------------
# Anomaly Detection Endpoints (/api/anomalies)
# ---------------------------------------------------------------------------


@anomaly_router.post(
    "/detect",
    response_model=AnomalyDetectRunResponse,
    summary="Execute anomaly detection over Phase 5 feature windows",
    dependencies=[Depends(_require_anomaly_admin)],
)
async def run_anomaly_detection(
    payload: AnomalyDetectRequest,
    engine: AnomalyDetectionEngine = Depends(get_detection_engine),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Run multi-detector anomaly evaluation for one or all active websites."""
    if payload.strategy is not None and payload.strategy not in (
        "individual",
        "any",
        "n_of_m",
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="strategy must be 'individual', 'any', or 'n_of_m'.",
        )

    if payload.website_id is not None:
        await verify_website_access(payload.website_id, principal, auth_repo)
        try:
            res = await engine.detect_website(
                website_id=payload.website_id,
                window_duration=payload.window_duration,
                start_time=payload.start_time,
                end_time=payload.end_time,
                strategy=payload.strategy,
                include_seasonal_and_changepoint=payload.include_seasonal_and_changepoint,
                persist=True,
            )
        except WebsiteNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc
        except Exception as exc:
            logger.exception(
                "Anomaly detection failed for website %d", payload.website_id
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Anomaly detection execution failed.",
            ) from exc

        return AnomalyDetectRunResponse(
            websites_evaluated=1,
            windows_evaluated=res["windows_evaluated"],
            anomalies_flagged=res["anomalies_flagged"],
            records_saved=res["records_saved"],
            records_skipped=res["records_skipped"],
            duration_ms=res["duration_ms"],
            results=[res],
        )

    try:
        summary = await engine.detect_all_active_websites(
            window_duration=payload.window_duration,
            start_time=payload.start_time,
            end_time=payload.end_time,
            strategy=payload.strategy,
            include_seasonal_and_changepoint=payload.include_seasonal_and_changepoint,
        )
        return AnomalyDetectRunResponse(**summary)
    except Exception as exc:
        logger.exception("Anomaly detection across active websites failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Anomaly detection execution failed.",
        ) from exc


@anomaly_router.get(
    "/statistics",
    response_model=AnomalyStatisticsResponse,
    summary="Aggregate anomaly detection statistics",
)
async def get_anomaly_statistics(
    repo: AnomalyRepository = Depends(get_anomaly_repository),
) -> Any:
    """Return total detections, anomalies, severity breakdown, and method counts."""
    stats = await repo.get_statistics()
    return AnomalyStatisticsResponse(**stats)


@anomaly_router.get(
    "/latest",
    response_model=list[AnomalyDetectionResponse],
    summary="Latest flagged anomalies across all websites",
)
async def get_latest_anomalies(
    only_anomalies: bool = Query(default=True),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: AnomalyRepository = Depends(get_anomaly_repository),
) -> Any:
    """Return most recent anomaly detection records across all websites."""
    return await repo.get_latest_anomalies(
        limit=limit, offset=offset, only_anomalies=only_anomalies
    )


@anomaly_router.get(
    "",
    response_model=list[AnomalyDetectionResponse],
    summary="Query anomaly detection records",
)
async def list_anomalies(
    website_id: int | None = Query(default=None),
    only_anomalies: bool | None = Query(default=None),
    severity: str | None = Query(default=None),
    detection_method: str | None = Query(default=None),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: AnomalyRepository = Depends(get_anomaly_repository),
) -> Any:
    """Filter anomaly detection records by website, severity, method, or time range."""
    return await repo.get_anomalies(
        website_id=website_id,
        only_anomalies=only_anomalies,
        severity=severity,
        detection_method=detection_method,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset,
    )


@anomaly_router.get(
    "/website/{website_id}",
    response_model=list[AnomalyDetectionResponse],
    summary="Latest anomaly detections for a website",
)
async def get_website_anomalies(
    website_id: int,
    only_anomalies: bool | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
    repo: AnomalyRepository = Depends(get_anomaly_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Return latest anomaly detections for a specific website."""
    try:
        await verify_website_access(website_id, principal, auth_repo)
        return await repo.get_website_latest_anomalies(
            website_id=website_id, limit=limit, only_anomalies=only_anomalies
        )
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc


@anomaly_router.get(
    "/website/{website_id}/history",
    response_model=list[AnomalyDetectionResponse],
    summary="Paginated chronological anomaly history for a website",
)
async def get_website_anomaly_history(
    website_id: int,
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    detection_method: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    repo: AnomalyRepository = Depends(get_anomaly_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Return paginated historical anomaly records for a website."""
    try:
        await verify_website_access(website_id, principal, auth_repo)
        return await repo.get_anomalies_history(
            website_id=website_id,
            start_time=start_time,
            end_time=end_time,
            detection_method=detection_method,
            limit=limit,
            offset=offset,
        )
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc


# ---------------------------------------------------------------------------
# ML Model Management Endpoints (/api/models)
# ---------------------------------------------------------------------------


@model_router.post(
    "/isolation-forest/train",
    response_model=ModelMetadataResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Train and version an Isolation Forest model on Phase 5 features",
    dependencies=[Depends(_require_anomaly_admin)],
)
async def train_isolation_forest_model(
    payload: IsolationForestTrainRequest,
    manager: ModelManager = Depends(get_model_manager),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Train Isolation Forest chronologically without ground-truth label inputs."""
    try:
        if payload.website_id is not None:
            await verify_website_access(payload.website_id, principal, auth_repo)
        return await manager.train_and_register(
            website_id=payload.website_id,
            window_duration=payload.window_duration,
            start_time=payload.start_time,
            end_time=payload.end_time,
            contamination=payload.contamination,
            random_state=payload.random_state,
            feature_columns=payload.feature_columns,
            train_ratio=payload.train_ratio,
        )
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    except (InsufficientTrainingDataError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    except Exception as exc:
        logger.exception("Isolation Forest model training failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Model training failed.",
        ) from exc


@model_router.get(
    "",
    response_model=list[ModelMetadataResponse],
    summary="List registered anomaly detection models",
)
async def list_registered_models(
    website_id: int | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    repo: AnomalyRepository = Depends(get_anomaly_repository),
) -> Any:
    """List trained ML anomaly models and their metadata."""
    return await repo.list_models(website_id=website_id, limit=limit)


@model_router.get(
    "/{model_id}",
    response_model=ModelMetadataResponse,
    summary="Get metadata for a specific ML model",
)
async def get_model_metadata(
    model_id: str,
    repo: AnomalyRepository = Depends(get_anomaly_repository),
) -> Any:
    """Retrieve metadata for a trained model by model_id."""
    row = await repo.get_model_by_id(model_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Model '{model_id}' not found.",
        )
    return row


@model_router.get(
    "/{model_id}/status",
    response_model=ModelStatusResponse,
    summary="Check readiness and artifact availability for a trained model",
)
async def get_model_status(
    model_id: str,
    repo: AnomalyRepository = Depends(get_anomaly_repository),
) -> Any:
    """Return status, active flag, and disk artifact availability for a model."""
    row = await repo.get_model_by_id(model_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Model '{model_id}' not found.",
        )
    return ModelStatusResponse(
        model_id=row.model_id,
        model_type=row.model_type,
        model_version=row.model_version,
        status=row.status,
        is_active=bool(row.is_active),
        artifact_exists=Path(row.artifact_path).exists(),
        training_sample_count=row.training_sample_count,
        trained_at=row.trained_at,
    )
