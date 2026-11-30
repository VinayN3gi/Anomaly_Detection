"""FastAPI Router for Phase 5 Feature Engineering API endpoints."""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from database.feature_repository import FeatureRepository
from database.repository import WebsiteNotFoundError
from feature_engineering.feature_pipeline import FeaturePipeline
from models.feature_schemas import (
    FeatureProcessRequest,
    FeatureProcessResponse,
    FeatureRecordResponse,
    FeatureStatisticsResponse,
    WebsiteProcessSummary,
)
from api.dependencies import (
    get_auth_repository,
    get_current_principal,
    require_roles,
    verify_website_access,
)
from api.auth_repository import AuthRepository
from api.auth_security import AuthPrincipal

logger = logging.getLogger("aiops.api.features")

router = APIRouter(
    prefix="/api/features",
    tags=["Feature Engineering"],
    dependencies=[Depends(get_current_principal)],
)

# Shared singleton — overridden in tests via set_feature_repository()
_feature_repository: FeatureRepository | None = None


def set_feature_repository(repo: FeatureRepository) -> None:
    """Inject a custom FeatureRepository (used by tests)."""
    global _feature_repository
    _feature_repository = repo


def get_feature_repository() -> FeatureRepository:
    """Return shared FeatureRepository, creating a default instance if needed."""
    global _feature_repository
    if _feature_repository is None:
        _feature_repository = FeatureRepository()
    return _feature_repository


_require_feature_admin = require_roles("ADMIN", "USER", strict=True)


def _orm_to_response(row: Any) -> FeatureRecordResponse:
    """Convert a WebsiteFeature ORM row to a FeatureRecordResponse."""
    data: dict[str, Any] = {}
    for field_name in FeatureRecordResponse.model_fields:
        raw = getattr(row, field_name, None)
        # ground_truth_labels stored as JSON / list
        if field_name == "ground_truth_labels" and isinstance(raw, str):
            import json

            try:
                raw = json.loads(raw)
            except Exception:
                raw = [raw] if raw else []
        data[field_name] = raw
    return FeatureRecordResponse(**data)


# ---------------------------------------------------------------------------
# GET /api/features/statistics
# ---------------------------------------------------------------------------


@router.get(
    "/statistics",
    response_model=FeatureStatisticsResponse,
    summary="Aggregate feature storage statistics",
)
async def get_feature_statistics(
    repo: FeatureRepository = Depends(get_feature_repository),
) -> Any:
    """Return counts of stored feature windows, label distribution, and latest timestamp."""
    stats = await repo.get_statistics()
    return FeatureStatisticsResponse(**stats)


# ---------------------------------------------------------------------------
# GET /api/features/latest
# ---------------------------------------------------------------------------


@router.get(
    "/latest",
    response_model=list[FeatureRecordResponse],
    summary="Latest feature records across all websites",
)
async def get_latest_features(
    window_duration: int | None = Query(
        default=None,
        description="Filter by window duration in seconds (e.g. 60, 300, 900).",
    ),
    limit: int = Query(default=50, ge=1, le=500, description="Max records to return."),
    offset: int = Query(default=0, ge=0, description="Pagination offset."),
    repo: FeatureRepository = Depends(get_feature_repository),
) -> Any:
    """Return the most recent engineered feature records across all monitored websites."""
    rows = await repo.get_latest_features(
        window_duration=window_duration,
        limit=limit,
        offset=offset,
    )
    return [_orm_to_response(r) for r in rows]


# ---------------------------------------------------------------------------
# GET /api/features/website/{website_id}
# ---------------------------------------------------------------------------


@router.get(
    "/website/{website_id}",
    response_model=list[FeatureRecordResponse],
    summary="Latest feature records for one website",
)
async def get_website_features(
    website_id: int,
    window_duration: int | None = Query(
        default=None,
        description="Filter by window duration in seconds.",
    ),
    limit: int = Query(default=10, ge=1, le=200, description="Max records to return."),
    repo: FeatureRepository = Depends(get_feature_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Return the most recent engineered feature windows for a specific website."""
    from database.repository import WebsiteNotFoundError

    try:
        await verify_website_access(website_id, principal, auth_repo)
        rows = await repo.get_website_latest_features(
            website_id=website_id,
            window_duration=window_duration,
            limit=limit,
        )
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return [_orm_to_response(r) for r in rows]


# ---------------------------------------------------------------------------
# GET /api/features/website/{website_id}/history
# ---------------------------------------------------------------------------


@router.get(
    "/website/{website_id}/history",
    response_model=list[FeatureRecordResponse],
    summary="Paginated feature history for one website",
)
async def get_website_feature_history(
    website_id: int,
    window_duration: int | None = Query(
        default=None,
        description="Filter by window duration in seconds.",
    ),
    start_time: datetime | None = Query(
        default=None,
        description="Inclusive UTC start of the history range.",
    ),
    end_time: datetime | None = Query(
        default=None,
        description="Exclusive UTC end of the history range.",
    ),
    limit: int = Query(default=200, ge=1, le=1000, description="Max records per page."),
    offset: int = Query(default=0, ge=0, description="Pagination offset."),
    repo: FeatureRepository = Depends(get_feature_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Return paginated historical feature windows for a specific website."""
    from database.repository import WebsiteNotFoundError

    try:
        await verify_website_access(website_id, principal, auth_repo)
        rows = await repo.get_features_history(
            website_id=website_id,
            window_duration=window_duration,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
            offset=offset,
        )
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return [_orm_to_response(r) for r in rows]


# ---------------------------------------------------------------------------
# POST /api/features/process
# ---------------------------------------------------------------------------


@router.post(
    "/process",
    response_model=FeatureProcessResponse,
    summary="Trigger feature engineering processing",
    dependencies=[Depends(_require_feature_admin)],
)
async def trigger_feature_processing(
    payload: FeatureProcessRequest,
    repo: FeatureRepository = Depends(get_feature_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """
    Run the feature engineering pipeline for one or all active websites.

    Requires `X-Chaos-Token` or `Authorization: Bearer <token>` header.
    """
    if payload.website_id is not None:
        await verify_website_access(payload.website_id, principal, auth_repo)
    elif principal.role.upper() != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators may process features across all websites.",
        )
    pipeline = FeaturePipeline(repository=repo)
    window_durations = (
        tuple(payload.window_durations) if payload.window_durations else None
    )

    if payload.website_id is not None:
        # Single-website mode
        try:
            result = await pipeline.process_website(
                website_id=payload.website_id,
                start_time=payload.start_time,
                end_time=payload.end_time,
                window_durations=window_durations,
                reprocess=payload.reprocess,
            )
        except WebsiteNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except Exception as exc:
            logger.exception(
                "Feature processing failed for website %d", payload.website_id
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Feature processing failed: {exc}",
            ) from exc

        summary = WebsiteProcessSummary(**result)
        return FeatureProcessResponse(
            websites_processed=1,
            websites_failed=0,
            total_windows_computed=result["windows_computed"],
            total_inserted=result["inserted"],
            total_updated=result["updated"],
            total_skipped=result["skipped"],
            duration_ms=result["duration_ms"],
            results=[summary],
            failures=[],
        )
    else:
        # All-websites mode
        all_result = await pipeline.process_all_active_websites(
            start_time=payload.start_time,
            end_time=payload.end_time,
            window_durations=window_durations,
            reprocess=payload.reprocess,
        )
        summaries = [WebsiteProcessSummary(**r) for r in all_result.get("results", [])]
        return FeatureProcessResponse(
            websites_processed=all_result["websites_processed"],
            websites_failed=all_result["websites_failed"],
            total_windows_computed=all_result["total_windows_computed"],
            total_inserted=all_result["total_inserted"],
            total_updated=all_result["total_updated"],
            total_skipped=all_result["total_skipped"],
            duration_ms=all_result["duration_ms"],
            results=summaries,
            failures=all_result.get("failures", []),
        )
