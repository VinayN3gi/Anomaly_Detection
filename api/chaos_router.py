"""FastAPI Router for Chaos Engineering Experiments, Events, and Ground-Truth Labels."""

from __future__ import annotations

from datetime import datetime
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

import config
from chaos.engine import ChaosEngine
from chaos.scenarios import build_predefined_scenario, list_predefined_scenarios
from database.chaos_repository import (
    ChaosEventNotFoundError,
    ChaosRepository,
    ChaosStateError,
    ExperimentNotFoundError,
)
from database.repository import WebsiteNotFoundError
from models.chaos_schemas import (
    ChaosEventResponse,
    ChaosExperimentCreate,
    ChaosExperimentResponse,
    ProbeClassificationResponse,
)
from monitoring.security import SecurityValidationError
from api.dependencies import (
    get_auth_repository,
    get_current_principal,
    get_strict_principal,
    verify_website_access,
)
from api.auth_repository import AuthRepository
from api.auth_security import AuthPrincipal

logger = logging.getLogger("aiops.api.chaos")

router = APIRouter(prefix="/api/chaos", tags=["Chaos Engineering"])

# Bound runtime ChaosEngine (can be injected by api/app.py or tests)
_chaos_engine: ChaosEngine | None = None


def set_chaos_engine(engine: ChaosEngine) -> None:
    """Bind the active ChaosEngine instance used by chaos endpoints."""
    global _chaos_engine
    _chaos_engine = engine


def get_chaos_engine() -> ChaosEngine:
    """Retrieve active ChaosEngine, initializing default instance if needed."""
    global _chaos_engine
    if _chaos_engine is None:
        _chaos_engine = ChaosEngine(repository=ChaosRepository())
    return _chaos_engine


async def require_chaos_admin(
    principal: AuthPrincipal = Depends(get_strict_principal),
) -> None:
    """Authenticate and authorize chaos experiment control requests."""
    if not config.CHAOS_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chaos engineering control is disabled in this environment.",
        )
    if principal.role.upper() != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: ADMIN role required for chaos engineering.",
        )


@router.get(
    "/scenarios",
    dependencies=[Depends(require_chaos_admin)],
    summary="List predefined reusable chaos scenarios",
)
async def get_scenarios() -> list[dict[str, str]]:
    """Return built-in fault injection scenario presets."""
    return list_predefined_scenarios()


@router.post(
    "/experiments",
    response_model=ChaosExperimentResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_chaos_admin)],
    summary="Create a controlled chaos experiment",
)
async def create_experiment(
    payload: ChaosExperimentCreate,
    engine: ChaosEngine = Depends(get_chaos_engine),
    principal: AuthPrincipal = Depends(get_strict_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Create a chaos experiment targeting an allowlisted controlled test service."""
    if payload.website_id is not None:
        await verify_website_access(payload.website_id, principal, auth_repo)
    fault_specs: list[dict[str, Any]]
    exp_name = payload.name
    exp_desc = payload.description
    scenario_name = payload.scenario_name

    if payload.scenario_name and not payload.faults:
        try:
            preset = build_predefined_scenario(
                payload.scenario_name, **payload.scenario_overrides
            )
        except (ValueError, TypeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid scenario configuration: {exc}",
            ) from exc
        exp_name = exp_name or preset["name"]
        exp_desc = exp_desc or preset["description"]
        fault_specs = preset["faults"]
    else:
        fault_specs = [f.model_dump() for f in (payload.faults or [])]
        if not exp_name:
            exp_name = "Custom Chaos Experiment"

    try:
        exp = await engine.repository.create_experiment(
            name=exp_name,
            website_id=payload.website_id,
            fault_specs=fault_specs,
            description=exp_desc,
            scenario_name=scenario_name,
            planned_start_time=payload.planned_start_time,
        )
    except WebsiteNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc
    except SecurityValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Target Restriction Error: {exc}",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    if payload.auto_start:
        try:
            engine.start_experiment_background(exp.id)
        except ChaosStateError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc

    return exp.to_dict(include_events=True)


@router.get(
    "/experiments",
    response_model=list[ChaosExperimentResponse],
    dependencies=[Depends(require_chaos_admin)],
    summary="List chaos experiments",
)
async def list_experiments(
    status_filter: str | None = Query(None, alias="status"),
    website_id: int | None = Query(None, ge=1),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    engine: ChaosEngine = Depends(get_chaos_engine),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """List scheduled, running, completed, and cancelled chaos experiments."""
    if website_id is not None:
        await verify_website_access(website_id, principal, auth_repo)
    exps = await engine.repository.list_experiments(
        status=status_filter, website_id=website_id, limit=limit, offset=offset
    )
    return [exp.to_dict(include_events=True) for exp in exps]


@router.get(
    "/experiments/{experiment_id}",
    response_model=ChaosExperimentResponse,
    dependencies=[Depends(require_chaos_admin)],
    summary="Get chaos experiment details",
)
async def get_experiment(
    experiment_id: int,
    engine: ChaosEngine = Depends(get_chaos_engine),
) -> Any:
    """Retrieve experiment details and all child fault events."""
    try:
        exp = await engine.repository.get_experiment(experiment_id)
        return exp.to_dict(include_events=True)
    except ExperimentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc


@router.post(
    "/experiments/{experiment_id}/start",
    response_model=ChaosExperimentResponse,
    dependencies=[Depends(require_chaos_admin)],
    summary="Start a pending chaos experiment",
)
async def start_experiment(
    experiment_id: int,
    wait_for_completion: bool = Query(
        False,
        description="If True, awaits experiment completion before returning.",
    ),
    engine: ChaosEngine = Depends(get_chaos_engine),
) -> Any:
    """Start execution of a pending chaos experiment immediately."""
    try:
        exp = await engine.repository.get_experiment(experiment_id)
    except ExperimentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    if exp.status in {"RUNNING", "COMPLETED", "FAILED", "CANCELLED"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot start experiment in state '{exp.status}'.",
        )

    try:
        if wait_for_completion:
            return await engine.run_experiment(experiment_id)
        engine.start_experiment_background(experiment_id)
        updated = await engine.repository.get_experiment(experiment_id)
        return updated.to_dict(include_events=True)
    except SecurityValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc
    except ChaosStateError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(exc)
        ) from exc


@router.post(
    "/experiments/{experiment_id}/cancel",
    response_model=ChaosExperimentResponse,
    dependencies=[Depends(require_chaos_admin)],
    summary="Cancel a chaos experiment and restore target",
)
async def cancel_experiment(
    experiment_id: int,
    engine: ChaosEngine = Depends(get_chaos_engine),
) -> Any:
    """Cancel a running or pending experiment and restore the test website."""
    try:
        return await engine.cancel_experiment(experiment_id)
    except ExperimentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc


@router.get(
    "/events",
    response_model=list[ChaosEventResponse],
    dependencies=[Depends(require_chaos_admin)],
    summary="List chaos fault events",
)
async def list_events(
    experiment_id: int | None = Query(None, ge=1),
    website_id: int | None = Query(None, ge=1),
    fault_type: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    engine: ChaosEngine = Depends(get_chaos_engine),
) -> Any:
    """List individual fault events across experiments."""
    events = await engine.repository.list_events(
        experiment_id=experiment_id,
        website_id=website_id,
        fault_type=fault_type,
        status=status_filter,
        limit=limit,
        offset=offset,
    )
    return [ev.to_dict() for ev in events]


@router.get(
    "/events/{event_id}",
    response_model=ChaosEventResponse,
    dependencies=[Depends(require_chaos_admin)],
    summary="Get chaos fault event details",
)
async def get_event(
    event_id: int,
    engine: ChaosEngine = Depends(get_chaos_engine),
) -> Any:
    """Retrieve a single fault event record by ID."""
    try:
        ev = await engine.repository.get_event(event_id)
        return ev.to_dict()
    except ChaosEventNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc


@router.get(
    "/labels",
    response_model=list[ChaosEventResponse],
    dependencies=[Depends(require_chaos_admin)],
    summary="Query ground-truth anomaly labels",
)
async def list_ground_truth_labels(
    website_id: int | None = Query(None, ge=1),
    start_time: datetime | None = Query(None),
    end_time: datetime | None = Query(None),
    include_normal: bool = Query(True),
    limit: int = Query(500, ge=1, le=2000),
    engine: ChaosEngine = Depends(get_chaos_engine),
) -> Any:
    """Retrieve executed ground-truth fault windows for ML training and evaluation."""
    events = await engine.repository.get_ground_truth_labels(
        website_id=website_id,
        start_time=start_time,
        end_time=end_time,
        include_normal=include_normal,
        limit=limit,
    )
    return [ev.to_dict() for ev in events]


@router.get(
    "/labels/website/{website_id}",
    response_model=list[ChaosEventResponse],
    dependencies=[Depends(require_chaos_admin)],
    summary="Get ground-truth labels for a specific website",
)
async def get_website_labels(
    website_id: int,
    start_time: datetime | None = Query(None),
    end_time: datetime | None = Query(None),
    include_normal: bool = Query(True),
    limit: int = Query(500, ge=1, le=2000),
    engine: ChaosEngine = Depends(get_chaos_engine),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Retrieve ground-truth chaos labels scoped to a specific website and time range."""
    await verify_website_access(website_id, principal, auth_repo)
    events = await engine.repository.get_ground_truth_labels(
        website_id=website_id,
        start_time=start_time,
        end_time=end_time,
        include_normal=include_normal,
        limit=limit,
    )
    return [ev.to_dict() for ev in events]


@router.get(
    "/labels/website/{website_id}/classify",
    response_model=ProbeClassificationResponse,
    dependencies=[Depends(require_chaos_admin)],
    summary="Classify a probe timestamp against ground-truth fault windows",
)
async def classify_website_probe(
    website_id: int,
    timestamp: datetime = Query(..., description="UTC probe timestamp to evaluate."),
    engine: ChaosEngine = Depends(get_chaos_engine),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Determine whether a probe timestamp falls within an active anomalous fault."""
    await verify_website_access(website_id, principal, auth_repo)
    return await engine.repository.classify_probe_timestamp(
        website_id=website_id, probe_timestamp=timestamp
    )


@router.get(
    "/labels/website/{website_id}/dataset",
    dependencies=[Depends(require_chaos_admin)],
    summary="Retrieve monitoring results joined with ground-truth anomaly labels",
)
async def get_labeled_dataset(
    website_id: int,
    start_time: datetime | None = Query(None),
    end_time: datetime | None = Query(None),
    limit: int = Query(1000, ge=1, le=5000),
    engine: ChaosEngine = Depends(get_chaos_engine),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> list[dict[str, Any]]:
    """Join stored monitoring_results probes with chaos_events ground-truth intervals."""
    await verify_website_access(website_id, principal, auth_repo)
    return await engine.repository.get_labeled_monitoring_results(
        website_id=website_id,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
    )
