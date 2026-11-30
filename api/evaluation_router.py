"""FastAPI Routers for Phase 7 Evaluation & MLflow Experiment Tracking."""

from __future__ import annotations

from datetime import datetime
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse

from evaluation.dataset_builder import build_evaluation_dataset
from evaluation.detector_comparison import compare_detectors
from evaluation.evaluation_repository import (
    EvaluationRepository,
    EvaluationRunNotFoundError,
)
from evaluation.evaluation_schemas import (
    EvaluationExecutionResponse,
    EvaluationMetricResponse,
    EvaluationRunRequest,
    EvaluationRunResponse,
)
from evaluation.experiment_runner import ExperimentRunner
from evaluation.mlflow_tracker import MLflowTracker
from evaluation.report_generator import ReportGenerator
from api.dependencies import (
    get_auth_repository,
    get_current_principal,
    require_roles,
    verify_website_access,
)
from api.auth_repository import AuthRepository
from api.auth_security import AuthPrincipal

logger = logging.getLogger("aiops.api.evaluation")

evaluation_router = APIRouter(
    prefix="/api/evaluation",
    tags=["Model Evaluation"],
    dependencies=[Depends(get_current_principal)],
)
mlflow_router = APIRouter(
    prefix="/api/mlflow",
    tags=["MLflow Tracking"],
    dependencies=[Depends(get_current_principal)],
)

_eval_repository: EvaluationRepository | None = None
_eval_runner: ExperimentRunner | None = None
_mlflow_tracker: MLflowTracker | None = None
_report_generator: ReportGenerator | None = None


def set_evaluation_components(
    repository: EvaluationRepository,
    runner: ExperimentRunner | None = None,
    tracker: MLflowTracker | None = None,
    report_generator: ReportGenerator | None = None,
) -> None:
    """Bind shared Phase 7 evaluation repository, runner, tracker, and report generator."""
    global _eval_repository, _eval_runner, _mlflow_tracker, _report_generator
    _eval_repository = repository
    _mlflow_tracker = tracker or MLflowTracker()
    _report_generator = report_generator or ReportGenerator()
    _eval_runner = runner or ExperimentRunner(
        repository=repository,
        tracker=_mlflow_tracker,
        report_generator=_report_generator,
    )


def get_eval_repository() -> EvaluationRepository:
    if _eval_repository is None:
        set_evaluation_components(EvaluationRepository())
    return _eval_repository  # type: ignore[return-value]


def get_eval_runner() -> ExperimentRunner:
    if _eval_runner is None:
        set_evaluation_components(get_eval_repository())
    return _eval_runner  # type: ignore[return-value]


def get_mlflow_tracker() -> MLflowTracker:
    if _mlflow_tracker is None:
        set_evaluation_components(get_eval_repository())
    return _mlflow_tracker  # type: ignore[return-value]


def get_report_generator() -> ReportGenerator:
    if _report_generator is None:
        set_evaluation_components(get_eval_repository())
    return _report_generator  # type: ignore[return-value]


_require_eval_admin = require_roles("ADMIN", strict=True)


@evaluation_router.post(
    "/run",
    response_model=EvaluationExecutionResponse,
    summary="Execute Phase 7 model evaluation and MLflow experiment tracking",
    dependencies=[Depends(_require_eval_admin)],
)
async def run_evaluation(
    payload: EvaluationRunRequest,
    runner: ExperimentRunner = Depends(get_eval_runner),
    repo: EvaluationRepository = Depends(get_eval_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Run evaluation on persisted predictions or chronological train/val/test split."""
    if payload.website_id is not None:
        await verify_website_access(payload.website_id, principal, auth_repo)
    mode = payload.mode.lower()
    if mode not in ("persisted", "chronological"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="mode must be 'persisted' or 'chronological'.",
        )

    try:
        if mode == "persisted":
            res = await runner.evaluate_from_database(
                website_id=payload.website_id,
                window_duration=payload.window_duration,
                start_time=payload.start_time,
                end_time=payload.end_time,
                log_to_mlflow=payload.log_to_mlflow,
                export_reports=payload.export_reports,
            )
        else:
            inputs = await repo.load_evaluation_inputs(
                website_id=payload.website_id,
                window_duration=payload.window_duration,
                start_time=payload.start_time,
                end_time=payload.end_time,
            )
            if len(inputs["features"]) < 5:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Insufficient Phase 5 feature windows for chronological evaluation.",
                )
            res = await runner.run_chronological_experiment(
                feature_records=inputs["features"],
                chaos_events=inputs["events"],
                random_state=payload.random_state,
                tune_on_validation=payload.tune_on_validation,
                persist_to_db=True,
                log_to_mlflow=payload.log_to_mlflow,
                export_reports=payload.export_reports,
            )
        return EvaluationExecutionResponse(
            status=res["status"],
            dataset_summary=res["dataset_summary"],
            best_online_method=res.get("best_online_method"),
            best_selection_objective=res.get("best_selection_objective"),
            comparison_table=res.get("comparison_table", []),
            persisted_runs=res.get("persisted_runs", []),
            mlflow_runs=res.get("mlflow_runs", []),
            export_paths=res.get("export_paths", {}),
        )
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc
    except Exception as exc:
        logger.exception("Evaluation execution failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Evaluation execution failed.",
        ) from exc


@evaluation_router.get(
    "/runs",
    response_model=list[EvaluationRunResponse],
    summary="List persisted evaluation runs",
)
async def list_evaluation_runs(
    detection_method: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: EvaluationRepository = Depends(get_eval_repository),
) -> Any:
    """List persisted evaluation runs with optional method/status filter and pagination."""
    return await repo.list_runs(
        detection_method=detection_method,
        status=status_filter,
        limit=limit,
        offset=offset,
    )


@evaluation_router.get(
    "/runs/{run_id}",
    response_model=EvaluationRunResponse,
    summary="Get a specific evaluation run",
)
async def get_evaluation_run(
    run_id: int,
    repo: EvaluationRepository = Depends(get_eval_repository),
) -> Any:
    """Retrieve metadata for an evaluation run by ID."""
    try:
        return await repo.get_run_by_id(run_id)
    except EvaluationRunNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc


@evaluation_router.get(
    "/runs/{run_id}/metrics",
    response_model=list[EvaluationMetricResponse],
    summary="Get metrics for an evaluation run",
)
async def get_evaluation_run_metrics(
    run_id: int,
    fault_category: str | None = Query(default=None),
    repo: EvaluationRepository = Depends(get_eval_repository),
) -> Any:
    """Retrieve all classification, operational, and category metrics for a run."""
    try:
        return await repo.get_run_metrics(run_id=run_id, fault_category=fault_category)
    except EvaluationRunNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc


@evaluation_router.get(
    "/comparison",
    summary="Compare all detection methods across stored predictions and ground truth",
)
async def get_detector_comparison(
    website_id: int | None = Query(default=None),
    window_duration: int = Query(default=60, ge=10),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    repo: EvaluationRepository = Depends(get_eval_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Compute live comparison table across all evaluated detection methods."""
    if website_id is not None:
        await verify_website_access(website_id, principal, auth_repo)
    inputs = await repo.load_evaluation_inputs(
        website_id=website_id,
        window_duration=window_duration,
        start_time=start_time,
        end_time=end_time,
    )
    rows, ds_summary = build_evaluation_dataset(
        predictions=inputs["predictions"],
        chaos_events=inputs["events"],
        feature_windows=inputs["features"],
        start_time=start_time,
        end_time=end_time,
    )
    comp = compare_detectors(rows, inputs["events"])
    return {
        "dataset_summary": ds_summary,
        "best_online_method": comp["best_online_method"],
        "best_selection_objective": comp["best_selection_objective"],
        "comparison_table": comp["comparison_table"],
    }


@evaluation_router.get(
    "/fault-categories",
    summary="Evaluate per-fault-category performance across detection methods",
)
async def get_fault_category_evaluation(
    website_id: int | None = Query(default=None),
    window_duration: int = Query(default=60, ge=10),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    detection_method: str | None = Query(default=None),
    repo: EvaluationRepository = Depends(get_eval_repository),
) -> Any:
    """Return fault-category metrics broken down by detection method."""
    inputs = await repo.load_evaluation_inputs(
        website_id=website_id,
        window_duration=window_duration,
        start_time=start_time,
        end_time=end_time,
    )
    rows, ds_summary = build_evaluation_dataset(
        predictions=inputs["predictions"],
        chaos_events=inputs["events"],
        feature_windows=inputs["features"],
        start_time=start_time,
        end_time=end_time,
    )
    if detection_method is not None:
        rows = [r for r in rows if r.detection_method == detection_method]
    comp = compare_detectors(rows, inputs["events"])
    categories_by_method = {
        method: detail["fault_categories"]
        for method, detail in comp["detailed_results"].items()
    }
    return {
        "dataset_summary": ds_summary,
        "fault_categories_by_method": categories_by_method,
    }


@evaluation_router.get(
    "/export",
    summary="Export evaluation report in JSON or CSV format",
)
async def export_evaluation_report(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    report_type: str = Query(
        default="comparison",
        pattern="^(comparison|fault_categories|detection_delay|false_alerts)$",
    ),
    website_id: int | None = Query(default=None),
    window_duration: int = Query(default=60, ge=10),
    repo: EvaluationRepository = Depends(get_eval_repository),
    report_gen: ReportGenerator = Depends(get_report_generator),
) -> Any:
    """Generate and return evaluation report as JSON or downloadable CSV."""
    inputs = await repo.load_evaluation_inputs(
        website_id=website_id,
        window_duration=window_duration,
    )
    rows, ds_summary = build_evaluation_dataset(
        predictions=inputs["predictions"],
        chaos_events=inputs["events"],
        feature_windows=inputs["features"],
    )
    comp = compare_detectors(rows, inputs["events"])
    bundle = report_gen.build_report_bundle(
        comp, metadata={"dataset_summary": ds_summary}
    )
    paths = report_gen.export_reports(bundle)

    if format == "json":
        return bundle
    csv_key = f"{report_type}_csv"
    return FileResponse(
        path=paths[csv_key],
        media_type="text/csv",
        filename=f"evaluation_{report_type}.csv",
    )


@mlflow_router.get(
    "/experiments",
    summary="List MLflow tracking experiments",
)
async def list_mlflow_experiments(
    tracker: MLflowTracker = Depends(get_mlflow_tracker),
) -> Any:
    """Query configured MLflow tracking server gracefully."""
    return tracker.list_experiments()


@mlflow_router.get(
    "/runs/{run_id}",
    summary="Get MLflow run parameters, metrics, and tags",
)
async def get_mlflow_run(
    run_id: str,
    tracker: MLflowTracker = Depends(get_mlflow_tracker),
) -> Any:
    """Fetch a single MLflow run by run_id, handling connection errors gracefully."""
    res = tracker.get_run(run_id)
    if not res.get("available"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MLflow run '{run_id}' not found or tracking unavailable.",
        )
    return res
