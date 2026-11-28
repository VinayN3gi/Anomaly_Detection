"""Pydantic Schemas for Phase 7 Evaluation & MLflow REST Endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EvaluationRunRequest(BaseModel):
    """Request body for POST /api/evaluation/run."""

    website_id: int | None = Field(default=None)
    window_duration: int = Field(default=60, ge=10)
    start_time: datetime | None = Field(default=None)
    end_time: datetime | None = Field(default=None)
    mode: str = Field(
        default="persisted",
        description=(
            "'persisted' evaluates stored Phase 6 predictions; "
            "'chronological' runs train/val/test."
        ),
    )
    random_state: int = Field(default=42)
    tune_on_validation: bool = Field(default=True)
    log_to_mlflow: bool = Field(default=True)
    export_reports: bool = Field(default=True)


class EvaluationRunResponse(BaseModel):
    """Response model for persisted EvaluationRun."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    run_uuid: str
    experiment_name: str
    mlflow_run_id: str | None = None
    detection_method: str
    model_version: str
    feature_version: str
    dataset_start: datetime | None = None
    dataset_end: datetime | None = None
    training_period: dict[str, Any]
    evaluation_period: dict[str, Any]
    parameters: dict[str, Any]
    evaluation_config: dict[str, Any]
    git_commit_hash: str | None = None
    status: str
    error_message: str | None = None
    started_at: datetime
    completed_at: datetime | None = None


class EvaluationMetricResponse(BaseModel):
    """Response model for EvaluationMetric."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    evaluation_run_id: int
    metric_name: str
    metric_value: float | None = None
    metric_category: str
    fault_category: str
    created_at: datetime


class EvaluationExecutionResponse(BaseModel):
    """Response returned by POST /api/evaluation/run."""

    status: str
    dataset_summary: dict[str, Any]
    best_online_method: str | None = None
    best_selection_objective: float | None = None
    comparison_table: list[dict[str, Any]]
    persisted_runs: list[dict[str, Any]]
    mlflow_runs: list[dict[str, Any]]
    export_paths: dict[str, str]
