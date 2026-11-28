"""Pydantic Schemas for Phase 6 Anomaly Detection and ML Model APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AnomalyDetectRequest(BaseModel):
    """Body for POST /api/anomalies/detect."""

    website_id: int | None = Field(
        default=None,
        description="Run detection for one website. Omit to run across all active websites.",
    )
    window_duration: int = Field(
        default=60,
        ge=10,
        description="Phase 5 feature window duration in seconds.",
    )
    start_time: datetime | None = Field(
        default=None,
        description="Inclusive UTC start of feature windows to evaluate.",
    )
    end_time: datetime | None = Field(
        default=None,
        description="Exclusive UTC end of feature windows to evaluate.",
    )
    strategy: str | None = Field(
        default=None,
        description="Combination strategy override: 'individual', 'any', or 'n_of_m'.",
    )
    include_seasonal_and_changepoint: bool = Field(
        default=True,
        description="Run STL seasonal and ruptures change-point detectors when history suffices.",
    )


class AnomalyDetectionResponse(BaseModel):
    """Persisted anomaly detection record returned by REST endpoints."""

    id: int
    website_id: int
    window_start: datetime
    window_end: datetime
    window_duration: int
    is_anomaly: bool
    severity: str
    detection_method: str
    anomaly_score: float | None = None
    detected_metrics: list[str] = Field(default_factory=list)
    explanation: str | None = None
    model_version: str
    detector_metadata: dict[str, Any] = Field(default_factory=dict)
    detected_at: datetime

    model_config = {"from_attributes": True}


class AnomalyDetectRunResponse(BaseModel):
    """Summary returned by POST /api/anomalies/detect."""

    websites_evaluated: int
    windows_evaluated: int
    anomalies_flagged: int
    records_saved: int
    records_skipped: int
    duration_ms: float
    results: list[dict[str, Any]] = Field(default_factory=list)


class AnomalyStatisticsResponse(BaseModel):
    """Aggregate statistics returned by GET /api/anomalies/statistics."""

    total_detection_records: int
    total_anomalies: int
    total_normal: int
    by_severity: dict[str, int]
    by_method: dict[str, int]
    latest_detected_at: str | None = None


class IsolationForestTrainRequest(BaseModel):
    """Body for POST /api/models/isolation-forest/train."""

    website_id: int | None = Field(
        default=None,
        description=(
            "Train website-specific model if sufficient data exists;"
            " omit for pooled model."
        ),
    )
    window_duration: int = Field(default=60, ge=10)
    start_time: datetime | None = Field(default=None)
    end_time: datetime | None = Field(default=None)
    contamination: float | None = Field(default=None, gt=0.0, lt=0.5)
    random_state: int | None = Field(default=None)
    feature_columns: list[str] | None = Field(default=None)
    train_ratio: float = Field(default=0.8, ge=0.5, le=0.95)


class ModelMetadataResponse(BaseModel):
    """Metadata for a trained anomaly detection model."""

    id: int
    model_id: str
    model_type: str
    model_version: str
    website_id: int | None = None
    feature_version: str
    feature_columns: list[str] = Field(default_factory=list)
    preprocessing_config: dict[str, Any] = Field(default_factory=dict)
    hyperparameters: dict[str, Any] = Field(default_factory=dict)
    training_sample_count: int
    training_start_time: datetime | None = None
    training_end_time: datetime | None = None
    artifact_path: str
    status: str
    is_active: bool
    trained_at: datetime

    model_config = {"from_attributes": True}


class ModelStatusResponse(BaseModel):
    """Status response for GET /api/models/{model_id}/status."""

    model_id: str
    model_type: str
    model_version: str
    status: str
    is_active: bool
    artifact_exists: bool
    training_sample_count: int
    trained_at: datetime
