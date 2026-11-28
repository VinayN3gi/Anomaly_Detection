"""Configuration for Phase 7 Model Evaluation & Experiment Tracking."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import config as app_config

SUPPORTED_FAULT_CATEGORIES: tuple[str, ...] = (
    "HIGH_LATENCY",
    "HTTP_ERROR",
    "CONNECTION_FAILURE",
    "SSL_ANOMALY",
    "PERFORMANCE_DEGRADATION",
)

ALL_GROUND_TRUTH_LABELS: tuple[str, ...] = ("NORMAL",) + SUPPORTED_FAULT_CATEGORIES

EVALUATED_DETECTION_METHODS: tuple[str, ...] = (
    "static_threshold",
    "rolling_zscore",
    "ewma",
    "isolation_forest",
    "stl_seasonal",
    "changepoint",
    "ensemble_n_of_m",
)


@dataclass
class EvaluationConfig:
    """Configurable thresholds, splitting, matching, and MLflow settings."""

    train_ratio: float = app_config.EVALUATION_TRAIN_RATIO
    val_ratio: float = app_config.EVALUATION_VAL_RATIO
    test_ratio: float = round(
        1.0 - app_config.EVALUATION_TRAIN_RATIO - app_config.EVALUATION_VAL_RATIO, 4
    )
    event_match_tolerance_seconds: int = (
        app_config.EVALUATION_EVENT_MATCH_TOLERANCE_SECONDS
    )
    false_alert_gap_seconds: int = app_config.EVALUATION_FALSE_ALERT_GAP_SECONDS
    overlap_policy: str = "highest_severity"  # "highest_severity" | "earliest_start"
    allow_multi_event_match: bool = False
    exclude_incomplete_windows: bool = True
    mlflow_tracking_uri: str = app_config.MLFLOW_TRACKING_URI
    mlflow_experiment_name: str = app_config.MLFLOW_EXPERIMENT_NAME
    reports_dir: Path = app_config.EVALUATION_REPORTS_DIR

    # Configurable selection objective weights (balances detection quality vs false alerts)
    objective_f1_weight: float = 0.45
    objective_recall_weight: float = 0.25
    objective_event_rate_weight: float = 0.20
    objective_false_alert_penalty: float = 0.05
    objective_delay_penalty_per_min: float = 0.02

    # Controlled hyperparameter grids for validation-only tuning
    isolation_forest_contaminations: tuple[float, ...] = (0.01, 0.03, 0.05, 0.10)
    zscore_thresholds: tuple[float, ...] = (2.0, 2.5, 3.0, 3.5)
    ewma_alphas: tuple[float, ...] = (0.1, 0.2, 0.3)
    static_latency_thresholds_ms: tuple[float, ...] = (1000.0, 1500.0, 2000.0)
    stl_residual_thresholds: tuple[float, ...] = (2.5, 3.0, 3.5)
    changepoint_penalties: tuple[float, ...] = (3.0, 5.0, 8.0)

    severity_rank: dict[str, int] = field(
        default_factory=lambda: {
            "NONE": 0,
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4,
        }
    )

    def validate(self) -> None:
        """Validate split ratios and matching policies."""
        if self.train_ratio <= 0 or self.val_ratio < 0 or self.test_ratio <= 0:
            raise ValueError("train_ratio and test_ratio must be > 0, val_ratio >= 0.")
        total = self.train_ratio + self.val_ratio + self.test_ratio
        if abs(total - 1.0) > 1e-3:
            raise ValueError(
                f"train_ratio + val_ratio + test_ratio must equal 1.0 (got {total})."
            )
        if self.overlap_policy not in ("highest_severity", "earliest_start"):
            raise ValueError(
                "overlap_policy must be 'highest_severity' or 'earliest_start'."
            )
        if self.event_match_tolerance_seconds < 0:
            raise ValueError("event_match_tolerance_seconds must be >= 0.")
        if self.false_alert_gap_seconds < 0:
            raise ValueError("false_alert_gap_seconds must be >= 0.")
