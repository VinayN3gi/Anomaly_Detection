"""Metrics Processing and ML Feature Engineering Package (Phase 5)."""

from feature_engineering.aggregation import (
    aggregate_time_windows,
    floor_timestamp_to_window,
)
from feature_engineering.feature_config import FeatureConfig
from feature_engineering.feature_pipeline import (
    FeaturePipeline,
    align_ground_truth_labels,
    generate_feature_windows,
)
from feature_engineering.feature_validation import (
    FORBIDDEN_ML_COLUMNS,
    ML_INPUT_FEATURE_COLUMNS,
    ValidationResult,
    extract_ml_feature_vector,
    validate_feature_records,
)
from feature_engineering.preprocessing import (
    CleanedProbe,
    PreprocessingReport,
    parse_utc_timestamp,
    preprocess_raw_probes,
)
from feature_engineering.rolling_features import (
    compute_rolling_and_degradation_features,
)
from feature_engineering.statistical_features import (
    compute_causal_ewma_series,
    compute_statistical_features,
)
from feature_engineering.transformation import apply_transformations, safe_log1p

__all__ = [
    "CleanedProbe",
    "FeatureConfig",
    "FeaturePipeline",
    "FORBIDDEN_ML_COLUMNS",
    "ML_INPUT_FEATURE_COLUMNS",
    "PreprocessingReport",
    "ValidationResult",
    "aggregate_time_windows",
    "align_ground_truth_labels",
    "apply_transformations",
    "compute_causal_ewma_series",
    "compute_rolling_and_degradation_features",
    "compute_statistical_features",
    "extract_ml_feature_vector",
    "floor_timestamp_to_window",
    "generate_feature_windows",
    "parse_utc_timestamp",
    "preprocess_raw_probes",
    "safe_log1p",
    "validate_feature_records",
]
