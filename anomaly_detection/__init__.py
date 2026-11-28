"""AIOps Anomaly Detection Package (Phase 6).

Provides time-series and ML-based anomaly detection models for website
telemetry, including static thresholds, causal rolling Z-scores, EWMA,
Isolation Forest, STL seasonal decomposition, and ruptures change-point detection.
"""

from anomaly_detection.anomaly_repository import AnomalyRepository
from anomaly_detection.changepoint_detector import ChangePointDetector
from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.detection_engine import AnomalyDetectionEngine
from anomaly_detection.ewma_detector import EWMADetector
from anomaly_detection.isolation_forest import IsolationForestDetector
from anomaly_detection.model_manager import (
    InsufficientTrainingDataError,
    ModelManager,
)
from anomaly_detection.preprocessing import (
    DEFAULT_ISOLATION_FOREST_FEATURES,
    MLFeaturePreprocessor,
    chronological_train_eval_split,
    validate_ml_feature_columns,
)
from anomaly_detection.seasonal_detector import STLSeasonalDetector
from anomaly_detection.threshold_detector import StaticThresholdDetector
from anomaly_detection.utils import DetectorResult, classify_severity
from anomaly_detection.zscore_detector import RollingZScoreDetector

__all__ = [
    "AnomalyDetectionConfig",
    "AnomalyDetectionEngine",
    "AnomalyRepository",
    "ChangePointDetector",
    "DEFAULT_ISOLATION_FOREST_FEATURES",
    "DetectorResult",
    "EWMADetector",
    "InsufficientTrainingDataError",
    "IsolationForestDetector",
    "MLFeaturePreprocessor",
    "ModelManager",
    "RollingZScoreDetector",
    "STLSeasonalDetector",
    "StaticThresholdDetector",
    "chronological_train_eval_split",
    "classify_severity",
    "validate_ml_feature_columns",
]
