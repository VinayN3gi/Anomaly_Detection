"""Phase 7 Evaluation, Experiment Tracking & MLflow Integration Package."""

from evaluation.category_evaluation import evaluate_by_fault_category
from evaluation.classification_metrics import compute_classification_metrics
from evaluation.config import (
    ALL_GROUND_TRUTH_LABELS,
    EVALUATED_DETECTION_METHODS,
    EvaluationConfig,
    SUPPORTED_FAULT_CATEGORIES,
)
from evaluation.dataset_builder import (
    EvaluationRow,
    NormalizedGroundTruthEvent,
    NormalizedPrediction,
    build_evaluation_dataset,
    chronological_train_val_test_split,
    normalize_ground_truth_event,
    normalize_prediction_record,
)
from evaluation.detector_comparison import (
    compare_detectors,
    compute_selection_objective,
    evaluate_single_detector,
)
from evaluation.evaluation_repository import (
    EvaluationRepository,
    EvaluationRunNotFoundError,
)
from evaluation.event_matching import EventMatchResult, match_predictions_to_events
from evaluation.experiment_runner import ExperimentRunner
from evaluation.mlflow_tracker import MLflowTracker, get_git_commit_hash
from evaluation.operational_metrics import (
    compute_coverage_metrics,
    compute_detection_delay_metrics,
    compute_false_alert_metrics,
    compute_operational_metrics,
    group_false_positive_incidents,
)
from evaluation.report_generator import ReportGenerator

__all__ = [
    "ALL_GROUND_TRUTH_LABELS",
    "EVALUATED_DETECTION_METHODS",
    "SUPPORTED_FAULT_CATEGORIES",
    "EvaluationConfig",
    "EvaluationRow",
    "NormalizedGroundTruthEvent",
    "NormalizedPrediction",
    "EventMatchResult",
    "EvaluationRepository",
    "EvaluationRunNotFoundError",
    "ExperimentRunner",
    "MLflowTracker",
    "ReportGenerator",
    "build_evaluation_dataset",
    "chronological_train_val_test_split",
    "normalize_ground_truth_event",
    "normalize_prediction_record",
    "match_predictions_to_events",
    "compute_classification_metrics",
    "compute_detection_delay_metrics",
    "compute_false_alert_metrics",
    "compute_coverage_metrics",
    "compute_operational_metrics",
    "group_false_positive_incidents",
    "evaluate_by_fault_category",
    "compare_detectors",
    "compute_selection_objective",
    "evaluate_single_detector",
    "get_git_commit_hash",
]
