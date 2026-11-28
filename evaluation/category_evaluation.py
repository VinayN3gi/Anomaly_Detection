"""Fault-Category Evaluation for Phase 7 Anomaly Detection."""

from __future__ import annotations

from typing import Any, Sequence

from evaluation.classification_metrics import compute_classification_metrics
from evaluation.config import SUPPORTED_FAULT_CATEGORIES
from evaluation.dataset_builder import EvaluationRow
from evaluation.event_matching import EventMatchResult
from evaluation.operational_metrics import compute_detection_delay_metrics


def evaluate_by_fault_category(
    rows: Sequence[EvaluationRow],
    match_results: Sequence[EventMatchResult],
    categories: Sequence[str] = SUPPORTED_FAULT_CATEGORIES,
) -> dict[str, dict[str, Any]]:
    """Evaluate window-level classification & event-level detection per fault type.

    For each fault category (e.g., HIGH_LATENCY, HTTP_ERROR, CONNECTION_FAILURE,
    SSL_ANOMALY, PERFORMANCE_DEGRADATION):
    - Evaluates category windows against NORMAL baseline windows so Precision,
      Recall, and F1 reflect discrimination of that specific fault vs NORMAL.
    - Reports event-level actual_events, detected_events, missed_events,
      detection_rate, and median_detection_delay_seconds.
    """
    normal_rows = [r for r in rows if r.is_labeled and r.ground_truth_label == "NORMAL"]
    delay_summary = compute_detection_delay_metrics(match_results)
    cat_delays = delay_summary["by_fault_category"]

    report: dict[str, dict[str, Any]] = {}
    for cat in categories:
        cat_rows = [r for r in rows if r.is_labeled and r.fault_category == cat]
        # Window-level metrics comparing this fault category vs NORMAL windows
        cls_metrics = compute_classification_metrics(normal_rows + cat_rows)
        ev_info = cat_delays.get(
            cat,
            {
                "total_events": 0,
                "detected_events": 0,
                "missed_events": 0,
                "event_detection_rate": 0.0,
                "median_seconds": None,
                "mean_seconds": None,
                "p95_seconds": None,
                "max_seconds": None,
            },
        )
        report[cat] = {
            "fault_category": cat,
            "actual_events": ev_info["total_events"],
            "detected_events": ev_info["detected_events"],
            "missed_events": ev_info["missed_events"],
            "detection_rate": ev_info["event_detection_rate"],
            "precision": cls_metrics["precision"],
            "recall": cls_metrics["recall"],
            "f1_score": cls_metrics["f1_score"],
            "median_detection_delay_seconds": ev_info["median_seconds"],
            "mean_detection_delay_seconds": ev_info["mean_seconds"],
            "p95_detection_delay_seconds": ev_info["p95_seconds"],
            "window_support": len(cat_rows),
            "tp": cls_metrics["tp"],
            "fp": cls_metrics["fp"],
            "fn": cls_metrics["fn"],
        }

    return report
