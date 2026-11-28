"""Multi-Detector Comparison & Configurable Selection Objective (Phase 7)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Iterable, Sequence

from evaluation.category_evaluation import evaluate_by_fault_category
from evaluation.classification_metrics import compute_classification_metrics
from evaluation.config import EvaluationConfig
from evaluation.dataset_builder import EvaluationRow
from evaluation.event_matching import match_predictions_to_events
from evaluation.operational_metrics import compute_operational_metrics


def compute_selection_objective(
    classification: dict[str, Any],
    operational: dict[str, Any],
    config: EvaluationConfig,
) -> float:
    """Compute a multi-criteria selection score balancing detection and alert fatigue.

    Does NOT rely on accuracy alone. Combines F1-score, Recall, Event Detection Rate,
    false alerts per website-week penalty, and median detection delay penalty.
    """
    f1 = float(classification.get("f1_score") or 0.0)
    recall = float(classification.get("recall") or 0.0)
    ev_rate = float(operational.get("event_detection_rate") or 0.0)
    fp_week = float(operational.get("false_alerts_per_website_week") or 0.0)
    med_delay_sec = operational.get("median_detection_delay_seconds")
    delay_min = (float(med_delay_sec) / 60.0) if med_delay_sec is not None else 0.0

    score = (
        config.objective_f1_weight * f1
        + config.objective_recall_weight * recall
        + config.objective_event_rate_weight * ev_rate
        - config.objective_false_alert_penalty * min(fp_week, 10.0)
        - config.objective_delay_penalty_per_min * min(delay_min, 15.0)
    )
    return round(float(score), 6)


def evaluate_single_detector(
    detection_method: str,
    rows: Sequence[EvaluationRow],
    chaos_events: Iterable[Any],
    config: EvaluationConfig | None = None,
    total_candidate_windows: int | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Run complete window-level, event-level, operational, and category evaluation."""
    cfg = config or EvaluationConfig()
    events_list = list(chaos_events)
    cls_metrics = compute_classification_metrics(rows)
    matches = match_predictions_to_events(
        rows, events_list, config=cfg, now_utc=now_utc
    )
    op_metrics = compute_operational_metrics(
        rows,
        matches,
        config=cfg,
        total_candidate_windows=total_candidate_windows,
    )
    cat_metrics = evaluate_by_fault_category(rows, matches)
    obj_score = compute_selection_objective(cls_metrics, op_metrics, cfg)
    is_retro = any(r.is_retrospective for r in rows)

    return {
        "detection_method": detection_method,
        "model_version": rows[0].model_version if rows else "unknown",
        "is_retrospective": is_retro,
        "evaluation_mode": "retrospective" if is_retro else "causal_online",
        "classification": cls_metrics,
        "operational": op_metrics,
        "fault_categories": cat_metrics,
        "selection_objective": obj_score,
        "event_matches": [
            {
                "event_id": m.event_id,
                "fault_category": m.fault_category,
                "website_id": m.website_id,
                "detected": m.detected,
                "detection_delay_seconds": m.detection_delay_seconds,
                "matched_window_count": m.matched_window_count,
            }
            for m in matches
        ],
    }


def compare_detectors(
    evaluation_rows: Sequence[EvaluationRow],
    chaos_events: Iterable[Any],
    config: EvaluationConfig | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Compare all evaluated detection methods on the same eligible period."""
    cfg = config or EvaluationConfig()
    events_list = list(chaos_events)

    by_method: dict[str, list[EvaluationRow]] = defaultdict(list)
    all_window_keys: set[tuple[int, datetime, int]] = set()
    for r in evaluation_rows:
        by_method[r.detection_method].append(r)
        all_window_keys.add((r.website_id, r.window_start, r.window_duration))

    total_candidate = len(all_window_keys)
    per_method_results: list[dict[str, Any]] = []
    comparison_table: list[dict[str, Any]] = []

    for method in sorted(by_method.keys()):
        m_rows = by_method[method]
        res = evaluate_single_detector(
            detection_method=method,
            rows=m_rows,
            chaos_events=events_list,
            config=cfg,
            total_candidate_windows=total_candidate,
            now_utc=now_utc,
        )
        per_method_results.append(res)

        cls = res["classification"]
        op = res["operational"]
        comparison_table.append(
            {
                "detection_method": method,
                "model_version": res["model_version"],
                "evaluation_mode": res["evaluation_mode"],
                "is_retrospective": res["is_retrospective"],
                "precision": cls["precision"],
                "recall": cls["recall"],
                "f1_score": cls["f1_score"],
                "accuracy": cls["accuracy"],
                "specificity": cls["specificity"],
                "false_positive_rate": cls["false_positive_rate"],
                "balanced_accuracy": cls["balanced_accuracy"],
                "matthews_corrcoef": cls["matthews_corrcoef"],
                "median_detection_delay_seconds": op["median_detection_delay_seconds"],
                "p95_detection_delay_seconds": op["p95_detection_delay_seconds"],
                "false_alerts_per_week": op["false_alerts_per_website_week"],
                "event_detection_rate": op["event_detection_rate"],
                "evaluation_coverage": op["evaluation_coverage"],
                "evaluated_observations": cls["evaluated_observations"],
                "selection_objective": res["selection_objective"],
            }
        )

    # Identify best causal/online method (never rank retrospective as real-time winner)
    online_rows = [row for row in comparison_table if not row["is_retrospective"]]
    candidates = online_rows if online_rows else comparison_table
    best_row = (
        max(candidates, key=lambda r: r["selection_objective"]) if candidates else None
    )

    return {
        "total_candidate_windows": total_candidate,
        "comparison_table": comparison_table,
        "detailed_results": {r["detection_method"]: r for r in per_method_results},
        "best_online_method": best_row["detection_method"] if best_row else None,
        "best_selection_objective": (
            best_row["selection_objective"] if best_row else None
        ),
    }
