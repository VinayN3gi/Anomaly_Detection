"""Unit tests for Phase 7 dataset construction, event matching, and metrics."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from evaluation.category_evaluation import evaluate_by_fault_category
from evaluation.classification_metrics import compute_classification_metrics
from evaluation.config import EvaluationConfig
from evaluation.dataset_builder import (
    build_evaluation_dataset,
    chronological_train_val_test_split,
)
from evaluation.event_matching import match_predictions_to_events
from evaluation.operational_metrics import (
    compute_coverage_metrics,
    compute_detection_delay_metrics,
    compute_false_alert_metrics,
    group_false_positive_incidents,
)


def _ts(minute: int) -> datetime:
    return datetime(2026, 3, 1, 0, 0, 0, tzinfo=timezone.utc) + timedelta(
        minutes=minute
    )


def _pred(
    minute: int,
    is_anomaly: bool,
    method: str = "static_threshold",
    website_id: int = 1,
    score: float = 1.0,
) -> dict:
    return {
        "website_id": website_id,
        "window_start": _ts(minute),
        "window_end": _ts(minute + 1),
        "window_duration": 60,
        "detection_method": method,
        "model_version": "v1",
        "is_anomaly": is_anomaly,
        "anomaly_score": score if is_anomaly else 0.0,
        "severity": "HIGH" if is_anomaly else "NONE",
        "detected_at": _ts(minute + 1),
    }


def _event(
    event_id: int,
    start_min: int,
    end_min: int,
    label: str = "HIGH_LATENCY",
    severity: str = "HIGH",
    website_id: int = 1,
    status: str = "COMPLETED",
) -> dict:
    return {
        "id": event_id,
        "fault_uuid": f"fault-{event_id}",
        "website_id": website_id,
        "fault_type": label.lower(),
        "ground_truth_label": label,
        "severity": severity,
        "status": status,
        "actual_start_time": _ts(start_min),
        "actual_end_time": _ts(end_min),
    }


def test_classification_metrics_known_confusion_matrix():
    # Build 10 labeled windows: 4 NORMAL (1 FP, 3 TN), 6 HIGH_LATENCY (5 TP, 1 FN)
    events = [
        _event(1, 0, 4, label="NORMAL", severity="NONE"),
        _event(2, 4, 10, label="HIGH_LATENCY", severity="HIGH"),
    ]
    preds = [
        _pred(0, False),  # TN
        _pred(1, False),  # TN
        _pred(2, True),  # FP
        _pred(3, False),  # TN
        _pred(4, True),  # TP
        _pred(5, True),  # TP
        _pred(6, True),  # TP
        _pred(7, True),  # TP
        _pred(8, True),  # TP
        _pred(9, False),  # FN
    ]
    rows, summary = build_evaluation_dataset(preds, events, now_utc=_ts(100))
    assert summary["labeled_rows"] == 10
    assert summary["unlabeled_rows"] == 0

    m = compute_classification_metrics(rows)
    assert (m["tp"], m["tn"], m["fp"], m["fn"]) == (5, 3, 1, 1)
    assert m["precision"] == pytest.approx(5 / 6, rel=1e-4)
    assert m["recall"] == pytest.approx(5 / 6, rel=1e-4)
    assert m["f1_score"] == pytest.approx(5 / 6, rel=1e-4)
    assert m["specificity"] == pytest.approx(3 / 4, rel=1e-4)
    assert m["false_positive_rate"] == pytest.approx(1 / 4, rel=1e-4)
    assert m["false_negative_rate"] == pytest.approx(1 / 6, rel=1e-4)
    assert m["accuracy"] == pytest.approx(0.8, rel=1e-4)
    assert m["evaluated_observations"] == 10


def test_classification_metrics_division_by_zero_and_missing_class():
    # All NORMAL, zero predictions -> TP=0, FP=0, FN=0 -> precision/recall/f1/mcc safe
    events = [_event(1, 0, 3, label="NORMAL", severity="NONE")]
    preds = [_pred(0, False), _pred(1, False), _pred(2, False)]
    rows, _ = build_evaluation_dataset(preds, events, now_utc=_ts(100))
    m = compute_classification_metrics(rows)
    assert m["tp"] == 0 and m["tn"] == 3
    assert m["precision"] == 0.0
    assert m["recall"] == 0.0
    assert m["f1_score"] == 0.0
    assert "ANOMALY" in m["missing_classes"]
    assert "precision" in m["undefined_metrics"]

    # Empty input
    empty = compute_classification_metrics([])
    assert empty["evaluated_observations"] == 0
    assert empty["f1_score"] == 0.0


def test_unlabeled_periods_never_auto_labeled_and_incomplete_excluded():
    events = [_event(1, 0, 2, label="NORMAL", severity="NONE")]
    preds = [
        _pred(0, False),
        _pred(1, False),
        _pred(2, True),  # Unlabeled! Must NOT be auto-labeled NORMAL
        _pred(0, False),  # Duplicate -> dropped
        _pred(50, False),  # Incomplete (window_end > now_utc=_ts(10)) -> excluded
    ]
    rows, summary = build_evaluation_dataset(preds, events, now_utc=_ts(10))
    assert summary["duplicates_dropped"] == 1
    assert summary["excluded_incomplete"] == 1
    assert summary["labeled_rows"] == 2
    assert summary["unlabeled_rows"] == 1
    unlabeled_row = [r for r in rows if not r.is_labeled][0]
    assert unlabeled_row.ground_truth_label is None
    assert unlabeled_row.ground_truth_anomaly is None

    cov = compute_coverage_metrics(rows)
    assert cov["labeled_windows"] == 2
    assert cov["unlabeled_windows"] == 1
    assert cov["label_coverage"] == pytest.approx(2 / 3, rel=1e-4)


def test_overlapping_events_and_one_to_one_event_matching_and_delay():
    # Event 1 (HIGH_LATENCY, HIGH) [2, 5), Event 2 (HTTP_ERROR, CRITICAL) [4, 7)
    # Event 3 (CONNECTION_FAILURE) [15, 17) -> missed!
    events = [
        _event(1, 2, 5, label="HIGH_LATENCY", severity="HIGH"),
        _event(2, 4, 7, label="HTTP_ERROR", severity="CRITICAL"),
        _event(3, 15, 17, label="CONNECTION_FAILURE", severity="CRITICAL"),
    ]
    preds = [
        _pred(3, True),  # detected_at=_ts(4) -> matches Event 1 (delay = 2 min = 120s)
        _pred(5, True),  # detected_at=_ts(6) -> matches Event 2 (delay = 2 min = 120s)
    ]
    rows, _ = build_evaluation_dataset(preds, events, now_utc=_ts(100))
    # Window 4..5 overlaps both 1 and 2, highest severity selects HTTP_ERROR
    row_at_3 = [r for r in rows if r.window_start == _ts(3)][0]
    assert row_at_3.fault_category == "HIGH_LATENCY"

    cfg = EvaluationConfig(
        allow_multi_event_match=False, event_match_tolerance_seconds=60
    )
    matches = match_predictions_to_events(rows, events, config=cfg, now_utc=_ts(100))
    assert len(matches) == 3
    m1, m2, m3 = matches
    assert m1.detected is True and m1.detection_delay_seconds == pytest.approx(120.0)
    assert m2.detected is True and m2.detection_delay_seconds == pytest.approx(120.0)
    assert m3.detected is False and m3.detection_delay_seconds is None

    delay_stats = compute_detection_delay_metrics(matches)
    assert delay_stats["total_events"] == 3
    assert delay_stats["detected_events"] == 2
    assert delay_stats["missed_events"] == 1
    assert delay_stats["event_detection_rate"] == pytest.approx(2 / 3, rel=1e-4)
    assert delay_stats["median_seconds"] == pytest.approx(120.0)


def test_false_alert_grouping_and_per_week_rate():
    # 7 days = 10080 minutes; test over 1440 windows (1 day = 1/7 week) or 60 windows
    events = [_event(1, 0, 60, label="NORMAL", severity="NONE")]
    # Two FP clusters: minutes [5, 6, 7] (gap<=300s -> 1 incident) and [30] (1 incident)
    preds = [_pred(m, m in (5, 6, 7, 30)) for m in range(60)]
    rows, _ = build_evaluation_dataset(preds, events, now_utc=_ts(100))
    cfg = EvaluationConfig(false_alert_gap_seconds=300)

    incidents = group_false_positive_incidents(rows, false_alert_gap_seconds=300)
    assert len(incidents) == 2
    assert incidents[0]["window_count"] == 3
    assert incidents[1]["window_count"] == 1

    fa = compute_false_alert_metrics(rows, config=cfg)
    assert fa["total_false_positive_windows"] == 4
    assert fa["total_false_positive_incidents"] == 2
    # 60 * 60s = 3600s; weeks = 3600 / 604800 -> rate = 2 / (3600/604800) = 336.0
    assert fa["false_alerts_per_website_week"] == pytest.approx(336.0, rel=1e-3)


def test_fault_category_evaluation_across_categories():
    events = [
        _event(1, 0, 10, label="NORMAL", severity="NONE"),
        _event(2, 10, 13, label="HIGH_LATENCY", severity="HIGH"),
        _event(3, 13, 16, label="HTTP_ERROR", severity="CRITICAL"),
        _event(4, 16, 18, label="SSL_ANOMALY", severity="HIGH"),
    ]
    preds = [
        *[_pred(m, False) for m in range(10)],
        *[_pred(m, True) for m in range(10, 16)],  # catches latency + http_error
        *[_pred(m, False) for m in range(16, 18)],  # misses SSL_ANOMALY
    ]
    rows, _ = build_evaluation_dataset(preds, events, now_utc=_ts(100))
    matches = match_predictions_to_events(rows, events, now_utc=_ts(100))
    cat_rep = evaluate_by_fault_category(rows, matches)

    assert cat_rep["HIGH_LATENCY"]["detected_events"] == 1
    assert cat_rep["HIGH_LATENCY"]["recall"] == pytest.approx(1.0)
    assert cat_rep["HTTP_ERROR"]["detected_events"] == 1
    assert cat_rep["SSL_ANOMALY"]["missed_events"] == 1
    assert cat_rep["SSL_ANOMALY"]["detection_rate"] == 0.0


def test_chronological_train_val_test_split_no_shuffle():
    records = [{"website_id": 1, "window_start": _ts(i)} for i in reversed(range(50))]
    train, val, test = chronological_train_val_test_split(
        records, train_ratio=0.6, val_ratio=0.2
    )
    assert len(train) == 30
    assert len(val) == 10
    assert len(test) == 10
    assert train[-1]["window_start"] < val[0]["window_start"]
    assert val[-1]["window_start"] < test[0]["window_start"]
