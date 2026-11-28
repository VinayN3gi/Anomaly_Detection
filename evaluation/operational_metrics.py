"""Operational Evaluation Metrics: Detection Delay, False Alerts/Week, Coverage."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Sequence

import numpy as np

from evaluation.config import EvaluationConfig
from evaluation.dataset_builder import EvaluationRow
from evaluation.event_matching import EventMatchResult

SECONDS_PER_WEEK = 7.0 * 24.0 * 3600.0


def _delay_stats(delays: list[float]) -> dict[str, float | int | None]:
    if not delays:
        return {
            "count": 0,
            "mean_seconds": None,
            "median_seconds": None,
            "p95_seconds": None,
            "max_seconds": None,
        }
    arr = np.asarray(delays, dtype=float)
    return {
        "count": int(len(arr)),
        "mean_seconds": round(float(np.mean(arr)), 4),
        "median_seconds": round(float(np.median(arr)), 4),
        "p95_seconds": round(float(np.percentile(arr, 95)), 4),
        "max_seconds": round(float(np.max(arr)), 4),
    }


def compute_detection_delay_metrics(
    match_results: Sequence[EventMatchResult],
) -> dict[str, Any]:
    """Compute overall and per-fault-category detection delay statistics."""
    total_events = len(match_results)
    detected = [m for m in match_results if m.detected]
    missed = [m for m in match_results if not m.detected]
    delays = [
        float(m.detection_delay_seconds)
        for m in detected
        if m.detection_delay_seconds is not None
    ]

    by_category: dict[str, list[EventMatchResult]] = defaultdict(list)
    for m in match_results:
        by_category[m.fault_category].append(m)

    cat_summary: dict[str, Any] = {}
    for cat, items in sorted(by_category.items()):
        cat_det = [i for i in items if i.detected]
        cat_delays = [
            float(i.detection_delay_seconds)
            for i in cat_det
            if i.detection_delay_seconds is not None
        ]
        cat_summary[cat] = {
            "total_events": len(items),
            "detected_events": len(cat_det),
            "missed_events": len(items) - len(cat_det),
            "event_detection_rate": (
                round(len(cat_det) / len(items), 6) if items else 0.0
            ),
            **_delay_stats(cat_delays),
        }

    event_detection_rate = (
        round(len(detected) / total_events, 6) if total_events > 0 else 0.0
    )
    overall = _delay_stats(delays)
    return {
        "total_events": total_events,
        "detected_events": len(detected),
        "missed_events": len(missed),
        "event_detection_rate": event_detection_rate,
        **overall,
        "by_fault_category": cat_summary,
    }


def group_false_positive_incidents(
    rows: Sequence[EvaluationRow],
    false_alert_gap_seconds: int = 300,
) -> list[dict[str, Any]]:
    """Group consecutive false-positive detections per website into incidents."""
    fps = sorted(
        (
            r
            for r in rows
            if r.is_labeled
            and r.ground_truth_anomaly is False
            and r.predicted_anomaly is True
        ),
        key=lambda r: (r.website_id, r.window_start),
    )
    if not fps:
        return []

    incidents: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for row in fps:
        if (
            current is not None
            and current["website_id"] == row.website_id
            and (row.window_start - current["end"]).total_seconds()
            <= false_alert_gap_seconds
        ):
            current["end"] = max(current["end"], row.window_end)
            current["window_count"] += 1
        else:
            if current is not None:
                incidents.append(current)
            current = {
                "website_id": row.website_id,
                "start": row.window_start,
                "end": row.window_end,
                "window_count": 1,
            }

    if current is not None:
        incidents.append(current)
    return incidents


def compute_false_alert_metrics(
    rows: Sequence[EvaluationRow],
    config: EvaluationConfig | None = None,
) -> dict[str, Any]:
    """Compute false-positive incidents and false alerts per monitored website-week."""
    cfg = config or EvaluationConfig()
    labeled = [r for r in rows if r.is_labeled]
    incidents = group_false_positive_incidents(
        labeled, false_alert_gap_seconds=cfg.false_alert_gap_seconds
    )

    by_site_seconds: dict[int, float] = defaultdict(float)
    for r in labeled:
        by_site_seconds[r.website_id] += float(r.window_duration)

    total_website_weeks = sum(
        secs / SECONDS_PER_WEEK for secs in by_site_seconds.values()
    )
    total_incidents = len(incidents)
    fp_per_website_week = (
        round(total_incidents / total_website_weeks, 4)
        if total_website_weeks > 0
        else 0.0
    )

    # Average false alerts per week across websites with monitored labeled duration
    site_rates: list[float] = []
    incidents_by_site: dict[int, int] = defaultdict(int)
    for inc in incidents:
        incidents_by_site[inc["website_id"]] += 1

    for site_id, secs in by_site_seconds.items():
        weeks = secs / SECONDS_PER_WEEK
        if weeks > 0:
            site_rates.append(incidents_by_site[site_id] / weeks)

    avg_false_alerts_per_week = (
        round(float(np.mean(site_rates)), 4) if site_rates else 0.0
    )

    return {
        "total_false_positive_windows": sum(
            1
            for r in labeled
            if r.ground_truth_anomaly is False and r.predicted_anomaly is True
        ),
        "total_false_positive_incidents": total_incidents,
        "monitored_website_weeks": round(total_website_weeks, 6),
        "false_alerts_per_website_week": fp_per_website_week,
        "average_false_alerts_per_week": avg_false_alerts_per_week,
        "grouping_gap_seconds": cfg.false_alert_gap_seconds,
    }


def compute_coverage_metrics(
    rows: Sequence[EvaluationRow],
    total_candidate_windows: int | None = None,
) -> dict[str, Any]:
    """Compute label and prediction evaluation coverage without hiding gaps."""
    total_rows = len(rows)
    labeled_rows = sum(1 for r in rows if r.is_labeled)
    unlabeled_rows = total_rows - labeled_rows
    denom = (
        total_candidate_windows if total_candidate_windows is not None else total_rows
    )

    label_coverage = round(labeled_rows / total_rows, 6) if total_rows > 0 else 0.0
    eval_coverage = round(labeled_rows / denom, 6) if denom > 0 else 0.0

    return {
        "total_prediction_windows": total_rows,
        "total_candidate_windows": denom,
        "labeled_windows": labeled_rows,
        "unlabeled_windows": unlabeled_rows,
        "label_coverage": label_coverage,
        "evaluation_coverage": eval_coverage,
    }


def compute_operational_metrics(
    rows: Sequence[EvaluationRow],
    match_results: Sequence[EventMatchResult],
    config: EvaluationConfig | None = None,
    total_candidate_windows: int | None = None,
) -> dict[str, Any]:
    """Compute all Phase 7 operational evaluation metrics."""
    delay_metrics = compute_detection_delay_metrics(match_results)
    false_alert_metrics = compute_false_alert_metrics(rows, config=config)
    coverage_metrics = compute_coverage_metrics(
        rows, total_candidate_windows=total_candidate_windows
    )
    return {
        "detection_delay": delay_metrics,
        "false_alerts": false_alert_metrics,
        "coverage": coverage_metrics,
        "event_detection_rate": delay_metrics["event_detection_rate"],
        "false_alerts_per_website_week": false_alert_metrics[
            "false_alerts_per_website_week"
        ],
        "median_detection_delay_seconds": delay_metrics["median_seconds"],
        "p95_detection_delay_seconds": delay_metrics["p95_seconds"],
        "evaluation_coverage": coverage_metrics["evaluation_coverage"],
    }
