"""Event-Level Matching Policy & Detection Delay Alignment (Phase 7).

Window-level vs. Event-level evaluation:
- Window-level evaluation treats each monitoring window (e.g. 60s) independently
  for TP/TN/FP/FN classification metrics.
- Event-level evaluation treats each Phase 4 fault incident (`ChaosEvent`) as a
  single operational failure episode: an event is considered detected if at least
  one valid anomaly prediction falls within `[actual_start_time, effective_end]`
  for the matching website, where `effective_end = actual_end_time + tolerance`.
  By default, 1-to-1 greedy assignment prevents one prediction from satisfying
  multiple independent events.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from anomaly_detection.utils import ensure_utc
from evaluation.config import EvaluationConfig
from evaluation.dataset_builder import (
    EvaluationRow,
    NormalizedGroundTruthEvent,
    normalize_ground_truth_event,
)


@dataclass
class EventMatchResult:
    """Outcome of matching anomaly predictions against a single ground-truth event."""

    event_id: int | None
    fault_uuid: str | None
    website_id: int
    fault_category: str
    actual_start_time: datetime
    actual_end_time: datetime | None
    detected: bool
    first_detection_timestamp: datetime | None
    detection_delay_seconds: float | None
    matched_window_count: int


def match_predictions_to_events(
    evaluation_rows: Iterable[EvaluationRow],
    chaos_events: Iterable[Any],
    config: EvaluationConfig | None = None,
    now_utc: datetime | None = None,
) -> list[EventMatchResult]:
    """Match anomalous predictions against executed anomalous ground-truth events.

    Requirements enforced:
    - Matches only when website_id matches and window/prediction falls within
      `[actual_start_time, actual_end_time + tolerance]`.
    - Excludes `NORMAL` baseline events from fault event detection counts.
    - Prevents a single prediction from satisfying multiple independent events when
      `config.allow_multi_event_match` is False (default).
    - Records missed events with `detected=False` and `detection_delay_seconds=None`.
    """
    cfg = config or EvaluationConfig()
    ref_now = ensure_utc(now_utc or datetime.now(timezone.utc))
    tolerance = timedelta(seconds=cfg.event_match_tolerance_seconds)

    fault_events: list[NormalizedGroundTruthEvent] = []
    for raw_ev in chaos_events:
        ev = normalize_ground_truth_event(raw_ev)
        if ev is not None and ev.ground_truth_label != "NORMAL":
            fault_events.append(ev)

    fault_events.sort(key=lambda e: (e.actual_start_time, e.website_id))

    positive_preds = sorted(
        (r for r in evaluation_rows if r.predicted_anomaly),
        key=lambda r: (r.window_start, r.prediction_timestamp),
    )

    used_prediction_keys: set[tuple[int, datetime, int, str]] = set()
    event_matches: dict[int, list[EvaluationRow]] = {
        i: [] for i in range(len(fault_events))
    }

    # Pass 1: Match predictions strictly overlapping [actual_start_time, ev_end]
    # so a previous event's post-end tolerance tail never steals a prediction
    # that actually occurred during a subsequent fault event.
    for idx, ev in enumerate(fault_events):
        ev_end = ev.actual_end_time if ev.actual_end_time is not None else ref_now
        for row in positive_preds:
            if row.website_id != ev.website_id:
                continue
            pred_key = (
                row.website_id,
                row.window_start,
                row.window_duration,
                row.detection_method,
            )
            if not cfg.allow_multi_event_match and pred_key in used_prediction_keys:
                continue

            in_actual_window = (
                row.window_end > ev.actual_start_time and row.window_start < ev_end
            )
            ts_compatible = row.prediction_timestamp >= ev.actual_start_time
            if in_actual_window and ts_compatible:
                event_matches[idx].append(row)
                if not cfg.allow_multi_event_match:
                    used_prediction_keys.add(pred_key)

    # Pass 2: For events still unmatched, check post-end tolerance window
    if cfg.event_match_tolerance_seconds > 0:
        for idx, ev in enumerate(fault_events):
            if event_matches[idx]:
                continue
            ev_end = ev.actual_end_time if ev.actual_end_time is not None else ref_now
            effective_end = ev_end + tolerance
            for row in positive_preds:
                if row.website_id != ev.website_id:
                    continue
                pred_key = (
                    row.website_id,
                    row.window_start,
                    row.window_duration,
                    row.detection_method,
                )
                if not cfg.allow_multi_event_match and pred_key in used_prediction_keys:
                    continue

                in_tolerance_tail = (
                    row.window_start >= ev_end and row.window_start <= effective_end
                )
                ts_compatible = row.prediction_timestamp >= ev.actual_start_time
                if in_tolerance_tail and ts_compatible:
                    event_matches[idx].append(row)
                    if not cfg.allow_multi_event_match:
                        used_prediction_keys.add(pred_key)

    results: list[EventMatchResult] = []
    for idx, ev in enumerate(fault_events):
        matched_preds = event_matches[idx]
        if matched_preds:
            first_ts = min(p.prediction_timestamp for p in matched_preds)
            delay_sec = max(0.0, (first_ts - ev.actual_start_time).total_seconds())
            results.append(
                EventMatchResult(
                    event_id=ev.event_id,
                    fault_uuid=ev.fault_uuid,
                    website_id=ev.website_id,
                    fault_category=ev.ground_truth_label,
                    actual_start_time=ev.actual_start_time,
                    actual_end_time=ev.actual_end_time,
                    detected=True,
                    first_detection_timestamp=first_ts,
                    detection_delay_seconds=round(delay_sec, 4),
                    matched_window_count=len(matched_preds),
                )
            )
        else:
            results.append(
                EventMatchResult(
                    event_id=ev.event_id,
                    fault_uuid=ev.fault_uuid,
                    website_id=ev.website_id,
                    fault_category=ev.ground_truth_label,
                    actual_start_time=ev.actual_start_time,
                    actual_end_time=ev.actual_end_time,
                    detected=False,
                    first_detection_timestamp=None,
                    detection_delay_seconds=None,
                    matched_window_count=0,
                )
            )

    return results
