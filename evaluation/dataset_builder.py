"""Evaluation Dataset Construction, Normalization, and Chronological Splitting."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from anomaly_detection.utils import ensure_utc
from evaluation.config import EvaluationConfig

ACTIVE_FAULT_STATUSES: set[str] = {"RUNNING", "COMPLETED", "FAILED"}


@dataclass
class NormalizedPrediction:
    """Canonical prediction record normalized across Phase 6 detectors."""

    website_id: int
    prediction_timestamp: datetime
    window_start: datetime
    window_end: datetime
    window_duration: int
    detection_method: str
    model_version: str
    is_anomaly: bool
    anomaly_score: float | None
    severity: str
    is_retrospective: bool = False


@dataclass
class NormalizedGroundTruthEvent:
    """Canonical Phase 4 ground-truth fault event record."""

    event_id: int | None
    fault_uuid: str | None
    website_id: int
    fault_type: str
    ground_truth_label: str
    severity: str
    status: str
    actual_start_time: datetime
    actual_end_time: datetime | None


@dataclass
class EvaluationRow:
    """Aligned prediction + ground-truth observation for window-level evaluation."""

    website_id: int
    prediction_timestamp: datetime
    window_start: datetime
    window_end: datetime
    window_duration: int
    detection_method: str
    model_version: str
    predicted_anomaly: bool
    anomaly_score: float | None
    predicted_severity: str
    is_labeled: bool
    ground_truth_label: str | None
    ground_truth_anomaly: bool | None
    ground_truth_event_id: int | None
    fault_category: str | None
    actual_fault_start: datetime | None
    actual_fault_end: datetime | None
    overlapping_event_ids: list[int]
    is_retrospective: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize row into a JSON/DataFrame-friendly dictionary."""
        d = asdict(self)
        for key in (
            "prediction_timestamp",
            "window_start",
            "window_end",
            "actual_fault_start",
            "actual_fault_end",
        ):
            if d[key] is not None:
                d[key] = ensure_utc(d[key]).isoformat()
        return d


def _to_dict(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return dict(obj)
    if hasattr(obj, "to_dict"):
        return dict(obj.to_dict())
    raise TypeError(f"Unsupported record type: {type(obj)!r}")


def normalize_prediction_record(raw: Any) -> NormalizedPrediction:
    """Adapt ORM AnomalyDetection, DetectorResult, or dict into NormalizedPrediction."""
    if isinstance(raw, NormalizedPrediction):
        return raw
    d = _to_dict(raw)

    win_start = ensure_utc(d["window_start"])
    win_end = ensure_utc(d["window_end"])
    pred_ts = ensure_utc(
        d.get("detected_at") or d.get("prediction_timestamp") or win_end
    )
    method = str(d.get("detection_method") or "unknown")
    meta = d.get("detector_metadata") or {}
    is_retro = bool(
        d.get("is_retrospective")
        or (method == "changepoint" and meta.get("mode") == "retrospective")
    )
    score_raw = d.get("anomaly_score")
    score = float(score_raw) if score_raw is not None else None

    return NormalizedPrediction(
        website_id=int(d["website_id"]),
        prediction_timestamp=pred_ts,
        window_start=win_start,
        window_end=win_end,
        window_duration=int(d.get("window_duration") or 60),
        detection_method=method,
        model_version=str(d.get("model_version") or "v1"),
        is_anomaly=bool(d.get("is_anomaly", False)),
        anomaly_score=score,
        severity=str(d.get("severity") or "NONE").upper(),
        is_retrospective=is_retro,
    )


def normalize_ground_truth_event(raw: Any) -> NormalizedGroundTruthEvent | None:
    """Normalize a Phase 4 ChaosEvent into NormalizedGroundTruthEvent if executed."""
    if isinstance(raw, NormalizedGroundTruthEvent):
        return raw
    d = _to_dict(raw)
    status = str(d.get("status") or "").upper()
    if status not in ACTIVE_FAULT_STATUSES:
        return None
    raw_start = d.get("actual_start_time")
    if raw_start is None:
        return None
    raw_end = d.get("actual_end_time")
    return NormalizedGroundTruthEvent(
        event_id=int(d["id"]) if d.get("id") is not None else None,
        fault_uuid=d.get("fault_uuid"),
        website_id=int(d["website_id"]),
        fault_type=str(d.get("fault_type") or "unknown"),
        ground_truth_label=str(d.get("ground_truth_label") or "UNKNOWN").upper(),
        severity=str(d.get("severity") or "MEDIUM").upper(),
        status=status,
        actual_start_time=ensure_utc(raw_start),
        actual_end_time=ensure_utc(raw_end) if raw_end is not None else None,
    )


def _select_primary_event(
    events: list[NormalizedGroundTruthEvent],
    config: EvaluationConfig,
) -> NormalizedGroundTruthEvent:
    """Select one primary event when multiple ground-truth events overlap a window."""
    anomalous = [e for e in events if e.ground_truth_label != "NORMAL"]
    candidates = anomalous if anomalous else events
    if config.overlap_policy == "earliest_start":
        return min(candidates, key=lambda e: e.actual_start_time)
    return max(
        candidates,
        key=lambda e: (
            config.severity_rank.get(e.severity, 2),
            -e.actual_start_time.timestamp(),
        ),
    )


def build_evaluation_dataset(
    predictions: Iterable[Any],
    chaos_events: Iterable[Any] | None = None,
    feature_windows: Iterable[Any] | None = None,
    start_time: datetime | str | None = None,
    end_time: datetime | str | None = None,
    config: EvaluationConfig | None = None,
    now_utc: datetime | None = None,
) -> tuple[list[EvaluationRow], dict[str, Any]]:
    """Construct deduplicated, chronologically ordered EvaluationRow dataset.

    Rules:
    - Aligns predictions and Phase 4 ground-truth events by website_id and UTC interval.
    - Respects actual_start_time and actual_end_time (never planned timestamps).
    - Handles overlapping events using `config.overlap_policy`.
    - Supports unlabeled periods WITHOUT ever auto-labeling them as NORMAL.
    - Excludes incomplete windows (window_end > now_utc) when configured.
    - Deduplicates by (website_id, window_start, window_duration, detection_method, model_version).
    """
    cfg = config or EvaluationConfig()
    cfg.validate()
    ref_now = ensure_utc(now_utc or datetime.now(timezone.utc))
    start_dt = ensure_utc(start_time) if start_time is not None else None
    end_dt = ensure_utc(end_time) if end_time is not None else None

    norm_events: list[NormalizedGroundTruthEvent] = []
    for raw_ev in chaos_events or []:
        ev = normalize_ground_truth_event(raw_ev)
        if ev is not None:
            norm_events.append(ev)

    # Optional fallback lookup from Phase 5 feature_windows (strictly explicit labels only)
    feature_label_map: dict[tuple[int, datetime, int], dict[str, Any]] = {}
    for raw_feat in feature_windows or []:
        fd = _to_dict(raw_feat)
        if fd.get("is_anomalous") is not None:
            key = (
                int(fd["website_id"]),
                ensure_utc(fd["window_start"]),
                int(fd.get("window_duration") or 60),
            )
            feature_label_map[key] = {
                "label": fd.get("primary_ground_truth_label"),
                "is_anomalous": bool(fd["is_anomalous"]),
            }

    seen_keys: set[tuple[int, datetime, int, str, str]] = set()
    rows: list[EvaluationRow] = []
    excluded_incomplete = 0
    excluded_out_of_range = 0
    duplicates_dropped = 0

    for raw_pred in predictions:
        pred = normalize_prediction_record(raw_pred)
        if pred.window_end <= pred.window_start:
            excluded_incomplete += 1
            continue
        if cfg.exclude_incomplete_windows and pred.window_end > ref_now:
            excluded_incomplete += 1
            continue
        if start_dt is not None and pred.window_start < start_dt:
            excluded_out_of_range += 1
            continue
        if end_dt is not None and pred.window_end > end_dt:
            excluded_out_of_range += 1
            continue

        dedup_key = (
            pred.website_id,
            pred.window_start,
            pred.window_duration,
            pred.detection_method,
            pred.model_version,
        )
        if dedup_key in seen_keys:
            duplicates_dropped += 1
            continue
        seen_keys.add(dedup_key)

        overlapping = [
            ev
            for ev in norm_events
            if ev.website_id == pred.website_id
            and ev.actual_start_time < pred.window_end
            and (ev.actual_end_time is None or ev.actual_end_time > pred.window_start)
        ]

        if overlapping:
            primary = _select_primary_event(overlapping, cfg)
            is_labeled = True
            gt_label = primary.ground_truth_label
            gt_anom = primary.ground_truth_label != "NORMAL"
            gt_event_id = primary.event_id
            fault_cat = primary.ground_truth_label
            fault_start = primary.actual_start_time
            fault_end = primary.actual_end_time
            overlap_ids = [ev.event_id for ev in overlapping if ev.event_id is not None]
        else:
            feat_meta = feature_label_map.get(
                (pred.website_id, pred.window_start, pred.window_duration)
            )
            if feat_meta is not None and feat_meta["label"] is not None:
                is_labeled = True
                gt_label = str(feat_meta["label"]).upper()
                gt_anom = bool(feat_meta["is_anomalous"])
                gt_event_id = None
                fault_cat = gt_label
                fault_start = None
                fault_end = None
                overlap_ids = []
            else:
                # Never auto-label unknown periods as NORMAL
                is_labeled = False
                gt_label = None
                gt_anom = None
                gt_event_id = None
                fault_cat = None
                fault_start = None
                fault_end = None
                overlap_ids = []

        rows.append(
            EvaluationRow(
                website_id=pred.website_id,
                prediction_timestamp=pred.prediction_timestamp,
                window_start=pred.window_start,
                window_end=pred.window_end,
                window_duration=pred.window_duration,
                detection_method=pred.detection_method,
                model_version=pred.model_version,
                predicted_anomaly=pred.is_anomaly,
                anomaly_score=pred.anomaly_score,
                predicted_severity=pred.severity,
                is_labeled=is_labeled,
                ground_truth_label=gt_label,
                ground_truth_anomaly=gt_anom,
                ground_truth_event_id=gt_event_id,
                fault_category=fault_cat,
                actual_fault_start=fault_start,
                actual_fault_end=fault_end,
                overlapping_event_ids=overlap_ids,
                is_retrospective=pred.is_retrospective,
            )
        )

    rows.sort(
        key=lambda r: (
            r.window_start,
            r.website_id,
            r.detection_method,
            r.model_version,
        )
    )
    labeled_count = sum(1 for r in rows if r.is_labeled)
    summary = {
        "total_rows": len(rows),
        "labeled_rows": labeled_count,
        "unlabeled_rows": len(rows) - labeled_count,
        "excluded_incomplete": excluded_incomplete,
        "excluded_out_of_range": excluded_out_of_range,
        "duplicates_dropped": duplicates_dropped,
    }
    return rows, summary


def chronological_train_val_test_split(
    records: Sequence[Any],
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Split time-series records chronologically into train / validation / test sets.

    Never shuffles records randomly; sorts strictly by (window_start, website_id)
    so validation and test sets are always strictly in the future relative to train.
    """
    test_ratio = round(1.0 - train_ratio - val_ratio, 6)
    if train_ratio <= 0 or val_ratio < 0 or test_ratio <= 0:
        raise ValueError("Invalid split ratios: train and test must be > 0.")

    dicts = [_to_dict(r) for r in records]
    dicts.sort(
        key=lambda d: (ensure_utc(d["window_start"]), int(d.get("website_id", 0)))
    )
    n = len(dicts)
    if n < 3:
        raise ValueError(f"Need at least 3 records for train/val/test split (got {n}).")

    train_end = max(1, min(n - 2, int(n * train_ratio)))
    val_end = max(train_end + 1, min(n - 1, train_end + int(n * val_ratio)))
    if val_ratio == 0:
        val_end = train_end

    return dicts[:train_end], dicts[train_end:val_end], dicts[val_end:]
