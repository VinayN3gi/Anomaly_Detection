"""Change-Point Detection using ruptures (Phase 6)."""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
import ruptures as rpt

from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.utils import (
    DetectorResult,
    classify_severity,
    ensure_utc,
    safe_float,
    to_feature_dict,
)


class ChangePointDetector:
    """Detects structural regime shifts in latency and failure-rate time series.

    Supports:
    - `mode="online"` (default for real-time engine): uses only observations with
      t <= current window_start (causal prefix).
    - `mode="retrospective"`: analyzes a complete historical window range to locate
      all structural change-point timestamps.
    """

    METHOD_NAME = "changepoint"
    MODEL_VERSION = "stat-ruptures-v1"

    def __init__(self, config: AnomalyDetectionConfig | None = None) -> None:
        self.config = config or AnomalyDetectionConfig()

    def _detect_series_changepoints(
        self,
        timestamps: list[Any],
        values: list[float],
    ) -> tuple[list[int], list[str], float]:
        """Run PELT on normalized series and filter trivial fluctuations."""
        cfg = self.config
        arr = np.asarray(values, dtype=float)
        std = float(np.std(arr))
        if std <= 1e-9:
            return [], [], 0.0

        norm = (arr - float(np.mean(arr))) / std
        algo = rpt.Pelt(model="rbf", min_size=cfg.changepoint_min_size).fit(norm)
        raw_bkps = algo.predict(pen=cfg.changepoint_penalty)
        # ruptures returns [..., len(arr)] where the last element is end-of-series
        candidate_indices = [idx for idx in raw_bkps if 0 < idx < len(arr)]

        significant_indices: list[int] = []
        change_timestamps: list[str] = []
        max_shift_ratio = 0.0

        prev_start = 0
        for idx in candidate_indices:
            left = arr[prev_start:idx]
            right = arr[idx:]
            if len(left) == 0 or len(right) == 0:
                continue
            left_mean = float(np.mean(left))
            right_mean = float(np.mean(right))
            denom = max(abs(left_mean), 1.0 if np.max(arr) > 2.0 else 0.05)
            shift_ratio = abs(right_mean - left_mean) / denom
            if shift_ratio >= cfg.changepoint_jump_ratio_threshold:
                significant_indices.append(idx)
                change_timestamps.append(ensure_utc(timestamps[idx]).isoformat())
                max_shift_ratio = max(max_shift_ratio, shift_ratio)
            prev_start = idx

        return significant_indices, change_timestamps, max_shift_ratio

    def detect(
        self,
        current_record: Any,
        history_records: Sequence[Any],
        mode: str = "online",
    ) -> DetectorResult:
        """Detect structural change points on latency and failure-rate series."""
        if mode not in ("online", "retrospective"):
            raise ValueError("mode must be 'online' or 'retrospective'.")

        curr = to_feature_dict(current_record)
        curr_ts = ensure_utc(curr["window_start"])
        cfg = self.config

        # Build deduplicated chronological sequence
        by_ts: dict[Any, dict[str, Any]] = {}
        for item in list(history_records) + [curr]:
            d = to_feature_dict(item)
            ts = ensure_utc(d["window_start"])
            if mode == "online" and ts > curr_ts:
                continue
            by_ts[ts] = d

        ordered = [by_ts[ts] for ts in sorted(by_ts.keys())]
        if len(ordered) < cfg.changepoint_min_observations:
            return DetectorResult(
                detection_method=self.METHOD_NAME,
                is_anomaly=False,
                severity="NONE",
                anomaly_score=None,
                detected_metrics=[],
                explanation=(
                    f"Insufficient observations ({len(ordered)} < "
                    f"{cfg.changepoint_min_observations}) for change-point detection."
                ),
                model_version=self.MODEL_VERSION,
                status="INSUFFICIENT_DATA",
                detector_metadata={
                    "mode": mode,
                    "observed_count": len(ordered),
                    "min_required": cfg.changepoint_min_observations,
                },
            )

        detected_metrics: list[str] = []
        all_change_timestamps: dict[str, list[str]] = {}
        max_shift = 0.0
        recent_change_detected = False
        recent_cutoff_idx = max(0, len(ordered) - cfg.changepoint_min_size - 1)

        for metric in ("mean_total_time_ms", "failure_rate"):
            ts_list = []
            val_list = []
            for d in ordered:
                v = safe_float(d.get(metric))
                if v is not None:
                    ts_list.append(d["window_start"])
                    val_list.append(v)

            if len(val_list) < cfg.changepoint_min_observations:
                continue

            indices, ch_ts, shift_ratio = self._detect_series_changepoints(
                ts_list, val_list
            )
            if indices:
                all_change_timestamps[metric] = ch_ts
                max_shift = max(max_shift, shift_ratio)
                # In online mode, flag anomaly if a change point occurred near the current tail;
                # in retrospective mode, any structural change point flags the analysis.
                if mode == "retrospective" or any(
                    idx >= recent_cutoff_idx for idx in indices
                ):
                    detected_metrics.append(metric)
                    recent_change_detected = True

        is_anomaly = recent_change_detected and len(detected_metrics) > 0
        severity = classify_severity(
            is_anomaly=is_anomaly,
            magnitude=min(5.0, max_shift * 3.0) if is_anomaly else 0.0,
            failure_rate=safe_float(curr.get("failure_rate")),
        )
        explanation = (
            f"Structural performance regime change detected ({mode} mode) in: "
            f"{', '.join(detected_metrics)}."
            if is_anomaly
            else f"No significant structural change points detected ({mode} mode)."
        )

        return DetectorResult(
            detection_method=self.METHOD_NAME,
            is_anomaly=is_anomaly,
            severity=severity,
            anomaly_score=round(max_shift, 4) if is_anomaly else 0.0,
            detected_metrics=detected_metrics,
            explanation=explanation,
            model_version=self.MODEL_VERSION,
            status="OK",
            detector_metadata={
                "mode": mode,
                "change_timestamps": all_change_timestamps,
                "observed_count": len(ordered),
                "penalty": cfg.changepoint_penalty,
            },
        )
