"""Causal Rolling Z-Score Anomaly Detector (Phase 6)."""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np

from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.utils import (
    DetectorResult,
    build_ground_explanation,
    classify_severity,
    ensure_utc,
    safe_float,
    to_feature_dict,
)


class RollingZScoreDetector:
    """Statistical Z-score detector using strictly causal historical observations.

    Formula: Z = (X - mu) / sigma
    - Uses precomputed Phase 5 `latency_rolling_zscore` when available.
    - Computes causal Z-scores across multiple metrics using ONLY observations
      strictly prior to `window_start` (t < t_curr), avoiding future-data leakage.
    - Handles zero standard deviation and insufficient historical observations cleanly.
    """

    METHOD_NAME = "rolling_zscore"
    MODEL_VERSION = "stat-zscore-v1"

    def __init__(self, config: AnomalyDetectionConfig | None = None) -> None:
        self.config = config or AnomalyDetectionConfig()

    def detect(
        self,
        current_record: Any,
        history_records: Sequence[Any] | None = None,
    ) -> DetectorResult:
        """Run rolling Z-score detection on `current_record` given causal history."""
        curr = to_feature_dict(current_record)
        curr_ts = ensure_utc(curr["window_start"])
        cfg = self.config

        # Strictly causal prior records: t < curr_ts
        prior: list[dict[str, Any]] = []
        for item in history_records or []:
            d = to_feature_dict(item)
            if ensure_utc(d["window_start"]) < curr_ts:
                prior.append(d)
        prior.sort(key=lambda d: ensure_utc(d["window_start"]))

        zscores: dict[str, float] = {}
        flagged_metrics: list[str] = []
        zero_std_metrics: list[str] = []
        insufficient_metrics: list[str] = []
        notes: list[str] = []

        # 1. Include precomputed Phase 5 causal latency_rolling_zscore
        p5_z = safe_float(curr.get("latency_rolling_zscore"))
        if p5_z is not None:
            zscores["mean_total_time_ms"] = round(p5_z, 4)
            if abs(p5_z) >= cfg.zscore_threshold:
                flagged_metrics.append("mean_total_time_ms")
                notes.append(
                    f"Total response latency Z-score ({p5_z:.2f}) exceeded "
                    f"threshold ({cfg.zscore_threshold:.2f})."
                )

        # 2. Compute causal Z-scores for configured metrics
        for metric in cfg.zscore_metrics:
            if metric in zscores:
                continue
            curr_val = safe_float(curr.get(metric))
            if curr_val is None:
                continue

            hist_vals = [
                v
                for v in (safe_float(p.get(metric)) for p in prior)
                if v is not None
            ]
            if len(hist_vals) < cfg.zscore_min_history:
                insufficient_metrics.append(metric)
                continue

            arr = np.asarray(hist_vals, dtype=float)
            mu = float(np.mean(arr))
            sigma = float(np.std(arr, ddof=1)) if len(arr) >= 2 else 0.0

            if sigma <= 1e-9:
                zero_std_metrics.append(metric)
                continue

            z = (curr_val - mu) / sigma
            zscores[metric] = round(z, 4)
            if abs(z) >= cfg.zscore_threshold:
                flagged_metrics.append(metric)
                notes.append(
                    f"{metric} Z-score ({z:.2f}) deviated from historical mean "
                    f"({mu:.2f} +/- {sigma:.2f})."
                )

        # Determine if overall status is insufficient data
        if not zscores and len(prior) < cfg.zscore_min_history:
            return DetectorResult(
                detection_method=self.METHOD_NAME,
                is_anomaly=False,
                severity="NONE",
                anomaly_score=None,
                detected_metrics=[],
                explanation=(
                    f"Insufficient historical windows ({len(prior)} < "
                    f"{cfg.zscore_min_history}) for causal rolling Z-score detection."
                ),
                model_version=self.MODEL_VERSION,
                status="INSUFFICIENT_DATA",
                detector_metadata={
                    "prior_window_count": len(prior),
                    "min_required": cfg.zscore_min_history,
                    "insufficient_metrics": insufficient_metrics,
                },
            )

        max_abs_z = max((abs(v) for v in zscores.values()), default=0.0)
        is_anomaly = len(flagged_metrics) > 0
        severity = classify_severity(
            is_anomaly=is_anomaly,
            magnitude=max_abs_z,
            failure_rate=safe_float(curr.get("failure_rate")),
            http_error_rate=safe_float(curr.get("http_error_rate")),
        )
        explanation = (
            " ".join(notes)
            if is_anomaly
            else build_ground_explanation([], False)
        )

        return DetectorResult(
            detection_method=self.METHOD_NAME,
            is_anomaly=is_anomaly,
            severity=severity,
            anomaly_score=round(max_abs_z, 4),
            detected_metrics=flagged_metrics,
            explanation=explanation,
            model_version=self.MODEL_VERSION,
            status="OK",
            detector_metadata={
                "zscores": zscores,
                "zscore_threshold": cfg.zscore_threshold,
                "prior_window_count": len(prior),
                "zero_std_metrics": zero_std_metrics,
                "insufficient_metrics": insufficient_metrics,
            },
        )
