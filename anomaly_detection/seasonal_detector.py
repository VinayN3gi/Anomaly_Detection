"""STL-Based Seasonal Anomaly Detector using statsmodels (Phase 6)."""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
import pandas as pd
from statsmodels.tsa.seasonal import STL

from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.utils import (
    DetectorResult,
    classify_severity,
    ensure_utc,
    safe_float,
    to_feature_dict,
)


class STLSeasonalDetector:
    """Decomposes latency time series into trend, seasonal, and residual components.

    Supports causal backtesting (inspecting only windows with t <= target timestamp)
    and handles missing/irregular intervals via chronological reindexing + linear
    interpolation on internal gaps only.
    """

    METHOD_NAME = "stl_seasonal"
    MODEL_VERSION = "stat-stl-v1"

    def __init__(self, config: AnomalyDetectionConfig | None = None) -> None:
        self.config = config or AnomalyDetectionConfig()

    def detect(
        self,
        current_record: Any,
        history_records: Sequence[Any],
        metric: str = "mean_total_time_ms",
    ) -> DetectorResult:
        """Run causal STL decomposition up to `current_record` and evaluate its residual."""
        curr = to_feature_dict(current_record)
        curr_ts = ensure_utc(curr["window_start"])
        cfg = self.config

        # Strictly causal series: include current and past observations only (t <= curr_ts)
        combined: dict[Any, float] = {}
        for item in list(history_records) + [curr]:
            d = to_feature_dict(item)
            ts = ensure_utc(d["window_start"])
            if ts > curr_ts:
                continue
            val = safe_float(d.get(metric))
            if val is not None:
                combined[ts] = val

        ordered_items = sorted(combined.items(), key=lambda kv: kv[0])
        min_obs = max(cfg.stl_min_observations, 2 * cfg.stl_period)

        if len(ordered_items) < min_obs or curr_ts not in combined:
            return DetectorResult(
                detection_method=self.METHOD_NAME,
                is_anomaly=False,
                severity="NONE",
                anomaly_score=None,
                detected_metrics=[],
                explanation=(
                    f"Insufficient historical observations ({len(ordered_items)} < "
                    f"{min_obs}) for STL seasonal decomposition (period={cfg.stl_period})."
                ),
                model_version=self.MODEL_VERSION,
                status="INSUFFICIENT_DATA",
                detector_metadata={
                    "observed_count": len(ordered_items),
                    "min_required": min_obs,
                    "period": cfg.stl_period,
                    "metric": metric,
                },
            )

        # Handle irregular intervals cleanly on a regular step index if needed
        timestamps = [kv[0] for kv in ordered_items]
        values = [kv[1] for kv in ordered_items]
        win_dur = int(curr.get("window_duration") or 60)

        idx = pd.DatetimeIndex(timestamps)
        series = pd.Series(values, index=idx)
        regular_idx = pd.date_range(
            start=timestamps[0], end=curr_ts, freq=f"{win_dur}s"
        )
        # Only reindex if grid size is reasonable (avoid huge memory on multi-month gaps)
        if len(regular_idx) <= max(len(ordered_items) * 3, 500):
            series = series.reindex(regular_idx).interpolate(
                method="linear", limit_direction="both"
            )

        stl = STL(series, period=cfg.stl_period, robust=True)
        res = stl.fit()

        resid = np.asarray(res.resid, dtype=float)
        curr_resid = float(resid[-1])
        prior_resid = resid[:-1]

        # Robust scale estimate (MAD -> sigma equivalent) with fallback to std
        med = float(np.median(prior_resid))
        mad = float(np.median(np.abs(prior_resid - med)))
        scale = 1.4826 * mad
        if scale <= 1e-6:
            scale = float(np.std(prior_resid, ddof=1)) if len(prior_resid) >= 2 else 0.0

        if scale <= 1e-9:
            return DetectorResult(
                detection_method=self.METHOD_NAME,
                is_anomaly=False,
                severity="NONE",
                anomaly_score=0.0,
                detected_metrics=[],
                explanation="Seasonal residuals have near-zero variance; no anomaly flagged.",
                model_version=self.MODEL_VERSION,
                status="OK",
                detector_metadata={
                    "period": cfg.stl_period,
                    "metric": metric,
                    "residual": round(curr_resid, 4),
                    "trend": round(float(res.trend.iloc[-1]), 4),
                    "seasonal": round(float(res.seasonal.iloc[-1]), 4),
                },
            )

        resid_z = (curr_resid - med) / scale
        is_anomaly = abs(resid_z) >= cfg.stl_residual_zscore_threshold
        severity = classify_severity(
            is_anomaly=is_anomaly,
            magnitude=abs(resid_z),
            failure_rate=safe_float(curr.get("failure_rate")),
        )
        explanation = (
            f"STL seasonal residual for {metric} (z={resid_z:.2f}, "
            f"residual={curr_resid:.2f} ms) deviated from recurring pattern."
            if is_anomaly
            else f"Observed {metric} aligns with STL trend and seasonal pattern."
        )

        return DetectorResult(
            detection_method=self.METHOD_NAME,
            is_anomaly=is_anomaly,
            severity=severity,
            anomaly_score=round(abs(resid_z), 4),
            detected_metrics=[metric] if is_anomaly else [],
            explanation=explanation,
            model_version=self.MODEL_VERSION,
            status="OK",
            detector_metadata={
                "period": cfg.stl_period,
                "metric": metric,
                "residual": round(curr_resid, 4),
                "residual_zscore": round(resid_z, 4),
                "trend": round(float(res.trend.iloc[-1]), 4),
                "seasonal": round(float(res.seasonal.iloc[-1]), 4),
                "observed_count": len(ordered_items),
            },
        )
