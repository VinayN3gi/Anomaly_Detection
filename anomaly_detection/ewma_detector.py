"""EWMA-Based Anomaly Detector for Spikes and Gradual Drift (Phase 6)."""

from __future__ import annotations

from typing import Any, Sequence

from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.utils import (
    DetectorResult,
    build_ground_explanation,
    classify_severity,
    ensure_utc,
    safe_float,
    to_feature_dict,
)


class EWMADetector:
    """Detects sudden spikes and gradual drift against Phase 5 causal EWMA baselines."""

    METHOD_NAME = "ewma"
    MODEL_VERSION = "stat-ewma-v1"

    def __init__(self, config: AnomalyDetectionConfig | None = None) -> None:
        self.config = config or AnomalyDetectionConfig()

    def detect(
        self,
        current_record: Any,
        history_records: Sequence[Any] | None = None,
    ) -> DetectorResult:
        """Compare current metrics against causal EWMA baselines."""
        curr = to_feature_dict(current_record)
        curr_ts = ensure_utc(curr["window_start"])
        cfg = self.config

        # Use strictly prior EWMA as baseline when available so current spike
        # is compared against the pre-spike smoothed state; fall back to current row EWMA.
        prior = [
            to_feature_dict(r)
            for r in (history_records or [])
            if ensure_utc(to_feature_dict(r)["window_start"]) < curr_ts
        ]
        prior.sort(key=lambda d: ensure_utc(d["window_start"]))
        prev_row = prior[-1] if prior else None

        detected_metrics: list[str] = []
        deviations: dict[str, dict[str, float]] = {}
        notes: list[str] = []
        max_magnitude = 0.0

        # 1. Total response latency vs EWMA baseline
        curr_total = safe_float(curr.get("mean_total_time_ms"))
        base_total = (
            safe_float(prev_row.get("ewma_total_time_ms")) if prev_row else None
        )
        if base_total is None:
            base_total = safe_float(curr.get("ewma_total_time_ms"))

        if curr_total is not None and base_total is not None and base_total > 0.0:
            ratio = curr_total / base_total
            delta = curr_total - base_total
            deviations["mean_total_time_ms"] = {
                "current": round(curr_total, 4),
                "ewma_baseline": round(base_total, 4),
                "ratio": round(ratio, 4),
                "delta_ms": round(delta, 4),
            }
            if (
                ratio >= cfg.ewma_latency_ratio_threshold
                and delta >= cfg.ewma_latency_min_abs_delta_ms
            ):
                detected_metrics.append("mean_total_time_ms")
                max_magnitude = max(max_magnitude, ratio * 2.0)
                notes.append(
                    f"Total response latency ({curr_total:.1f} ms) spiked "
                    f"{ratio:.2f}x above EWMA baseline ({base_total:.1f} ms)."
                )

        # 2. TTFB vs EWMA baseline
        curr_ttfb = safe_float(curr.get("mean_ttfb_ms"))
        base_ttfb = safe_float(prev_row.get("ewma_ttfb_ms")) if prev_row else None
        if base_ttfb is None:
            base_ttfb = safe_float(curr.get("ewma_ttfb_ms"))

        if curr_ttfb is not None and base_ttfb is not None and base_ttfb > 0.0:
            ratio = curr_ttfb / base_ttfb
            delta = curr_ttfb - base_ttfb
            deviations["mean_ttfb_ms"] = {
                "current": round(curr_ttfb, 4),
                "ewma_baseline": round(base_ttfb, 4),
                "ratio": round(ratio, 4),
                "delta_ms": round(delta, 4),
            }
            if (
                ratio >= cfg.ewma_latency_ratio_threshold
                and delta >= cfg.ewma_latency_min_abs_delta_ms
            ):
                detected_metrics.append("mean_ttfb_ms")
                max_magnitude = max(max_magnitude, ratio * 2.0)
                notes.append(
                    f"TTFB ({curr_ttfb:.1f} ms) deviated {ratio:.2f}x above "
                    f"EWMA baseline ({base_ttfb:.1f} ms)."
                )

        # 3. Failure rate vs EWMA failure baseline
        curr_fail = safe_float(curr.get("failure_rate"))
        base_fail = safe_float(prev_row.get("ewma_failure_rate")) if prev_row else None
        if base_fail is None:
            base_fail = safe_float(curr.get("ewma_failure_rate"))

        if curr_fail is not None and base_fail is not None:
            fail_delta = curr_fail - base_fail
            deviations["failure_rate"] = {
                "current": round(curr_fail, 4),
                "ewma_baseline": round(base_fail, 4),
                "delta": round(fail_delta, 4),
            }
            if fail_delta >= cfg.ewma_failure_delta_threshold:
                detected_metrics.append("failure_rate")
                max_magnitude = max(max_magnitude, 3.0 + fail_delta * 5.0)
                notes.append(
                    f"Failure rate ({curr_fail:.2%}) rose significantly above "
                    f"EWMA baseline ({base_fail:.2%})."
                )

        # 4. Gradual response-time degradation (sustained EWMA drift + streak)
        streak = int(curr.get("consecutive_latency_increases") or 0)
        if streak >= cfg.ewma_gradual_increase_streak and len(prior) >= 3:
            earliest_ewma = safe_float(
                prior[-min(len(prior), streak)].get("ewma_total_time_ms")
            )
            curr_ewma = safe_float(curr.get("ewma_total_time_ms"))
            if (
                earliest_ewma is not None
                and curr_ewma is not None
                and earliest_ewma > 0
                and (curr_ewma / earliest_ewma) >= 1.25
                and (curr_ewma - earliest_ewma) >= cfg.ewma_latency_min_abs_delta_ms
            ):
                if "consecutive_latency_increases" not in detected_metrics:
                    detected_metrics.append("consecutive_latency_increases")
                max_magnitude = max(max_magnitude, 2.8)
                notes.append(
                    f"Gradual response-time degradation detected over {streak} "
                    f"consecutive windows (EWMA {earliest_ewma:.1f} -> {curr_ewma:.1f} ms)."
                )

        if not deviations:
            return DetectorResult(
                detection_method=self.METHOD_NAME,
                is_anomaly=False,
                severity="NONE",
                anomaly_score=None,
                detected_metrics=[],
                explanation="Insufficient EWMA baseline metrics in feature record.",
                model_version=self.MODEL_VERSION,
                status="INSUFFICIENT_DATA",
                detector_metadata={"alpha": cfg.ewma_alpha},
            )

        is_anomaly = len(detected_metrics) > 0
        severity = classify_severity(
            is_anomaly=is_anomaly,
            magnitude=max_magnitude,
            failure_rate=curr_fail,
            http_error_rate=safe_float(curr.get("http_error_rate")),
        )
        explanation = (
            " ".join(notes) if is_anomaly else build_ground_explanation([], False)
        )

        return DetectorResult(
            detection_method=self.METHOD_NAME,
            is_anomaly=is_anomaly,
            severity=severity,
            anomaly_score=round(max_magnitude, 4) if is_anomaly else 0.0,
            detected_metrics=detected_metrics,
            explanation=explanation,
            model_version=self.MODEL_VERSION,
            status="OK",
            detector_metadata={
                "alpha": cfg.ewma_alpha,
                "deviations": deviations,
            },
        )
