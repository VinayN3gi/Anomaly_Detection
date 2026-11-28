"""Unit tests for Phase 6 statistical, rule-based, STL, and change-point detectors."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import math

from anomaly_detection.changepoint_detector import ChangePointDetector
from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.ewma_detector import EWMADetector
from anomaly_detection.seasonal_detector import STLSeasonalDetector
from anomaly_detection.threshold_detector import StaticThresholdDetector
from anomaly_detection.zscore_detector import RollingZScoreDetector


def _feature_win(
    idx: int = 0,
    website_id: int = 1,
    mean_total_time_ms: float | None = 120.0,
    p95_total_time_ms: float | None = 150.0,
    mean_ttfb_ms: float | None = 60.0,
    mean_dns_lookup_ms: float | None = 8.0,
    mean_tcp_connect_ms: float | None = 15.0,
    mean_tls_handshake_ms: float | None = 25.0,
    failure_rate: float = 0.0,
    http_error_rate: float = 0.0,
    http_5xx_count: int = 0,
    http_4xx_count: int = 0,
    probe_count: int = 10,
    dns_failure_count: int = 0,
    min_ssl_expiry_days: int | None = 90,
    ssl_anomaly_count: int = 0,
    latency_rolling_zscore: float | None = None,
    ewma_total_time_ms: float | None = 120.0,
    ewma_ttfb_ms: float | None = 60.0,
    ewma_failure_rate: float | None = 0.0,
    consecutive_latency_increases: int = 0,
) -> dict:
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    start = base + timedelta(minutes=idx)
    return {
        "website_id": website_id,
        "window_start": start,
        "window_end": start + timedelta(minutes=1),
        "window_duration": 60,
        "feature_version": "1.0.0",
        "probe_count": probe_count,
        "mean_total_time_ms": mean_total_time_ms,
        "p95_total_time_ms": p95_total_time_ms,
        "mean_ttfb_ms": mean_ttfb_ms,
        "mean_dns_lookup_ms": mean_dns_lookup_ms,
        "mean_tcp_connect_ms": mean_tcp_connect_ms,
        "mean_tls_handshake_ms": mean_tls_handshake_ms,
        "failure_rate": failure_rate,
        "http_error_rate": http_error_rate,
        "http_5xx_count": http_5xx_count,
        "http_4xx_count": http_4xx_count,
        "dns_failure_count": dns_failure_count,
        "min_ssl_expiry_days": min_ssl_expiry_days,
        "ssl_anomaly_count": ssl_anomaly_count,
        "latency_rolling_zscore": latency_rolling_zscore,
        "ewma_total_time_ms": ewma_total_time_ms,
        "ewma_ttfb_ms": ewma_ttfb_ms,
        "ewma_failure_rate": ewma_failure_rate,
        "consecutive_latency_increases": consecutive_latency_increases,
    }


# ---------------------------------------------------------------------------
# 1. Static Threshold Detector
# ---------------------------------------------------------------------------


def test_static_threshold_normal_window():
    detector = StaticThresholdDetector()
    res = detector.detect(_feature_win())
    assert res.is_anomaly is False
    assert res.severity == "NONE"
    assert res.detected_metrics == []


def test_static_threshold_detects_latency_and_5xx_and_dns_and_ssl():
    detector = StaticThresholdDetector(
        AnomalyDetectionConfig(max_total_time_ms=1000.0, min_ssl_expiry_days=14)
    )
    res = detector.detect(
        _feature_win(
            mean_total_time_ms=2500.0,
            http_5xx_count=6,
            http_error_rate=0.6,
            probe_count=10,
            dns_failure_count=2,
            min_ssl_expiry_days=3,
        )
    )
    assert res.is_anomaly is True
    assert res.severity == "CRITICAL"
    assert "mean_total_time_ms" in res.detected_metrics
    assert "dns_failure_count" in res.detected_metrics
    assert "min_ssl_expiry_days" in res.detected_metrics
    assert "SSL certificate" in res.explanation


# ---------------------------------------------------------------------------
# 2. Rolling Z-Score Detector
# ---------------------------------------------------------------------------


def test_zscore_insufficient_data():
    detector = RollingZScoreDetector(AnomalyDetectionConfig(zscore_min_history=5))
    history = [_feature_win(idx=i) for i in range(3)]
    curr = _feature_win(idx=3)
    res = detector.detect(curr, history)
    assert res.status == "INSUFFICIENT_DATA"
    assert res.is_anomaly is False


def test_zscore_handles_zero_std_gracefully():
    detector = RollingZScoreDetector(AnomalyDetectionConfig(zscore_min_history=4))
    history = [_feature_win(idx=i, mean_total_time_ms=100.0) for i in range(5)]
    curr = _feature_win(idx=5, mean_total_time_ms=100.0)
    res = detector.detect(curr, history)
    assert res.status == "OK"
    assert res.is_anomaly is False
    assert "mean_total_time_ms" in res.detector_metadata["zero_std_metrics"]


def test_zscore_detects_spike_without_future_leakage():
    detector = RollingZScoreDetector(
        AnomalyDetectionConfig(zscore_threshold=3.0, zscore_min_history=5)
    )
    # Normal baseline with slight variance
    history = [
        _feature_win(idx=i, mean_total_time_ms=100.0 + (i % 3) * 2.0) for i in range(10)
    ]
    # Include a future extreme spike in history list — must be ignored!
    future_spike = _feature_win(idx=20, mean_total_time_ms=99999.0)
    curr_spike = _feature_win(idx=10, mean_total_time_ms=600.0)
    res = detector.detect(curr_spike, history + [future_spike])
    assert res.status == "OK"
    assert res.is_anomaly is True
    assert "mean_total_time_ms" in res.detected_metrics
    assert res.detector_metadata["prior_window_count"] == 10


# ---------------------------------------------------------------------------
# 3. EWMA Detector
# ---------------------------------------------------------------------------


def test_ewma_detects_sudden_latency_and_failure_spike():
    detector = EWMADetector()
    prev = _feature_win(idx=0, ewma_total_time_ms=100.0, ewma_failure_rate=0.01)
    curr = _feature_win(
        idx=1,
        mean_total_time_ms=450.0,
        failure_rate=0.40,
        ewma_total_time_ms=205.0,
        ewma_failure_rate=0.127,
    )
    res = detector.detect(curr, [prev])
    assert res.is_anomaly is True
    assert "mean_total_time_ms" in res.detected_metrics
    assert "failure_rate" in res.detected_metrics


def test_ewma_detects_gradual_degradation():
    detector = EWMADetector(AnomalyDetectionConfig(ewma_gradual_increase_streak=4))
    history = [
        _feature_win(
            idx=i,
            mean_total_time_ms=100.0 + i * 25.0,
            ewma_total_time_ms=100.0 + i * 20.0,
            consecutive_latency_increases=i,
        )
        for i in range(5)
    ]
    curr = _feature_win(
        idx=5,
        mean_total_time_ms=230.0,
        ewma_total_time_ms=210.0,
        consecutive_latency_increases=5,
    )
    res = detector.detect(curr, history)
    assert res.is_anomaly is True
    assert "consecutive_latency_increases" in res.detected_metrics
    assert "Gradual response-time degradation" in res.explanation


# ---------------------------------------------------------------------------
# 4. STL Seasonal Detector
# ---------------------------------------------------------------------------


def test_stl_insufficient_data_returns_clear_status():
    detector = STLSeasonalDetector(
        AnomalyDetectionConfig(stl_period=12, stl_min_observations=24)
    )
    history = [_feature_win(idx=i) for i in range(10)]
    res = detector.detect(_feature_win(idx=10), history)
    assert res.status == "INSUFFICIENT_DATA"
    assert res.is_anomaly is False


def test_stl_detects_seasonal_residual_spike_and_ignores_normal_cycle():
    cfg = AnomalyDetectionConfig(
        stl_period=12, stl_min_observations=24, stl_residual_zscore_threshold=3.0
    )
    detector = STLSeasonalDetector(cfg)

    series = []
    for i in range(36):
        seasonal = 150.0 + 40.0 * math.sin(2.0 * math.pi * i / 12.0)
        series.append(_feature_win(idx=i, mean_total_time_ms=seasonal))

    # Normal point matching seasonal cycle at i=36
    normal_val = 150.0 + 40.0 * math.sin(2.0 * math.pi * 36 / 12.0)
    res_normal = detector.detect(
        _feature_win(idx=36, mean_total_time_ms=normal_val), series
    )
    assert res_normal.status == "OK"
    assert res_normal.is_anomaly is False

    # Sharp residual spike at i=36
    res_spike = detector.detect(
        _feature_win(idx=36, mean_total_time_ms=normal_val + 400.0), series
    )
    assert res_spike.status == "OK"
    assert res_spike.is_anomaly is True
    assert "mean_total_time_ms" in res_spike.detected_metrics


# ---------------------------------------------------------------------------
# 5. Change-Point Detector (ruptures)
# ---------------------------------------------------------------------------


def test_changepoint_insufficient_data():
    detector = ChangePointDetector(
        AnomalyDetectionConfig(changepoint_min_observations=20)
    )
    history = [_feature_win(idx=i) for i in range(8)]
    res = detector.detect(_feature_win(idx=8), history)
    assert res.status == "INSUFFICIENT_DATA"
    assert res.is_anomaly is False


def test_changepoint_detects_regime_shift_and_ignores_stable_noise():
    cfg = AnomalyDetectionConfig(
        changepoint_min_observations=20,
        changepoint_penalty=5.0,
        changepoint_min_size=5,
        changepoint_jump_ratio_threshold=0.35,
    )
    detector = ChangePointDetector(cfg)

    # Stable fluctuating series -> no change point
    stable = [
        _feature_win(idx=i, mean_total_time_ms=100.0 + ((i % 4) - 1.5) * 3.0)
        for i in range(25)
    ]
    res_stable = detector.detect(stable[-1], stable[:-1], mode="retrospective")
    assert res_stable.status == "OK"
    assert res_stable.is_anomaly is False

    # Clear structural regime shift (100ms -> 500ms)
    shifted = [
        _feature_win(
            idx=i,
            mean_total_time_ms=100.0 if i < 15 else 500.0,
        )
        for i in range(25)
    ]
    res_shift = detector.detect(shifted[-1], shifted[:-1], mode="retrospective")
    assert res_shift.status == "OK"
    assert res_shift.is_anomaly is True
    assert "mean_total_time_ms" in res_shift.detected_metrics
    assert (
        len(res_shift.detector_metadata["change_timestamps"]["mean_total_time_ms"]) >= 1
    )
