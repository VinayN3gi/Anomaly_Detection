"""Configuration for Phase 6 Machine Learning & Statistical Anomaly Detection."""

from __future__ import annotations

from dataclasses import dataclass

import config as app_config


@dataclass(frozen=True)
class AnomalyDetectionConfig:
    """Configurable thresholds and hyperparameters for all anomaly detectors."""

    # Static threshold baseline rules
    max_total_time_ms: float = 2000.0
    max_p95_total_time_ms: float = 3500.0
    max_ttfb_ms: float = 1200.0
    max_dns_lookup_ms: float = 300.0
    max_tcp_connect_ms: float = 500.0
    max_tls_handshake_ms: float = 800.0
    max_http_error_rate: float = 0.25
    max_failure_rate: float = 0.20
    min_ssl_expiry_days: int = 14
    max_dns_failure_count: int = 1

    # Rolling Z-score detector
    zscore_threshold: float = app_config.ANOMALY_ZSCORE_THRESHOLD
    zscore_min_history: int = 5
    zscore_metrics: tuple[str, ...] = (
        "mean_total_time_ms",
        "mean_ttfb_ms",
        "mean_dns_lookup_ms",
        "mean_tcp_connect_ms",
        "mean_tls_handshake_ms",
        "failure_rate",
    )

    # EWMA detector
    ewma_alpha: float = app_config.FEATURE_EWMA_ALPHA
    ewma_latency_ratio_threshold: float = (
        app_config.ANOMALY_EWMA_LATENCY_RATIO_THRESHOLD
    )
    ewma_latency_min_abs_delta_ms: float = 50.0
    ewma_failure_delta_threshold: float = (
        app_config.ANOMALY_EWMA_FAILURE_DELTA_THRESHOLD
    )
    ewma_gradual_increase_streak: int = 4

    # Isolation Forest ML model
    isolation_contamination: float = app_config.ANOMALY_ISOLATION_CONTAMINATION
    isolation_n_estimators: int = 150
    isolation_random_state: int = app_config.ANOMALY_ISOLATION_RANDOM_STATE
    min_training_samples: int = 30
    min_per_website_training_samples: int = 50

    # STL seasonal detector
    stl_period: int = 12
    stl_min_observations: int = 24
    stl_residual_zscore_threshold: float = 3.0

    # Change-point detector (ruptures)
    changepoint_min_observations: int = 20
    changepoint_penalty: float = 10.0
    changepoint_min_size: int = 5
    changepoint_jump_ratio_threshold: float = 0.35

    # Detector combination strategy: "individual", "any", or "n_of_m"
    combination_strategy: str = app_config.ANOMALY_COMBINATION_STRATEGY
    confirmation_min_detectors: int = app_config.ANOMALY_CONFIRMATION_MIN_DETECTORS
