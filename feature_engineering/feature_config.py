"""Configuration Parameters for Metrics Processing and Feature Engineering (Phase 5)."""

from __future__ import annotations

from dataclasses import dataclass

import config


@dataclass(frozen=True)
class FeatureConfig:
    """Immutable configuration controlling reproducible feature engineering runs."""

    feature_version: str = config.FEATURE_VERSION
    window_durations: tuple[int, ...] = config.FEATURE_WINDOWS
    rolling_horizons: tuple[int, ...] = config.FEATURE_ROLLING_HORIZONS
    primary_rolling_horizon: int = config.FEATURE_PRIMARY_ROLLING_HORIZON
    ewma_alpha: float = config.FEATURE_EWMA_ALPHA
    max_plausible_latency_ms: float = config.FEATURE_MAX_PLAUSIBLE_LATENCY_MS
    extreme_outlier_threshold_ms: float = 10000.0
    ssl_expiry_warning_days: int = 14
    chunk_hours: int = 24

    def __post_init__(self) -> None:
        if not self.feature_version.strip():
            raise ValueError("feature_version must be a non-empty string.")
        if not self.window_durations or any(w <= 0 for w in self.window_durations):
            raise ValueError(
                "window_durations must contain positive integers (seconds)."
            )
        if not self.rolling_horizons or any(h <= 0 for h in self.rolling_horizons):
            raise ValueError(
                "rolling_horizons must contain positive integers (seconds)."
            )
        if not (0.0 < self.ewma_alpha <= 1.0):
            raise ValueError("ewma_alpha must be in (0.0, 1.0].")
        if self.max_plausible_latency_ms <= 0:
            raise ValueError("max_plausible_latency_ms must be positive.")

    @property
    def max_rolling_horizon(self) -> int:
        """Largest lookback horizon in seconds (used for query padding without leakage)."""
        return max(self.rolling_horizons)
