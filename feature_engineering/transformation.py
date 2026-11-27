"""Numerical Transformation Module for Skewed Latency Metrics (Phase 5)."""

from __future__ import annotations

import math
from typing import Any


def safe_log1p(value: float | None) -> float | None:
    """Apply math.log1p(x) for non-negative measurements; preserve None safely."""
    if value is None:
        return None
    val = float(value)
    if val < 0.0 or math.isnan(val) or math.isinf(val):
        return None
    return round(math.log1p(val), 6)


def apply_transformations(windows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add log1p-transformed latency features while preserving raw measurements."""
    for row in windows:
        row["log_mean_ttfb_ms"] = safe_log1p(row.get("mean_ttfb_ms"))
        row["log_mean_total_time_ms"] = safe_log1p(row.get("mean_total_time_ms"))
        row["log_p95_total_time_ms"] = safe_log1p(row.get("p95_total_time_ms"))
        row["log_max_total_time_ms"] = safe_log1p(row.get("max_total_time_ms"))
    return windows
