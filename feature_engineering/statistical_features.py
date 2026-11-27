"""Statistical and EWMA Feature Engineering Module (Phase 5).

Computes strictly causal Exponentially Weighted Moving Averages (EWMA) across
TTFB, total response time, and failure rate per website time series.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from feature_engineering.feature_config import FeatureConfig


def compute_causal_ewma_series(
    values: list[float | None],
    alpha: float,
) -> list[float | None]:
    """Compute causal EWMA over a chronological series skipping None safely.

    Recursive formula:
        S_0 = x_0
        S_t = alpha * x_t + (1 - alpha) * S_{t-1}

    Missing observations do not reset state; previous S_{t-1} is carried forward.
    """
    if not (0.0 < alpha <= 1.0):
        raise ValueError("EWMA smoothing factor alpha must be in (0.0, 1.0].")

    result: list[float | None] = []
    ewma_val: float | None = None

    for val in values:
        if val is None:
            result.append(round(ewma_val, 4) if ewma_val is not None else None)
            continue
        x = float(val)
        if ewma_val is None:
            ewma_val = x
        else:
            ewma_val = alpha * x + (1.0 - alpha) * ewma_val
        result.append(round(ewma_val, 4))

    return result


def compute_statistical_features(
    windows: list[dict[str, Any]],
    feature_config: FeatureConfig | None = None,
) -> list[dict[str, Any]]:
    """Attach EWMA features (TTFB, total latency, failure rate) per website."""
    cfg = feature_config or FeatureConfig()
    alpha = cfg.ewma_alpha

    grouped: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for row in windows:
        grouped[row["website_id"]].append(row)

    output: list[dict[str, Any]] = []
    for website_id in sorted(grouped.keys()):
        site_rows = sorted(grouped[website_id], key=lambda r: r["window_start"])

        ttfb_series = [r.get("mean_ttfb_ms") for r in site_rows]
        total_series = [r.get("mean_total_time_ms") for r in site_rows]
        fail_series = [r.get("failure_rate") for r in site_rows]

        ewma_ttfb = compute_causal_ewma_series(ttfb_series, alpha)
        ewma_total = compute_causal_ewma_series(total_series, alpha)
        ewma_fail = compute_causal_ewma_series(fail_series, alpha)

        for row, v_ttfb, v_tot, v_fail in zip(
            site_rows, ewma_ttfb, ewma_total, ewma_fail
        ):
            row["ewma_ttfb_ms"] = v_ttfb
            row["ewma_total_time_ms"] = v_tot
            row["ewma_failure_rate"] = v_fail
            output.append(row)

    return output
