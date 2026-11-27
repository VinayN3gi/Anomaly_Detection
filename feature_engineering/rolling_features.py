"""Strictly Causal Rolling Statistics, Latency Deviations, and Degradation Trends (Phase 5).

CRITICAL ANTI-LEAKAGE GUARANTEE:
All rolling calculations at window index `i` (window_start = t_i) inspect ONLY
current and past observations (t <= t_i), NEVER future windows (t > t_i).
Baseline deviation and Z-score metrics compare current latency against prior
causal observations strictly before t_i so spikes do not dilute their own baseline.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

import numpy as np

from feature_engineering.feature_config import FeatureConfig


def _compute_horizon_stats(values: list[float]) -> dict[str, float | int | None]:
    """Compute rolling mean, std, median, P95, min, max over non-empty valid latencies."""
    if not values:
        return {
            "count": 0,
            "mean": None,
            "std": None,
            "median": None,
            "p95": None,
            "min": None,
            "max": None,
        }
    arr = np.asarray(values, dtype=float)
    std_val = float(np.std(arr, ddof=1)) if len(arr) >= 2 else None
    return {
        "count": len(arr),
        "mean": round(float(np.mean(arr)), 4),
        "std": round(std_val, 4) if std_val is not None else None,
        "median": round(float(np.median(arr)), 4),
        "p95": round(float(np.percentile(arr, 95.0)), 4),
        "min": round(float(np.min(arr)), 4),
        "max": round(float(np.max(arr)), 4),
    }


def _linear_slope(values: list[float]) -> float | None:
    """Closed-form OLS linear slope per step across equally ordered observations."""
    n = len(values)
    if n < 2:
        return None
    x_mean = (n - 1) / 2.0
    y_mean = sum(values) / n
    denom = sum((i - x_mean) ** 2 for i in range(n))
    if denom == 0.0:
        return 0.0
    numer = sum((i - x_mean) * (y - y_mean) for i, y in enumerate(values))
    return round(numer / denom, 6)


def compute_rolling_and_degradation_features(
    windows: list[dict[str, Any]],
    feature_config: FeatureConfig | None = None,
) -> list[dict[str, Any]]:
    """Enrich aggregated windows per website with strictly causal rolling and trend features."""
    cfg = feature_config or FeatureConfig()

    grouped: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for row in windows:
        grouped[row["website_id"]].append(row)

    enriched_all: list[dict[str, Any]] = []
    primary_h = cfg.primary_rolling_horizon

    for website_id in sorted(grouped.keys()):
        site_rows = sorted(grouped[website_id], key=lambda r: r["window_start"])

        consecutive_lat_inc = 0
        prev_valid_latency: float | None = None
        consecutive_fails = 0

        for idx, curr in enumerate(site_rows):
            t_curr = curr["window_start"]
            curr_lat = curr.get("mean_total_time_ms")

            # Consecutive latency increase counter
            if curr_lat is not None:
                if prev_valid_latency is not None and curr_lat > prev_valid_latency:
                    consecutive_lat_inc += 1
                else:
                    consecutive_lat_inc = 0
                prev_valid_latency = curr_lat
            else:
                consecutive_lat_inc = 0

            # Cross-window consecutive failed probes streak
            trailing_fail = int(curr.get("_trailing_failed_probes", 0))
            if curr.get("_all_probes_failed", False):
                consecutive_fails += trailing_fail
            else:
                consecutive_fails = trailing_fail

            # Multi-horizon rolling stats (causal window: (t_curr - H, t_curr])
            rolling_map: dict[str, dict[str, float | int | None]] = {}
            for horizon_sec in cfg.rolling_horizons:
                cutoff = t_curr - timedelta(seconds=horizon_sec)
                causal_vals = [
                    float(site_rows[j]["mean_total_time_ms"])
                    for j in range(idx + 1)
                    if site_rows[j]["window_start"] > cutoff
                    and site_rows[j].get("mean_total_time_ms") is not None
                ]
                rolling_map[f"{horizon_sec}s"] = _compute_horizon_stats(causal_vals)

            # Primary horizon inclusive rolling summary
            primary_key = f"{primary_h}s"
            if primary_key not in rolling_map:
                first_h = f"{cfg.rolling_horizons[0]}s"
                primary_stats = rolling_map[first_h]
                eff_horizon = cfg.rolling_horizons[0]
            else:
                primary_stats = rolling_map[primary_key]
                eff_horizon = primary_h

            curr["rolling_stats"] = rolling_map
            curr["rolling_mean_latency_ms"] = primary_stats["mean"]
            curr["rolling_std_latency_ms"] = primary_stats["std"]
            curr["rolling_median_latency_ms"] = primary_stats["median"]
            curr["rolling_p95_latency_ms"] = primary_stats["p95"]
            curr["rolling_min_latency_ms"] = primary_stats["min"]
            curr["rolling_max_latency_ms"] = primary_stats["max"]

            # Prior baseline strictly BEFORE current window: [t_curr - eff_horizon, t_curr)
            prior_cutoff = t_curr - timedelta(seconds=eff_horizon)
            prior_vals = [
                float(site_rows[j]["mean_total_time_ms"])
                for j in range(idx)
                if site_rows[j]["window_start"] >= prior_cutoff
                and site_rows[j].get("mean_total_time_ms") is not None
            ]

            diff_mean: float | None = None
            pct_change: float | None = None
            diff_median: float | None = None
            zscore: float | None = None

            if curr_lat is not None and prior_vals:
                prior_arr = np.asarray(prior_vals, dtype=float)
                p_mean = float(np.mean(prior_arr))
                p_median = float(np.median(prior_arr))
                diff_mean = round(curr_lat - p_mean, 4)
                diff_median = round(curr_lat - p_median, 4)
                if p_mean > 0.0:
                    pct_change = round(((curr_lat - p_mean) / p_mean) * 100.0, 4)
                if len(prior_arr) >= 2:
                    p_std = float(np.std(prior_arr, ddof=1))
                    if p_std > 0.0:
                        zscore = round((curr_lat - p_mean) / p_std, 4)
                    elif abs(curr_lat - p_mean) == 0.0:
                        zscore = 0.0

            curr["latency_diff_from_rolling_mean_ms"] = diff_mean
            curr["latency_pct_change"] = pct_change
            curr["latency_diff_from_rolling_median_ms"] = diff_median
            curr["latency_rolling_zscore"] = zscore

            # Degradation percentage over causal primary horizon
            horizon_cutoff = t_curr - timedelta(seconds=eff_horizon)
            causal_lat_window = [
                float(site_rows[j]["mean_total_time_ms"])
                for j in range(idx + 1)
                if site_rows[j]["window_start"] >= horizon_cutoff
                and site_rows[j].get("mean_total_time_ms") is not None
            ]
            if (
                curr_lat is not None
                and len(causal_lat_window) >= 2
                and causal_lat_window[0] > 0.0
            ):
                deg_pct = (
                    (curr_lat - causal_lat_window[0]) / causal_lat_window[0]
                ) * 100.0
                curr["rolling_latency_increase_pct"] = round(deg_pct, 4)
            else:
                curr["rolling_latency_increase_pct"] = None

            # Failure-rate trend over causal primary horizon
            causal_fail_rates = [
                float(site_rows[j]["failure_rate"])
                for j in range(idx + 1)
                if site_rows[j]["window_start"] >= horizon_cutoff
                and site_rows[j].get("failure_rate") is not None
            ]
            curr["consecutive_latency_increases"] = consecutive_lat_inc
            curr["consecutive_failed_probes"] = consecutive_fails
            curr["failure_rate_trend"] = _linear_slope(causal_fail_rates)

            enriched_all.append(curr)

    return enriched_all
