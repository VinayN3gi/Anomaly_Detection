"""Time-Window Aggregation Engine for Website Telemetry (Phase 5).

Aggregates cleaned probes into fixed UTC epoch-aligned time windows (default: 1m, 5m, 15m)
computing latency percentiles, availability rates, SSL expiration summaries, and DNS health.
Never fabricates averages or percentiles when a window contains zero valid measurements.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np

from feature_engineering.feature_config import FeatureConfig
from feature_engineering.preprocessing import CleanedProbe


def floor_timestamp_to_window(ts: datetime, window_duration_seconds: int) -> datetime:
    """Align a UTC timestamp cleanly onto its fixed epoch bucket boundary."""
    epoch_sec = int(ts.timestamp())
    floored = (epoch_sec // window_duration_seconds) * window_duration_seconds
    return datetime.fromtimestamp(floored, tz=timezone.utc)


def _safe_mean(values: list[float]) -> float | None:
    if not values:
        return None
    return round(float(np.mean(values)), 4)


def _safe_percentile_stats(
    values: list[float],
) -> tuple[
    float | None, float | None, float | None, float | None, float | None, float | None
]:
    """Return (p50, p95, p99, min, max, sample_std) over valid observations."""
    if not values:
        return None, None, None, None, None, None
    arr = np.asarray(values, dtype=float)
    p50, p95, p99 = np.percentile(arr, [50.0, 95.0, 99.0])
    min_val = float(np.min(arr))
    max_val = float(np.max(arr))
    std_val = float(np.std(arr, ddof=1)) if len(arr) >= 2 else None
    return (
        round(float(p50), 4),
        round(float(p95), 4),
        round(float(p99), 4),
        round(min_val, 4),
        round(max_val, 4),
        round(std_val, 4) if std_val is not None else None,
    )


def aggregate_time_windows(
    cleaned_probes: list[CleanedProbe],
    window_duration: int,
    feature_config: FeatureConfig | None = None,
    closed_before: datetime | None = None,
) -> list[dict[str, Any]]:
    """Aggregate cleaned probes into sorted feature windows for a single window duration.

    Args:
        cleaned_probes: Chronologically sorted CleanedProbe records.
        window_duration: Aggregation window length in seconds (e.g. 60, 300, 900).
        feature_config: FeatureConfig instance specifying version metadata.
        closed_before: Optional upper UTC boundary; windows ending after this timestamp
            are omitted to avoid storing incomplete active time windows.

    Returns:
        Chronologically ordered list of aggregated window dictionaries per website.
    """
    if window_duration <= 0:
        raise ValueError("window_duration must be a positive integer.")

    cfg = feature_config or FeatureConfig()
    buckets: dict[tuple[int, datetime], list[CleanedProbe]] = defaultdict(list)

    for probe in cleaned_probes:
        win_start = floor_timestamp_to_window(probe.timestamp, window_duration)
        win_end = win_start + timedelta(seconds=window_duration)
        if closed_before is not None and win_end > closed_before:
            continue
        buckets[(probe.website_id, win_start)].append(probe)

    aggregated: list[dict[str, Any]] = []
    for website_id, win_start in sorted(buckets.keys(), key=lambda k: (k[0], k[1])):
        probes = sorted(buckets[(website_id, win_start)], key=lambda p: p.timestamp)
        win_end = win_start + timedelta(seconds=window_duration)

        dns_vals = [p.dns_lookup_ms for p in probes if p.dns_lookup_ms is not None]
        tcp_vals = [p.tcp_connect_ms for p in probes if p.tcp_connect_ms is not None]
        tls_vals = [
            p.tls_handshake_ms for p in probes if p.tls_handshake_ms is not None
        ]
        ttfb_vals = [p.ttfb_ms for p in probes if p.ttfb_ms is not None]
        download_vals = [p.download_ms for p in probes if p.download_ms is not None]
        total_vals = [p.total_time_ms for p in probes if p.total_time_ms is not None]
        ssl_days_vals = [
            float(p.ssl_expiry_days) for p in probes if p.ssl_expiry_days is not None
        ]

        p50, p95, p99, min_lat, max_lat, std_lat = _safe_percentile_stats(total_vals)

        total_count = len(probes)
        fail_count = sum(1 for p in probes if p.is_failed_probe)
        succ_count = total_count - fail_count

        http_4xx_count = sum(1 for p in probes if p.is_http_4xx)
        http_5xx_count = sum(1 for p in probes if p.is_http_5xx)
        timeout_count = sum(1 for p in probes if p.is_timeout)
        conn_fail_count = sum(1 for p in probes if p.is_connection_failure)
        ssl_anom_count = sum(1 for p in probes if p.is_ssl_anomaly)
        dns_fail_count = sum(1 for p in probes if p.is_dns_failure)

        # Count trailing failed probes at the tail of this window for cross-window streaks
        trailing_failed = 0
        all_failed = True
        for p in reversed(probes):
            if p.is_failed_probe:
                trailing_failed += 1
            else:
                all_failed = False
                break

        success_rate = round(succ_count / total_count, 6) if total_count > 0 else None
        failure_rate = round(fail_count / total_count, 6) if total_count > 0 else None
        http_error_rate = (
            round((http_4xx_count + http_5xx_count) / total_count, 6)
            if total_count > 0
            else None
        )

        aggregated.append(
            {
                "website_id": website_id,
                "window_start": win_start,
                "window_end": win_end,
                "window_duration": window_duration,
                "feature_version": cfg.feature_version,
                "probe_count": total_count,
                # Latency features (None when 0 valid measurements exist)
                "mean_dns_lookup_ms": _safe_mean(dns_vals),
                "mean_tcp_connect_ms": _safe_mean(tcp_vals),
                "mean_tls_handshake_ms": _safe_mean(tls_vals),
                "mean_ttfb_ms": _safe_mean(ttfb_vals),
                "mean_download_ms": _safe_mean(download_vals),
                "mean_total_time_ms": _safe_mean(total_vals),
                "p50_total_time_ms": p50,
                "p95_total_time_ms": p95,
                "p99_total_time_ms": p99,
                "min_total_time_ms": min_lat,
                "max_total_time_ms": max_lat,
                "std_total_time_ms": std_lat,
                # Availability features
                "successful_probe_count": succ_count,
                "failed_probe_count": fail_count,
                "success_rate": success_rate,
                "failure_rate": failure_rate,
                "http_4xx_count": http_4xx_count,
                "http_5xx_count": http_5xx_count,
                "http_error_rate": http_error_rate,
                "timeout_count": timeout_count,
                "connection_failure_count": conn_fail_count,
                # SSL & DNS features
                "min_ssl_expiry_days": (
                    int(min(ssl_days_vals)) if ssl_days_vals else None
                ),
                "avg_ssl_expiry_days": _safe_mean(ssl_days_vals),
                "ssl_anomaly_count": ssl_anom_count,
                "dns_failure_count": dns_fail_count,
                # Internal transient metadata stripped before DB/ML export
                "_trailing_failed_probes": trailing_failed,
                "_all_probes_failed": all_failed,
            }
        )

    return aggregated
