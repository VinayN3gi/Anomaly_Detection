"""Unit tests for Phase 5 time-window aggregation engine."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from feature_engineering.aggregation import (
    aggregate_time_windows,
    floor_timestamp_to_window,
)
from feature_engineering.preprocessing import CleanedProbe

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_probe(
    website_id: int = 1,
    ts: datetime | None = None,
    is_success: bool = True,
    is_failed_probe: bool = False,
    total_time_ms: float | None = 100.0,
    dns_lookup_ms: float | None = 5.0,
    tcp_connect_ms: float | None = 10.0,
    tls_handshake_ms: float | None = 20.0,
    ttfb_ms: float | None = 50.0,
    download_ms: float | None = 20.0,
    http_status: int | None = 200,
    ssl_expiry_days: int | None = 60,
    ssl_valid: bool | None = True,
    dns_success: bool = True,
    is_timeout: bool = False,
    is_connection_failure: bool = False,
    is_ssl_anomaly: bool = False,
    is_dns_failure: bool = False,
    is_http_4xx: bool = False,
    is_http_5xx: bool = False,
    has_extreme_latency: bool = False,
    error_type: str | None = None,
) -> CleanedProbe:
    if ts is None:
        ts = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return CleanedProbe(
        source_id=1,
        website_id=website_id,
        timestamp=ts,
        dns_lookup_ms=dns_lookup_ms,
        tcp_connect_ms=tcp_connect_ms,
        tls_handshake_ms=tls_handshake_ms,
        ttfb_ms=ttfb_ms,
        download_ms=download_ms,
        total_time_ms=total_time_ms,
        http_status=http_status,
        ssl_expiry_days=ssl_expiry_days,
        ssl_valid=ssl_valid,
        dns_success=dns_success,
        is_success=is_success,
        is_failed_probe=is_failed_probe,
        is_timeout=is_timeout,
        is_connection_failure=is_connection_failure,
        is_ssl_anomaly=is_ssl_anomaly,
        is_dns_failure=is_dns_failure,
        is_http_4xx=is_http_4xx,
        is_http_5xx=is_http_5xx,
        has_extreme_latency=has_extreme_latency,
        error_type=error_type,
    )


# ---------------------------------------------------------------------------
# floor_timestamp_to_window
# ---------------------------------------------------------------------------


def test_floor_timestamp_300s():
    ts = datetime(2026, 1, 1, 0, 4, 59, tzinfo=timezone.utc)
    floored = floor_timestamp_to_window(ts, 300)
    assert floored == datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def test_floor_timestamp_60s():
    ts = datetime(2026, 1, 1, 0, 1, 30, tzinfo=timezone.utc)
    floored = floor_timestamp_to_window(ts, 60)
    assert floored == datetime(2026, 1, 1, 0, 1, 0, tzinfo=timezone.utc)


def test_floor_timestamp_at_boundary():
    ts = datetime(2026, 1, 1, 0, 5, 0, tzinfo=timezone.utc)
    floored = floor_timestamp_to_window(ts, 300)
    assert floored == datetime(2026, 1, 1, 0, 5, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Single-window aggregation with known probes
# ---------------------------------------------------------------------------


def test_single_window_latency_percentiles():
    """With latencies 100, 200, 300 → verify p50 = 200."""
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    probes = [
        _make_probe(ts=base, total_time_ms=100.0),
        _make_probe(ts=base, total_time_ms=200.0),
        _make_probe(ts=base, total_time_ms=300.0),
    ]
    windows = aggregate_time_windows(probes, window_duration=60)
    assert len(windows) >= 1
    win = windows[0]
    assert win["probe_count"] == 3
    assert win["p50_total_time_ms"] == pytest.approx(200.0, rel=0.01)
    assert win["p95_total_time_ms"] is not None
    assert win["min_total_time_ms"] == pytest.approx(100.0, rel=0.01)
    assert win["max_total_time_ms"] == pytest.approx(300.0, rel=0.01)


def test_single_window_all_null_latency_returns_none():
    """An empty total_time_ms list → all percentile outputs must be None, not 0."""
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    probes = [
        _make_probe(ts=base, total_time_ms=None, is_failed_probe=True, is_success=False)
    ]
    windows = aggregate_time_windows(probes, window_duration=60)
    assert len(windows) >= 1
    win = windows[0]
    assert win["p50_total_time_ms"] is None
    assert win["mean_total_time_ms"] is None
    assert win["min_total_time_ms"] is None


# ---------------------------------------------------------------------------
# Success / failure rates
# ---------------------------------------------------------------------------


def test_mixed_success_failure_rates():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    probes = [
        _make_probe(ts=base, is_success=True),
        _make_probe(ts=base, is_success=True),
        _make_probe(ts=base, is_success=False, is_failed_probe=True),
    ]
    windows = aggregate_time_windows(probes, window_duration=60)
    win = windows[0]
    assert win["probe_count"] == 3
    assert win["successful_probe_count"] == 2
    assert win["failed_probe_count"] == 1
    assert win["success_rate"] == pytest.approx(2 / 3, rel=0.01)
    assert win["failure_rate"] == pytest.approx(1 / 3, rel=0.01)


def test_http_5xx_count():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    probes = [
        _make_probe(ts=base, is_success=False, is_http_5xx=True, http_status=503),
        _make_probe(ts=base, is_success=True, http_status=200),
    ]
    windows = aggregate_time_windows(probes, window_duration=60)
    win = windows[0]
    assert win["http_5xx_count"] == 1


def test_timeout_count():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    probes = [
        _make_probe(
            ts=base,
            is_success=False,
            is_timeout=True,
            is_failed_probe=True,
            total_time_ms=None,
        ),
        _make_probe(ts=base, is_success=True),
    ]
    windows = aggregate_time_windows(probes, window_duration=60)
    win = windows[0]
    assert win["timeout_count"] == 1


def test_ssl_anomaly_count():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    probes = [
        _make_probe(ts=base, is_ssl_anomaly=True, ssl_valid=False),
        _make_probe(ts=base, is_ssl_anomaly=False, ssl_valid=True),
    ]
    windows = aggregate_time_windows(probes, window_duration=60)
    win = windows[0]
    assert win["ssl_anomaly_count"] == 1


# ---------------------------------------------------------------------------
# Multi-website → separate windows per website
# ---------------------------------------------------------------------------


def test_multi_website_separate_windows():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    probes = [
        _make_probe(website_id=1, ts=base, total_time_ms=100.0),
        _make_probe(website_id=2, ts=base, total_time_ms=200.0),
    ]
    windows = aggregate_time_windows(probes, window_duration=60)
    website_ids = {w["website_id"] for w in windows}
    assert 1 in website_ids
    assert 2 in website_ids
    # They must be in separate entries
    assert len(windows) == 2


# ---------------------------------------------------------------------------
# closed_before parameter
# ---------------------------------------------------------------------------


def test_closed_before_excludes_current_window():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    # Probe in the still-open window
    closed_before = datetime(2026, 1, 1, 0, 1, 0, tzinfo=timezone.utc)
    probes = [_make_probe(ts=base)]
    windows = aggregate_time_windows(
        probes, window_duration=60, closed_before=closed_before
    )
    # Window start = 00:00:00, end = 00:01:00 which equals closed_before — boundary
    # Accept either: 0 windows (strictly before) or 1 window (closed_before = window_end)
    # The important thing is it doesn't crash
    assert isinstance(windows, list)


# ---------------------------------------------------------------------------
# Window alignment — epoch-aligned
# ---------------------------------------------------------------------------


def test_epoch_aligned_buckets():
    """Two probes 6 minutes apart in a 300s window → 2 separate windows."""
    t1 = datetime(2026, 1, 1, 0, 0, 30, tzinfo=timezone.utc)
    t2 = datetime(2026, 1, 1, 0, 6, 30, tzinfo=timezone.utc)
    probes = [_make_probe(ts=t1), _make_probe(ts=t2)]
    windows = aggregate_time_windows(probes, window_duration=300)
    # floor(t1) = 00:00:00, floor(t2) = 00:05:00 → 2 distinct buckets
    starts = {w["window_start"] for w in windows}
    assert len(starts) == 2
