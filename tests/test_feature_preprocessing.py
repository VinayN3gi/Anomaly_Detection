"""Unit tests for Phase 5 raw telemetry preprocessing module."""

from __future__ import annotations

from feature_engineering.feature_config import FeatureConfig
from feature_engineering.preprocessing import (
    CleanedProbe,
    preprocess_raw_probes,
)

# ---------------------------------------------------------------------------
# Helpers — build raw probe dicts without ORM
# ---------------------------------------------------------------------------


def _probe(
    website_id: int = 1,
    timestamp: str = "2026-01-01T00:00:00Z",
    is_success: bool = True,
    is_up: bool = True,
    http_status: int = 200,
    total_time_ms: float | None = 150.0,
    dns_lookup_ms: float | None = 5.0,
    tcp_connect_ms: float | None = 10.0,
    tls_handshake_ms: float | None = 20.0,
    ttfb_ms: float | None = 80.0,
    download_ms: float | None = 40.0,
    ssl_expiry_days: int | None = 60,
    ssl_valid: bool | None = True,
    dns_success: bool = True,
    error_type: str | None = None,
    error_message: str | None = None,
    source_id: int = 1,
) -> dict:
    return {
        "id": source_id,
        "website_id": website_id,
        "timestamp": timestamp,
        "is_success": is_success,
        "is_up": is_up,
        "http_status": http_status,
        "total_time_ms": total_time_ms,
        "dns_lookup_ms": dns_lookup_ms,
        "tcp_connect_ms": tcp_connect_ms,
        "tls_handshake_ms": tls_handshake_ms,
        "ttfb_ms": ttfb_ms,
        "download_ms": download_ms,
        "ssl_expiry_days": ssl_expiry_days,
        "ssl_valid": ssl_valid,
        "dns_success": dns_success,
        "error_type": error_type,
        "error_message": error_message,
    }


# ---------------------------------------------------------------------------
# Normal healthy probe
# ---------------------------------------------------------------------------


def test_healthy_probe_cleaned_correctly():
    raw = [_probe()]
    cleaned, report = preprocess_raw_probes(raw)
    assert report.raw_count == 1
    assert report.cleaned_count == 1
    assert len(cleaned) == 1

    cp = cleaned[0]
    assert isinstance(cp, CleanedProbe)
    assert cp.website_id == 1
    assert cp.is_success is True
    assert cp.is_failed_probe is False
    assert cp.total_time_ms == 150.0
    assert cp.dns_lookup_ms == 5.0
    assert cp.ttfb_ms == 80.0
    assert cp.http_status == 200
    assert cp.timestamp.tzinfo is not None


# ---------------------------------------------------------------------------
# NULL timing preservation
# ---------------------------------------------------------------------------


def test_null_timings_preserved():
    """NULL optional timings must NEVER be replaced with 0."""
    raw = [_probe(dns_lookup_ms=None, tls_handshake_ms=None, download_ms=None)]
    cleaned, report = preprocess_raw_probes(raw)
    assert len(cleaned) == 1
    cp = cleaned[0]
    assert cp.dns_lookup_ms is None
    assert cp.tls_handshake_ms is None
    assert cp.download_ms is None
    # Non-null fields still populated
    assert cp.total_time_ms == 150.0


# ---------------------------------------------------------------------------
# Negative / NaN timings dropped
# ---------------------------------------------------------------------------


def test_negative_timing_dropped():
    raw = [_probe(total_time_ms=-5.0)]
    cleaned, report = preprocess_raw_probes(raw)
    # Probe is kept but invalid timing becomes None
    assert len(cleaned) == 1
    assert cleaned[0].total_time_ms is None
    assert report.invalid_timing_count >= 1


def test_nan_timing_dropped():
    raw = [_probe(total_time_ms=float("nan"), ttfb_ms=float("inf"))]
    cleaned, report = preprocess_raw_probes(raw)
    assert len(cleaned) == 1
    assert cleaned[0].total_time_ms is None
    assert cleaned[0].ttfb_ms is None
    assert report.invalid_timing_count >= 2


# ---------------------------------------------------------------------------
# Failed probe classification
# ---------------------------------------------------------------------------


def test_timeout_probe_classified():
    raw = [
        _probe(
            is_success=False,
            is_up=False,
            http_status=None,
            total_time_ms=None,
            error_type="ConnectTimeoutError",
        )
    ]
    cleaned, report = preprocess_raw_probes(raw)
    assert len(cleaned) == 1
    cp = cleaned[0]
    assert cp.is_failed_probe is True
    assert cp.is_timeout is True
    assert cp.is_success is False
    assert report.failed_probe_count >= 1


def test_connection_failure_classified():
    raw = [
        _probe(
            is_success=False,
            is_up=False,
            http_status=None,
            total_time_ms=None,
            error_type="ConnectionRefusedError",
        )
    ]
    cleaned, report = preprocess_raw_probes(raw)
    cp = cleaned[0]
    assert cp.is_connection_failure is True
    assert cp.is_timeout is False


def test_dns_failure_classified():
    raw = [
        _probe(
            is_success=False,
            is_up=False,
            http_status=None,
            total_time_ms=None,
            dns_success=False,
            error_type="DNSLookupFailed",
        )
    ]
    cleaned, report = preprocess_raw_probes(raw)
    cp = cleaned[0]
    assert cp.is_dns_failure is True


def test_http_5xx_failed_probe():
    raw = [
        _probe(
            is_success=False,
            http_status=503,
            total_time_ms=50.0,
        )
    ]
    cleaned, report = preprocess_raw_probes(raw)
    cp = cleaned[0]
    assert cp.is_http_5xx is True
    # 5xx server responded → not a failed connection/timeout probe
    assert cp.is_timeout is False


def test_http_4xx_is_not_failed_probe():
    """HTTP 4xx means server responded — not a probe-level failure when is_success=True."""
    raw = [_probe(is_success=True, http_status=404, total_time_ms=30.0)]
    cleaned, report = preprocess_raw_probes(raw)
    cp = cleaned[0]
    assert cp.is_http_4xx is True
    assert cp.is_failed_probe is False


# ---------------------------------------------------------------------------
# Duplicate record deduplication
# ---------------------------------------------------------------------------


def test_duplicate_records_deduplicated():
    ts = "2026-01-01T00:00:00Z"
    raw = [_probe(timestamp=ts, source_id=1), _probe(timestamp=ts, source_id=2)]
    cleaned, report = preprocess_raw_probes(raw)
    assert len(cleaned) == 1
    assert report.duplicate_count == 1


def test_different_timestamps_not_deduplicated():
    raw = [
        _probe(timestamp="2026-01-01T00:00:00Z"),
        _probe(timestamp="2026-01-01T00:01:00Z"),
    ]
    cleaned, report = preprocess_raw_probes(raw)
    assert len(cleaned) == 2
    assert report.duplicate_count == 0


# ---------------------------------------------------------------------------
# Extreme latency flagged but kept
# ---------------------------------------------------------------------------


def test_extreme_latency_flagged():
    cfg = FeatureConfig(max_plausible_latency_ms=10_000.0)
    raw = [_probe(total_time_ms=50_000.0)]
    cleaned, report = preprocess_raw_probes(raw, feature_config=cfg)
    # Extreme latency → timing nulled but probe retained
    assert len(cleaned) == 1
    assert cleaned[0].total_time_ms is None
    assert report.corrupt_outlier_count >= 1


# ---------------------------------------------------------------------------
# Invalid timestamp → dropped
# ---------------------------------------------------------------------------


def test_invalid_timestamp_dropped():
    raw = [_probe(timestamp="not-a-date")]
    cleaned, report = preprocess_raw_probes(raw)
    assert len(cleaned) == 0
    assert report.dropped_invalid_timestamp == 1


# ---------------------------------------------------------------------------
# PreprocessingReport counters accuracy
# ---------------------------------------------------------------------------


def test_report_counters_accurate():
    raw = [
        _probe(timestamp="2026-01-01T00:00:00Z"),  # valid
        _probe(timestamp="2026-01-01T00:00:00Z"),  # duplicate
        _probe(timestamp="bad"),  # invalid timestamp
        _probe(
            timestamp="2026-01-01T00:01:00Z",
            is_success=False,
            error_type="ConnectTimeoutError",
            http_status=None,
            total_time_ms=None,
        ),
    ]
    cleaned, report = preprocess_raw_probes(raw)
    assert report.raw_count == 4
    assert report.dropped_invalid_timestamp == 1
    assert report.duplicate_count == 1
    assert report.failed_probe_count >= 1
