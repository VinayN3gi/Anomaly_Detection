"""Raw Website Telemetry Preprocessing and Validation Module (Phase 5).

Cleans, deduplicates, and validates raw monitoring telemetry without modifying
source database rows or fabricating missing measurements as zero.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
from typing import Any, Iterable

from feature_engineering.feature_config import FeatureConfig


TIMEOUT_ERROR_TYPES = frozenset(
    {
        "ConnectTimeoutError",
        "ReadTimeoutError",
        "TimeoutError",
        "TLSTimeoutError",
        "DNSTimeoutError",
    }
)
CONNECTION_ERROR_TYPES = frozenset(
    {
        "ConnectError",
        "TCPConnectionError",
        "ConnectionError",
        "ConnectionRefusedError",
        "ConnectionResetError",
    }
)


def parse_utc_timestamp(value: Any) -> datetime | None:
    """Parse datetime or ISO-8601 string into UTC-aware datetime; return None if invalid."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return (
                parsed.replace(tzinfo=timezone.utc)
                if parsed.tzinfo is None
                else parsed.astimezone(timezone.utc)
            )
        except ValueError:
            return None
    return None


def _clean_timing(
    value: Any,
    max_plausible_ms: float,
    stats: "PreprocessingReport",
) -> float | None:
    """Validate an individual timing observation in milliseconds without zero-filling."""
    if value is None:
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        stats.invalid_timing_count += 1
        return None

    if math.isnan(num) or math.isinf(num) or num < 0.0:
        stats.invalid_timing_count += 1
        return None

    if num > max_plausible_ms:
        stats.corrupt_outlier_count += 1
        return None

    return num


def _to_record_dict(raw: Any) -> dict[str, Any]:
    """Convert ORM model or mapping row into a detached mutable dictionary."""
    if isinstance(raw, dict):
        return dict(raw)
    if hasattr(raw, "to_dict"):
        return dict(raw.to_dict())
    raise TypeError(f"Unsupported raw probe object type: {type(raw)!r}")


@dataclass
class CleanedProbe:
    """Validated, UTC-normalized, non-mutating probe telemetry record."""

    source_id: int | None
    website_id: int
    timestamp: datetime
    dns_lookup_ms: float | None
    tcp_connect_ms: float | None
    tls_handshake_ms: float | None
    ttfb_ms: float | None
    download_ms: float | None
    total_time_ms: float | None
    http_status: int | None
    ssl_expiry_days: int | None
    ssl_valid: bool | None
    dns_success: bool
    is_success: bool
    is_failed_probe: bool
    is_timeout: bool
    is_connection_failure: bool
    is_ssl_anomaly: bool
    is_dns_failure: bool
    is_http_4xx: bool
    is_http_5xx: bool
    has_extreme_latency: bool
    error_type: str | None = None


@dataclass
class PreprocessingReport:
    """Diagnostic counters produced during raw telemetry cleaning."""

    raw_count: int = 0
    cleaned_count: int = 0
    dropped_invalid_timestamp: int = 0
    dropped_invalid_website: int = 0
    duplicate_count: int = 0
    invalid_timing_count: int = 0
    corrupt_outlier_count: int = 0
    extreme_latency_count: int = 0
    invalid_status_count: int = 0
    failed_probe_count: int = 0
    warnings: list[str] = field(default_factory=list)


def preprocess_raw_probes(
    raw_records: Iterable[Any],
    feature_config: FeatureConfig | None = None,
) -> tuple[list[CleanedProbe], PreprocessingReport]:
    """Clean, validate, and deduplicate raw monitoring probes without data fabrication.

    Preserves failed probes and NULL measurements cleanly so downstream statistical
    windows never confuse missing optional metrics with zero latency.
    """
    cfg = feature_config or FeatureConfig()
    report = PreprocessingReport()
    dedup_map: dict[tuple[int, datetime], CleanedProbe] = {}

    for raw_item in raw_records:
        report.raw_count += 1
        rec = _to_record_dict(raw_item)

        website_id = rec.get("website_id")
        if not isinstance(website_id, int) or website_id <= 0:
            report.dropped_invalid_website += 1
            continue

        ts = parse_utc_timestamp(rec.get("timestamp"))
        if ts is None:
            report.dropped_invalid_timestamp += 1
            continue

        # Validate HTTP status (100-599)
        raw_status = rec.get("http_status")
        if raw_status is None:
            raw_status = rec.get("http_status_code")
        http_status: int | None = None
        if raw_status is not None:
            try:
                parsed_status = int(raw_status)
                if 100 <= parsed_status <= 599:
                    http_status = parsed_status
                else:
                    report.invalid_status_count += 1
            except (TypeError, ValueError):
                report.invalid_status_count += 1

        dns_success = bool(rec.get("dns_success", True))
        raw_is_success = bool(rec.get("is_success", rec.get("is_up", False)))
        error_type = rec.get("error_type")
        error_msg = rec.get("error_message") or ""
        err_combined = f"{error_type or ''} {error_msg}".lower()

        is_timeout = (
            error_type in TIMEOUT_ERROR_TYPES
            or "timeout" in err_combined
            or "timed out" in err_combined
        )
        is_connection_failure = (
            error_type in CONNECTION_ERROR_TYPES
            or "connecterror" in err_combined
            or "connection failed" in err_combined
            or "connection refused" in err_combined
            or "connection reset" in err_combined
        )
        is_http_4xx = http_status is not None and 400 <= http_status < 500
        is_http_5xx = http_status is not None and http_status >= 500
        is_dns_failure = (not dns_success) or ("dns" in (error_type or "").lower())

        # Determine probe success consistently with Phase 2 status definitions:
        # HTTP 5xx, timeout, connection failure, DNS failure -> failed probe.
        # HTTP 4xx -> probe responded (UP) but is_success=False (HTTP error).
        is_failed = (
            (not raw_is_success)
            or is_http_5xx
            or is_timeout
            or is_connection_failure
            or is_dns_failure
        )
        if is_failed:
            report.failed_probe_count += 1

        # Extract timings preserving NULLs cleanly.
        # Only fall back to Phase 1 aliases when primary Phase 2/3 value is absent AND
        # the probe actually succeeded with a positive legacy timing.
        raw_total = rec.get("total_time_ms")
        if raw_total is None and raw_is_success:
            legacy_total = rec.get("response_time_ms")
            if legacy_total is not None and float(legacy_total) > 0.0:
                raw_total = legacy_total

        raw_dns = rec.get("dns_lookup_ms")
        if raw_dns is None and dns_success and raw_is_success:
            legacy_dns = rec.get("dns_time_ms")
            if legacy_dns is not None and float(legacy_dns) > 0.0:
                raw_dns = legacy_dns

        raw_ttfb = rec.get("ttfb_ms")
        if raw_ttfb == 0.0 and raw_total is None and is_failed:
            raw_ttfb = None

        dns_ms = _clean_timing(raw_dns, cfg.max_plausible_latency_ms, report)
        tcp_ms = _clean_timing(
            rec.get("tcp_connect_ms"), cfg.max_plausible_latency_ms, report
        )
        tls_ms = _clean_timing(
            rec.get("tls_handshake_ms"), cfg.max_plausible_latency_ms, report
        )
        ttfb_ms = _clean_timing(raw_ttfb, cfg.max_plausible_latency_ms, report)
        download_ms = _clean_timing(
            rec.get("download_ms"), cfg.max_plausible_latency_ms, report
        )
        total_ms = _clean_timing(raw_total, cfg.max_plausible_latency_ms, report)

        has_extreme_latency = (
            total_ms is not None and total_ms >= cfg.extreme_outlier_threshold_ms
        )
        if has_extreme_latency:
            report.extreme_latency_count += 1

        ssl_valid_raw = rec.get("ssl_valid")
        ssl_valid = bool(ssl_valid_raw) if ssl_valid_raw is not None else None
        raw_ssl_days = rec.get("ssl_expiry_days")
        if raw_ssl_days is None:
            raw_ssl_days = rec.get("ssl_days_remaining")
        ssl_expiry_days: int | None = None
        if raw_ssl_days is not None:
            try:
                ssl_expiry_days = int(raw_ssl_days)
            except (TypeError, ValueError):
                ssl_expiry_days = None

        is_ssl_anomaly = (
            ssl_valid is False
            or (
                ssl_expiry_days is not None
                and ssl_expiry_days < cfg.ssl_expiry_warning_days
            )
            or ("ssl" in (error_type or "").lower())
            or ("tls" in (error_type or "").lower())
        )

        cleaned = CleanedProbe(
            source_id=rec.get("id"),
            website_id=website_id,
            timestamp=ts,
            dns_lookup_ms=dns_ms,
            tcp_connect_ms=tcp_ms,
            tls_handshake_ms=tls_ms,
            ttfb_ms=ttfb_ms,
            download_ms=download_ms,
            total_time_ms=total_ms,
            http_status=http_status,
            ssl_expiry_days=ssl_expiry_days,
            ssl_valid=ssl_valid,
            dns_success=dns_success,
            is_success=not is_failed,
            is_failed_probe=is_failed,
            is_timeout=is_timeout,
            is_connection_failure=is_connection_failure,
            is_ssl_anomaly=is_ssl_anomaly,
            is_dns_failure=is_dns_failure,
            is_http_4xx=is_http_4xx,
            is_http_5xx=is_http_5xx,
            has_extreme_latency=has_extreme_latency,
            error_type=error_type,
        )

        key = (website_id, ts)
        if key in dedup_map:
            report.duplicate_count += 1
            existing = dedup_map[key]
            # Prefer record with higher source ID when duplicates share identical timestamp
            if (cleaned.source_id or 0) >= (existing.source_id or 0):
                dedup_map[key] = cleaned
        else:
            dedup_map[key] = cleaned

    ordered = sorted(dedup_map.values(), key=lambda p: (p.website_id, p.timestamp))
    report.cleaned_count = len(ordered)
    return ordered, report
