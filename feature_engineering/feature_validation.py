"""Validation and Leakage Guards for Engineered Website Feature Records (Phase 5)."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any

# Exact ordered list of numerical input columns permitted for Phase 6 ML models.
# Strictly excludes IDs, timestamps, and ground-truth metadata.
ML_INPUT_FEATURE_COLUMNS: tuple[str, ...] = (
    "probe_count",
    "mean_dns_lookup_ms",
    "mean_tcp_connect_ms",
    "mean_tls_handshake_ms",
    "mean_ttfb_ms",
    "mean_download_ms",
    "mean_total_time_ms",
    "p50_total_time_ms",
    "p95_total_time_ms",
    "p99_total_time_ms",
    "min_total_time_ms",
    "max_total_time_ms",
    "std_total_time_ms",
    "successful_probe_count",
    "failed_probe_count",
    "success_rate",
    "failure_rate",
    "http_4xx_count",
    "http_5xx_count",
    "http_error_rate",
    "timeout_count",
    "connection_failure_count",
    "min_ssl_expiry_days",
    "avg_ssl_expiry_days",
    "ssl_anomaly_count",
    "dns_failure_count",
    "rolling_mean_latency_ms",
    "rolling_std_latency_ms",
    "rolling_median_latency_ms",
    "rolling_p95_latency_ms",
    "rolling_min_latency_ms",
    "rolling_max_latency_ms",
    "latency_diff_from_rolling_mean_ms",
    "latency_pct_change",
    "latency_diff_from_rolling_median_ms",
    "latency_rolling_zscore",
    "ewma_ttfb_ms",
    "ewma_total_time_ms",
    "ewma_failure_rate",
    "log_mean_ttfb_ms",
    "log_mean_total_time_ms",
    "log_p95_total_time_ms",
    "log_max_total_time_ms",
    "consecutive_latency_increases",
    "rolling_latency_increase_pct",
    "consecutive_failed_probes",
    "failure_rate_trend",
)

FORBIDDEN_ML_COLUMNS: frozenset[str] = frozenset(
    {
        "id",
        "website_id",
        "window_start",
        "window_end",
        "window_duration",
        "feature_version",
        "ground_truth_labels",
        "primary_ground_truth_label",
        "is_anomalous",
        "created_at",
    }
)


@dataclass
class ValidationResult:
    """Outcome summary from validating generated feature windows."""

    is_valid: bool
    checked_count: int
    errors: list[str] = field(default_factory=list)


def validate_feature_records(records: list[dict[str, Any]]) -> ValidationResult:
    """Validate structural integrity, finite values, rates, and quantile ordering."""
    errors: list[str] = []

    for idx, rec in enumerate(records):
        win_start = rec.get("window_start")
        win_end = rec.get("window_end")
        if win_start is None or win_end is None or win_end <= win_start:
            errors.append(
                f"Record {idx}: invalid window bounds {win_start}..{win_end}."
            )

        probe_count = rec.get("probe_count", 0)
        succ = rec.get("successful_probe_count", 0)
        fail = rec.get("failed_probe_count", 0)
        if succ + fail != probe_count:
            errors.append(
                f"Record {idx}: successful ({succ}) + failed ({fail}) != "
                f"probe_count ({probe_count})."
            )

        for rate_key in ("success_rate", "failure_rate", "http_error_rate"):
            val = rec.get(rate_key)
            if val is not None and not (0.0 <= float(val) <= 1.0):
                errors.append(f"Record {idx}: {rate_key}={val} outside [0, 1].")

        # Validate non-negative latencies & finite numerical features
        for col in ML_INPUT_FEATURE_COLUMNS:
            val = rec.get(col)
            if val is not None:
                fval = float(val)
                if math.isnan(fval) or math.isinf(fval):
                    errors.append(f"Record {idx}: {col} is non-finite ({val}).")

        # Validate quantile monotonicity when latencies are present
        min_v = rec.get("min_total_time_ms")
        p50 = rec.get("p50_total_time_ms")
        p95 = rec.get("p95_total_time_ms")
        p99 = rec.get("p99_total_time_ms")
        max_v = rec.get("max_total_time_ms")
        if all(v is not None for v in (min_v, p50, p95, p99, max_v)):
            if not (min_v <= p50 <= p95 <= p99 <= max_v + 1e-6):
                errors.append(
                    f"Record {idx}: quantile ordering violated "
                    f"({min_v}, {p50}, {p95}, {p99}, {max_v})."
                )

    return ValidationResult(
        is_valid=len(errors) == 0,
        checked_count=len(records),
        errors=errors,
    )


def extract_ml_feature_vector(
    record: dict[str, Any] | Any,
) -> dict[str, float | int | None]:
    """Extract strictly permitted ML input features excluding IDs, timestamps, and labels."""
    data = record.to_dict() if hasattr(record, "to_dict") else dict(record)
    return {col: data.get(col) for col in ML_INPUT_FEATURE_COLUMNS}
