"""Pydantic Request/Response Schemas for Phase 5 Feature Engineering API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------


class FeatureProcessRequest(BaseModel):
    """Body for POST /api/features/process."""

    website_id: int | None = Field(
        default=None,
        description="Process a single website. Omit to process all active websites.",
    )
    start_time: datetime | None = Field(
        default=None,
        description="Inclusive UTC start of the processing window.",
    )
    end_time: datetime | None = Field(
        default=None,
        description="Exclusive UTC end of the processing window.",
    )
    reprocess: bool = Field(
        default=False,
        description="Delete and recompute existing features in the requested range.",
    )
    window_durations: list[int] | None = Field(
        default=None,
        description=(
            "Override default window durations in seconds (e.g. [60, 300, 900]). "
            "Omit to use the configured FEATURE_WINDOWS defaults."
        ),
    )


# ---------------------------------------------------------------------------
# Per-website summary returned by process endpoint
# ---------------------------------------------------------------------------


class WebsiteProcessSummary(BaseModel):
    """Per-website processing result included in FeatureProcessResponse."""

    website_id: int
    feature_version: str
    window_durations: list[int]
    raw_probes_read: int
    cleaned_probes: int
    duplicates_removed: int
    windows_computed: int
    inserted: int
    updated: int
    skipped: int
    duration_ms: float


class FeatureProcessResponse(BaseModel):
    """Response body for POST /api/features/process."""

    websites_processed: int
    websites_failed: int
    total_windows_computed: int
    total_inserted: int
    total_updated: int
    total_skipped: int
    duration_ms: float
    results: list[WebsiteProcessSummary] = Field(default_factory=list)
    failures: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Feature record response
# ---------------------------------------------------------------------------


class FeatureRecordResponse(BaseModel):
    """Full WebsiteFeature row returned from the API."""

    id: int
    website_id: int
    window_start: datetime
    window_end: datetime
    window_duration: int
    feature_version: str

    # --- Latency features ---
    probe_count: int | None = None
    mean_dns_lookup_ms: float | None = None
    mean_tcp_connect_ms: float | None = None
    mean_tls_handshake_ms: float | None = None
    mean_ttfb_ms: float | None = None
    mean_download_ms: float | None = None
    mean_total_time_ms: float | None = None
    p50_total_time_ms: float | None = None
    p95_total_time_ms: float | None = None
    p99_total_time_ms: float | None = None
    min_total_time_ms: float | None = None
    max_total_time_ms: float | None = None
    std_total_time_ms: float | None = None

    # --- Availability features ---
    successful_probe_count: int | None = None
    failed_probe_count: int | None = None
    success_rate: float | None = None
    failure_rate: float | None = None
    http_4xx_count: int | None = None
    http_5xx_count: int | None = None
    http_error_rate: float | None = None
    timeout_count: int | None = None
    connection_failure_count: int | None = None

    # --- SSL / DNS features ---
    min_ssl_expiry_days: float | None = None
    avg_ssl_expiry_days: float | None = None
    ssl_anomaly_count: int | None = None
    dns_failure_count: int | None = None

    # --- Rolling / degradation features ---
    rolling_mean_latency_ms: float | None = None
    rolling_std_latency_ms: float | None = None
    rolling_median_latency_ms: float | None = None
    rolling_p95_latency_ms: float | None = None
    rolling_min_latency_ms: float | None = None
    rolling_max_latency_ms: float | None = None
    latency_diff_from_rolling_mean_ms: float | None = None
    latency_pct_change: float | None = None
    latency_diff_from_rolling_median_ms: float | None = None
    latency_rolling_zscore: float | None = None
    consecutive_latency_increases: int | None = None
    rolling_latency_increase_pct: float | None = None
    consecutive_failed_probes: int | None = None
    failure_rate_trend: float | None = None

    # --- EWMA / transformed features ---
    ewma_ttfb_ms: float | None = None
    ewma_total_time_ms: float | None = None
    ewma_failure_rate: float | None = None
    log_mean_ttfb_ms: float | None = None
    log_mean_total_time_ms: float | None = None
    log_p95_total_time_ms: float | None = None
    log_max_total_time_ms: float | None = None

    # --- Ground-truth metadata (never ML inputs) ---
    ground_truth_labels: list[str] | None = None
    primary_ground_truth_label: str | None = None
    is_anomalous: bool | None = None

    created_at: datetime | None = None

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# Statistics response
# ---------------------------------------------------------------------------


class FeatureStatisticsResponse(BaseModel):
    """Aggregate statistics returned by GET /api/features/statistics."""

    total_feature_records: int
    anomalous_windows: int
    normal_windows: int
    unlabeled_windows: int
    windows_by_duration_seconds: dict[str, int]
    latest_window_start: str | None = None
