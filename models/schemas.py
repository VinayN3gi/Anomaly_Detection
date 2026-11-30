"""Pydantic Request and Response Schemas for Website Monitoring APIs."""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class WebsiteCreate(BaseModel):
    """Schema for registering a new website for continuous monitoring."""

    url: str = Field(
        ...,
        description="Publicly accessible HTTP/HTTPS website URL.",
        examples=["https://example.com"],
    )
    name: str | None = Field(
        None,
        description="Optional human-readable label for the website.",
        examples=["Example Prod"],
    )
    check_interval: int = Field(
        60,
        ge=60,
        le=86400,
        description="Monitoring check frequency in seconds (minimum 60s, default 60s).",
    )


class WebsiteUpdate(BaseModel):
    """Schema for updating an existing website's monitoring parameters."""

    name: str | None = None
    check_interval: int | None = Field(None, ge=60, le=86400)
    is_active: bool | None = None


class CheckResultResponse(BaseModel):
    """Detailed telemetry metrics for an individual monitoring check."""

    id: int | None = None
    website_id: int | None = None
    timestamp: str
    is_up: bool
    status: str
    http_status_code: int | None
    response_time_ms: float
    ttfb_ms: float
    dns_time_ms: float
    ssl_valid: bool | None
    ssl_expiry_date: str | None
    ssl_days_remaining: int | None
    response_size_bytes: int
    redirect_count: int
    resolved_ip: str | None = None
    error_message: str | None = None

    # Phase 2 metrics
    dns_lookup_ms: float | None = None
    tcp_connect_ms: float | None = None
    tls_handshake_ms: float | None = None
    download_ms: float | None = None
    total_time_ms: float | None = None
    http_status: int | None = None
    ssl_expiry_days: int | None = None
    dns_success: bool = True
    is_success: bool = True
    error_type: str | None = None


class WebsiteStatsResponse(BaseModel):
    """Aggregated uptime and performance statistics."""

    website_id: int
    url: str
    total_checks: int
    uptime_percentage: float
    error_rate_percentage: float
    avg_response_time_ms: float
    avg_ttfb_ms: float
    avg_dns_time_ms: float
    min_response_time_ms: float | None = None
    max_response_time_ms: float | None = None


class WebsiteResponse(BaseModel):
    """Detailed metadata and latest telemetry for a registered website."""

    id: int
    url: str
    name: str | None
    check_interval: int
    is_active: bool
    created_at: str
    updated_at: str
    latest_check: CheckResultResponse | None = None
    stats: dict[str, Any] | None = None
