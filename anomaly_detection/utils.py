"""Shared Utilities, Result Types, Severity Classification, and Explanations (Phase 6)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
from typing import Any

SEVERITY_LEVELS: tuple[str, ...] = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK: dict[str, int] = {lvl: idx for idx, lvl in enumerate(SEVERITY_LEVELS)}

METRIC_DESCRIPTIONS: dict[str, str] = {
    "mean_total_time_ms": "Total response latency",
    "p95_total_time_ms": "P95 total response latency",
    "mean_ttfb_ms": "Time to First Byte (TTFB)",
    "mean_dns_lookup_ms": "DNS lookup latency",
    "mean_tcp_connect_ms": "TCP connection latency",
    "mean_tls_handshake_ms": "TLS handshake latency",
    "failure_rate": "Probe failure rate",
    "http_error_rate": "HTTP 4xx/5xx error rate",
    "http_5xx_count": "HTTP 5xx server errors",
    "http_4xx_count": "HTTP 4xx client errors",
    "min_ssl_expiry_days": "SSL certificate days remaining",
    "ssl_anomaly_count": "SSL certificate anomalies",
    "dns_failure_count": "DNS resolution failures",
    "ewma_total_time_ms": "EWMA total latency baseline",
    "ewma_ttfb_ms": "EWMA TTFB baseline",
    "ewma_failure_rate": "EWMA failure-rate baseline",
    "consecutive_latency_increases": "Gradual response-time degradation",
    "multivariate_ml": "Combined multi-metric pattern",
}


def ensure_utc(value: datetime | str) -> datetime:
    """Normalize a datetime or ISO-8601 string into UTC-aware datetime."""
    if isinstance(value, str):
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    elif isinstance(value, datetime):
        dt = value
    else:
        raise TypeError(f"Expected datetime or str, got {type(value)!r}")
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_feature_dict(record: Any) -> dict[str, Any]:
    """Convert WebsiteFeature ORM object or dict into a detached dict."""
    if isinstance(record, dict):
        return dict(record)
    if hasattr(record, "to_dict"):
        return dict(record.to_dict())
    raise TypeError(f"Unsupported feature record type: {type(record)!r}")


def safe_float(value: Any) -> float | None:
    """Return finite float or None."""
    if value is None:
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(num) or math.isinf(num):
        return None
    return num


def max_severity(severities: list[str]) -> str:
    """Return the highest severity level from a list of severities."""
    if not severities:
        return "NONE"
    return max(severities, key=lambda s: SEVERITY_RANK.get(str(s).upper(), 0))


def classify_severity(
    is_anomaly: bool,
    magnitude: float = 0.0,
    failure_rate: float | None = None,
    http_error_rate: float | None = None,
    ssl_expiry_days: int | None = None,
    dns_failure_count: int | None = None,
    independent_detector_count: int = 1,
) -> str:
    """Classify anomaly severity (NONE, LOW, MEDIUM, HIGH, CRITICAL) from impact."""
    if not is_anomaly:
        return "NONE"

    fail_r = failure_rate or 0.0
    http_r = http_error_rate or 0.0
    dns_f = dns_failure_count or 0

    if (
        fail_r >= 0.75
        or http_r >= 0.75
        or (ssl_expiry_days is not None and ssl_expiry_days <= 3)
        or magnitude >= 6.0
        or (independent_detector_count >= 4 and fail_r >= 0.3)
    ):
        return "CRITICAL"

    if (
        fail_r >= 0.35
        or http_r >= 0.40
        or dns_f >= 3
        or (ssl_expiry_days is not None and ssl_expiry_days <= 7)
        or magnitude >= 4.0
        or independent_detector_count >= 3
    ):
        return "HIGH"

    if (
        fail_r >= 0.15
        or http_r >= 0.20
        or dns_f >= 1
        or (ssl_expiry_days is not None and ssl_expiry_days <= 14)
        or magnitude >= 2.5
        or independent_detector_count >= 2
    ):
        return "MEDIUM"

    return "LOW"


def build_ground_explanation(
    detected_metrics: list[str],
    is_anomaly: bool,
    source_kind: str = "rule",
    extra_notes: list[str] | None = None,
) -> str:
    """Build a concise, human-readable explanation strictly grounded in observed metrics."""
    if not is_anomaly:
        return "No anomalies detected; observed metrics remain within expected bounds."

    parts: list[str] = []
    if extra_notes:
        parts.extend(extra_notes)
    elif detected_metrics:
        readable = [METRIC_DESCRIPTIONS.get(m, m) for m in detected_metrics[:4]]
        if source_kind == "ml":
            parts.append(
                f"Unsupervised ML model flagged unusual multi-metric behavior across: "
                f"{', '.join(readable)}."
            )
        else:
            parts.append(f"Anomalous behavior detected in: {', '.join(readable)}.")
    else:
        parts.append("Anomalous website telemetry pattern detected.")
    return " ".join(parts)


@dataclass
class DetectorResult:
    """Standardized output returned by every individual or combined detector."""

    detection_method: str
    is_anomaly: bool
    severity: str
    anomaly_score: float | None = None
    detected_metrics: list[str] = field(default_factory=list)
    explanation: str = ""
    model_version: str = "rule-v1"
    status: str = "OK"  # "OK" | "INSUFFICIENT_DATA" | "UNAVAILABLE"
    detector_metadata: dict[str, Any] = field(default_factory=dict)

    def to_persistence_dict(
        self,
        website_id: int,
        window_start: datetime,
        window_end: datetime,
        window_duration: int,
        detected_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Convert to a dict ready for AnomalyRepository persistence."""
        return {
            "website_id": website_id,
            "window_start": ensure_utc(window_start),
            "window_end": ensure_utc(window_end),
            "window_duration": window_duration,
            "is_anomaly": bool(self.is_anomaly),
            "severity": self.severity if self.is_anomaly else "NONE",
            "detection_method": self.detection_method,
            "anomaly_score": safe_float(self.anomaly_score),
            "detected_metrics": list(self.detected_metrics),
            "explanation": self.explanation,
            "model_version": self.model_version or "rule-v1",
            "detector_metadata": dict(self.detector_metadata),
            "detected_at": detected_at or datetime.now(timezone.utc),
        }
