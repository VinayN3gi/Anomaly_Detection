"""Alert Severity Classification for Phase 8.

Severity Mapping Rules (LOW, MEDIUM, HIGH, CRITICAL):
1. Preserves existing Phase 6 severity when available as a floor.
2. Upgrades severity based on operational impact signals:
   - Website unavailable / complete outage (failure_rate >= 0.8 or consecutive_failed >= 3)
     or expired SSL (ssl_expiry_days <= 0) -> CRITICAL
   - High HTTP 5xx error rate (>= 0.25), imminent SSL expiry (<= 7 days),
     high anomaly magnitude (>= 4.0), or >= 3 agreeing detectors -> HIGH
   - Elevated failure/error rate, SSL expiry <= 14 days, or >= 2 detectors -> MEDIUM
   - Otherwise preserves rule default severity without inventing missing inputs.
"""

from __future__ import annotations

from typing import Any

from alerting.config import SEVERITY_RANK, VALID_SEVERITIES


def max_alert_severity(severities: list[str]) -> str:
    """Return the highest severity from a list, defaulting to LOW."""
    best = "LOW"
    best_rank = 0
    for s in severities:
        norm = str(s or "").upper()
        rank = SEVERITY_RANK.get(norm, 0)
        if rank > best_rank and norm in VALID_SEVERITIES:
            best = norm
            best_rank = rank
    return best


def classify_alert_severity(
    base_severity: str | None = None,
    phase6_severity: str | None = None,
    anomaly_score: float | None = None,
    failure_rate: float | None = None,
    http_error_rate: float | None = None,
    ssl_expiry_days: int | None = None,
    ssl_valid: bool | None = None,
    agreeing_detectors: int = 1,
    consecutive_failed_probes: int = 0,
    failure_duration_seconds: float | None = None,
) -> str:
    """Determine operational alert severity from real telemetry and Phase 6 signals."""
    candidates: list[str] = []
    if base_severity and str(base_severity).upper() in VALID_SEVERITIES:
        candidates.append(str(base_severity).upper())
    if phase6_severity and str(phase6_severity).upper() in VALID_SEVERITIES:
        candidates.append(str(phase6_severity).upper())

    if ssl_valid is False or (ssl_expiry_days is not None and ssl_expiry_days <= 0):
        candidates.append("CRITICAL")
    elif ssl_expiry_days is not None and ssl_expiry_days <= 7:
        candidates.append("HIGH")
    elif ssl_expiry_days is not None and ssl_expiry_days <= 14:
        candidates.append("MEDIUM")

    if failure_rate is not None:
        if failure_rate >= 0.8:
            candidates.append("CRITICAL")
        elif failure_rate >= 0.3:
            candidates.append("HIGH")
        elif failure_rate > 0.05:
            candidates.append("MEDIUM")

    if consecutive_failed_probes >= 3:
        candidates.append("CRITICAL")
    elif consecutive_failed_probes >= 2:
        candidates.append("HIGH")

    if http_error_rate is not None:
        if http_error_rate >= 0.5:
            candidates.append("CRITICAL")
        elif http_error_rate >= 0.2:
            candidates.append("HIGH")
        elif http_error_rate > 0.05:
            candidates.append("MEDIUM")

    if anomaly_score is not None:
        mag = abs(float(anomaly_score))
        if mag >= 6.0:
            candidates.append("CRITICAL")
        elif mag >= 4.0:
            candidates.append("HIGH")
        elif mag >= 2.5:
            candidates.append("MEDIUM")

    if agreeing_detectors >= 4:
        candidates.append("CRITICAL")
    elif agreeing_detectors >= 3:
        candidates.append("HIGH")
    elif agreeing_detectors >= 2:
        candidates.append("MEDIUM")

    if failure_duration_seconds is not None and failure_duration_seconds >= 900:
        candidates.append("HIGH")

    return max_alert_severity(candidates)


def severity_meets_minimum(severity: str, min_severity: str) -> bool:
    """Check whether `severity` is at least `min_severity`."""
    return SEVERITY_RANK.get(severity.upper(), 0) >= SEVERITY_RANK.get(
        min_severity.upper(), 1
    )


def summarize_severity_inputs(context: dict[str, Any]) -> dict[str, Any]:
    """Extract only present severity inputs without inventing missing fields."""
    keys = (
        "failure_rate",
        "http_error_rate",
        "min_ssl_expiry_days",
        "anomaly_score",
        "consecutive_failed_probes",
    )
    return {k: context[k] for k in keys if context.get(k) is not None}
