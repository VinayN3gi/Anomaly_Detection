"""Configuration & Constants for Phase 8 Smart Alerting & Incident Management."""

from __future__ import annotations

from dataclasses import dataclass, field

import config as app_config

VALID_SEVERITIES: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK: dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
VALID_RULE_TYPES: tuple[str, ...] = (
    "availability",
    "performance",
    "ssl",
    "ml_anomaly",
)
VALID_CONFIRMATION_MODES: tuple[str, ...] = (
    "single",
    "n_of_m",
    "consecutive",
    "detector_agreement",
)
VALID_INCIDENT_STATUSES: tuple[str, ...] = (
    "OPEN",
    "ACKNOWLEDGED",
    "RESOLVED",
    "SUPPRESSED",
)
VALID_NOTIFICATION_CHANNELS: tuple[str, ...] = ("in_app", "email", "slack")


@dataclass
class AlertingConfig:
    """Central configuration for rule evaluation, confirmation, incidents, and recovery."""

    confirmation_mode: str = app_config.ALERT_CONFIRMATION_MODE
    confirmation_n: int = app_config.ALERT_CONFIRMATION_N
    confirmation_m: int = app_config.ALERT_CONFIRMATION_M
    detector_agreement_min: int = app_config.ALERT_DETECTOR_AGREEMENT_MIN
    cooldown_seconds: int = app_config.ALERT_COOLDOWN_SECONDS
    grouping_window_seconds: int = app_config.INCIDENT_GROUPING_WINDOW_SECONDS
    recovery_consecutive_probes: int = app_config.INCIDENT_RECOVERY_CONSECUTIVE_PROBES
    reopen_window_seconds: int = app_config.INCIDENT_REOPEN_WINDOW_SECONDS
    max_notification_retries: int = app_config.NOTIFICATION_MAX_RETRIES
    rate_limit_per_min: int = app_config.NOTIFICATION_RATE_LIMIT_PER_MIN

    # Severity-aware N-of-M confirmation overrides
    severity_confirmation_overrides: dict[str, tuple[int, int]] = field(
        default_factory=lambda: {
            "CRITICAL": (2, 3),
            "HIGH": (2, 4),
            "MEDIUM": (3, 5),
            "LOW": (4, 6),
        }
    )

    # Recovery thresholds per category
    recovery_max_latency_ms: float = 1500.0
    recovery_max_http_error_rate: float = 0.05
    recovery_min_ssl_expiry_days: int = 14

    def validate(self) -> None:
        """Validate alerting configuration invariants."""
        if self.confirmation_mode not in VALID_CONFIRMATION_MODES:
            raise ValueError(
                f"confirmation_mode must be one of {VALID_CONFIRMATION_MODES}"
            )
        if self.confirmation_n < 1 or self.confirmation_m < self.confirmation_n:
            raise ValueError("Require 1 <= confirmation_n <= confirmation_m.")
        if self.cooldown_seconds < 0 or self.grouping_window_seconds < 0:
            raise ValueError("Time windows must be >= 0.")
        if self.recovery_consecutive_probes < 1:
            raise ValueError("recovery_consecutive_probes must be >= 1.")
