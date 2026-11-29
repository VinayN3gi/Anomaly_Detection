"""Duplicate Alert Suppression & Notification Deduplication (Phase 8)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from alerting.config import AlertingConfig, SEVERITY_RANK
from anomaly_detection.utils import ensure_utc


@dataclass
class SuppressionDecision:
    """Result of duplicate suppression check against an active incident."""

    suppress_notification: bool
    severity_escalated: bool
    reason: str


class DeduplicationManager:
    """Prevents notification storms while preserving suppressed alert records."""

    def __init__(self, config: AlertingConfig | None = None) -> None:
        self.config = config or AlertingConfig()

    def evaluate_suppression(
        self,
        active_incident: dict[str, Any] | None,
        new_severity: str,
        now_utc: datetime | None = None,
        cooldown_override: int | None = None,
    ) -> SuppressionDecision:
        """Decide whether to suppress notification for an ongoing incident."""
        if active_incident is None:
            return SuppressionDecision(
                suppress_notification=False,
                severity_escalated=False,
                reason="No active incident; new incident notification required.",
            )

        ref_now = ensure_utc(now_utc or datetime.now(timezone.utc))
        curr_sev = str(active_incident.get("severity") or "LOW").upper()
        new_sev = new_severity.upper()
        escalated = SEVERITY_RANK.get(new_sev, 0) > SEVERITY_RANK.get(curr_sev, 0)

        if escalated:
            return SuppressionDecision(
                suppress_notification=False,
                severity_escalated=True,
                reason=f"Severity escalated from {curr_sev} to {new_sev}; bypassing cooldown.",
            )

        cooldown = (
            cooldown_override
            if cooldown_override is not None
            else self.config.cooldown_seconds
        )
        last_notified = active_incident.get("last_notified_at")
        if last_notified is None:
            return SuppressionDecision(
                suppress_notification=False,
                severity_escalated=False,
                reason="Incident has not been notified yet.",
            )

        elapsed = (ref_now - ensure_utc(last_notified)).total_seconds()
        if elapsed < cooldown:
            return SuppressionDecision(
                suppress_notification=True,
                severity_escalated=False,
                reason=(
                    f"Within cooldown window ({elapsed:.0f}s < {cooldown}s) "
                    f"for active incident {active_incident.get('incident_id')}."
                ),
            )

        return SuppressionDecision(
            suppress_notification=True,
            severity_escalated=False,
            reason=(
                f"Active incident {active_incident.get('incident_id')} already open "
                f"at same/lower severity ({curr_sev}); suppressing repeat notification."
            ),
        )

    @staticmethod
    def build_notification_dedup_key(
        incident_id: int | str,
        channel: str,
        event_kind: str,
        bucket: str = "",
    ) -> str:
        """Build deterministic dedup key to prevent duplicate delivery."""
        return f"inc:{incident_id}:ch:{channel}:ev:{event_kind}:{bucket}".strip(":")
