"""Incident Lifecycle & Grouping Service (Phase 8)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
import uuid

from alerting.alert_repository import AlertRepository
from alerting.config import AlertingConfig, SEVERITY_RANK
from anomaly_detection.utils import ensure_utc
from database.models import Incident


class IncidentService:
    """Manages incident creation, grouping, escalation, acknowledgement, and resolution."""

    def __init__(
        self,
        repository: AlertRepository | None = None,
        config: AlertingConfig | None = None,
    ) -> None:
        self.repository = repository or AlertRepository()
        self.config = config or AlertingConfig()

    async def open_or_update_incident(
        self,
        website_id: int,
        alert_category: str,
        title: str,
        description: str,
        severity: str,
        detection_method: str,
        affected_metrics: list[str],
        detected_at: datetime,
    ) -> tuple[Incident, str]:
        """Group alert into an active incident, reopen recently resolved, or create new.

        Returns:
            Tuple of (Incident ORM instance, action string).
        """
        det_utc = ensure_utc(detected_at)
        reopen_cutoff = det_utc - timedelta(seconds=self.config.reopen_window_seconds)
        existing = await self.repository.find_grouping_incident(
            website_id=website_id,
            alert_category=alert_category,
            include_recently_resolved_after=reopen_cutoff,
        )

        if existing is not None:
            within_group_window = (
                det_utc - ensure_utc(existing.last_detected_at)
            ).total_seconds() <= self.config.grouping_window_seconds

            if existing.status in ("OPEN", "ACKNOWLEDGED") and within_group_window:
                merged_metrics = list(existing.affected_metrics or [])
                for m in affected_metrics:
                    if m not in merged_metrics:
                        merged_metrics.append(m)

                old_sev = existing.severity
                escalated = SEVERITY_RANK.get(severity.upper(), 0) > SEVERITY_RANK.get(
                    old_sev.upper(), 0
                )
                new_sev = severity.upper() if escalated else old_sev

                updates: dict[str, Any] = {
                    "last_detected_at": max(
                        det_utc, ensure_utc(existing.last_detected_at)
                    ),
                    "occurrence_count": existing.occurrence_count + 1,
                    "affected_metrics": merged_metrics,
                    "severity": new_sev,
                }
                event_type = "SEVERITY_ESCALATED" if escalated else "ALERT_ADDED"
                event_desc = (
                    f"Severity escalated from {old_sev} to {new_sev}."
                    if escalated
                    else f"Grouped related alert ({detection_method}) into incident."
                )
                updated = await self.repository.update_incident(
                    existing.id,
                    updates=updates,
                    event_data={
                        "event_type": event_type,
                        "description": event_desc,
                        "metadata": {
                            "detection_method": detection_method,
                            "new_metrics": affected_metrics,
                        },
                    },
                )
                return updated, ("ESCALATED" if escalated else "UPDATED")

            if existing.status == "RESOLVED":
                merged_metrics = list(existing.affected_metrics or [])
                for m in affected_metrics:
                    if m not in merged_metrics:
                        merged_metrics.append(m)
                reopened = await self.repository.update_incident(
                    existing.id,
                    updates={
                        "status": "OPEN",
                        "resolved_at": None,
                        "last_detected_at": det_utc,
                        "occurrence_count": existing.occurrence_count + 1,
                        "severity": severity.upper(),
                        "affected_metrics": merged_metrics,
                    },
                    event_data={
                        "event_type": "REOPENED",
                        "description": "Incident reopened due to recurring fault after recovery.",
                        "metadata": {"detection_method": detection_method},
                    },
                )
                return reopened, "REOPENED"

        # Create a brand new incident
        inc_uid = f"INC-{website_id}-{uuid.uuid4().hex[:8].upper()}"
        created = await self.repository.create_incident(
            data={
                "incident_id": inc_uid,
                "website_id": website_id,
                "alert_category": alert_category,
                "title": title,
                "description": description,
                "severity": severity.upper(),
                "status": "OPEN",
                "primary_detection_method": detection_method,
                "affected_metrics": list(affected_metrics),
                "first_detected_at": det_utc,
                "last_detected_at": det_utc,
                "occurrence_count": 1,
            },
            initial_event={
                "event_type": "CREATED",
                "description": f"Incident created from {detection_method} alert.",
                "metadata": {"severity": severity.upper()},
            },
        )
        return created, "CREATED"

    async def acknowledge_incident(
        self,
        incident_pk: int,
        note: str | None = None,
    ) -> Incident:
        """Transition an OPEN incident to ACKNOWLEDGED."""
        inc = await self.repository.get_incident_or_raise(incident_pk)
        if inc.status == "RESOLVED":
            raise ValueError("Cannot acknowledge an already RESOLVED incident.")
        if inc.status == "ACKNOWLEDGED":
            return inc
        now_utc = datetime.now(timezone.utc)
        return await self.repository.update_incident(
            incident_pk,
            updates={"status": "ACKNOWLEDGED", "acknowledged_at": now_utc},
            event_data={
                "event_type": "ACKNOWLEDGED",
                "description": note or "Incident manually acknowledged.",
                "metadata": {"acknowledged_at": now_utc.isoformat()},
            },
        )

    async def resolve_incident(
        self,
        incident_pk: int,
        note: str | None = None,
        automatic: bool = False,
    ) -> Incident:
        """Transition an active incident to RESOLVED."""
        inc = await self.repository.get_incident_or_raise(incident_pk)
        if inc.status == "RESOLVED":
            return inc
        now_utc = datetime.now(timezone.utc)
        return await self.repository.update_incident(
            incident_pk,
            updates={"status": "RESOLVED", "resolved_at": now_utc},
            event_data={
                "event_type": "RESOLVED",
                "description": note
                or (
                    "Incident automatically resolved after recovery confirmation."
                    if automatic
                    else "Incident manually resolved."
                ),
                "metadata": {
                    "automatic": automatic,
                    "resolved_at": now_utc.isoformat(),
                },
            },
        )

    async def mark_notified(self, incident_pk: int) -> Incident:
        """Record latest notification timestamp on an incident."""
        return await self.repository.update_incident(
            incident_pk,
            updates={"last_notified_at": datetime.now(timezone.utc)},
        )
