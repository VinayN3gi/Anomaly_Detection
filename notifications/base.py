"""Base Notification Channel Interface and Payloads (Phase 8)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class NotificationPayload:
    """Normalized notification message passed to delivery channels."""

    channel: str
    recipient: str
    subject: str
    message: str
    severity: str = "MEDIUM"
    event_kind: str = (
        "INCIDENT_OPENED"  # INCIDENT_OPENED | ESCALATED | RECOVERED | TEST
    )
    incident_id: int | None = None
    incident_uid: str | None = None
    alert_id: int | None = None
    website_id: int | None = None
    dedup_key: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class DeliveryResult:
    """Result returned by a notification channel delivery attempt."""

    channel: str
    status: str  # "SENT" | "FAILED" | "SKIPPED"
    recipient: str
    sent_at: datetime | None = None
    error: str | None = None


class BaseNotificationChannel(ABC):
    """Abstract base class for pluggable notification channels."""

    channel_name: str = "base"

    @abstractmethod
    def is_configured(self) -> bool:
        """Return True if the channel is enabled and properly configured."""

    @abstractmethod
    async def send(self, payload: NotificationPayload) -> DeliveryResult:
        """Deliver a notification payload without exposing credentials."""
