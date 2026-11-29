"""In-App Notification Channel (Phase 8)."""

from __future__ import annotations

from datetime import datetime, timezone

import config as app_config
from notifications.base import (
    BaseNotificationChannel,
    DeliveryResult,
    NotificationPayload,
)


class InAppNotificationChannel(BaseNotificationChannel):
    """Marks in-app notifications as delivered in the platform inbox DB."""

    channel_name = "in_app"

    def __init__(self, enabled: bool | None = None) -> None:
        self.enabled = (
            enabled if enabled is not None else app_config.NOTIFICATIONS_IN_APP_ENABLED
        )

    def is_configured(self) -> bool:
        return bool(self.enabled)

    async def send(self, payload: NotificationPayload) -> DeliveryResult:
        if not self.is_configured():
            return DeliveryResult(
                channel=self.channel_name,
                status="SKIPPED",
                recipient=payload.recipient or "in_app_inbox",
                error="In-app notifications disabled.",
            )
        return DeliveryResult(
            channel=self.channel_name,
            status="SENT",
            recipient=payload.recipient or "in_app_inbox",
            sent_at=datetime.now(timezone.utc),
        )
