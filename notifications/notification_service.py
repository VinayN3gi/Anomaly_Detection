"""Notification Dispatcher Service with Deduplication, Rate Limiting & Retries."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
import logging
from typing import Any

import config as app_config
from alerting.alert_repository import AlertRepository
from alerting.severity import severity_meets_minimum
from notifications.base import BaseNotificationChannel, NotificationPayload
from notifications.email import EmailNotificationChannel
from notifications.in_app import InAppNotificationChannel
from notifications.slack import SlackNotificationChannel

logger = logging.getLogger("aiops.notifications.service")


class NotificationService:
    """Coordinates multi-channel alert & recovery notification delivery."""

    def __init__(
        self,
        repository: AlertRepository | None = None,
        channels: dict[str, BaseNotificationChannel] | None = None,
        max_retries: int | None = None,
        rate_limit_per_min: int | None = None,
    ) -> None:
        self.repository = repository or AlertRepository()
        self.channels: dict[str, BaseNotificationChannel] = channels or {
            "in_app": InAppNotificationChannel(),
            "email": EmailNotificationChannel(),
            "slack": SlackNotificationChannel(),
        }
        self.max_retries = (
            max_retries
            if max_retries is not None
            else app_config.NOTIFICATION_MAX_RETRIES
        )
        self.rate_limit_per_min = (
            rate_limit_per_min
            if rate_limit_per_min is not None
            else app_config.NOTIFICATION_RATE_LIMIT_PER_MIN
        )
        self._send_timestamps: deque[datetime] = deque()

    def _within_rate_limit(self, now_utc: datetime) -> bool:
        cutoff = now_utc - timedelta(minutes=1)
        while self._send_timestamps and self._send_timestamps[0] < cutoff:
            self._send_timestamps.popleft()
        return len(self._send_timestamps) < self.rate_limit_per_min

    async def dispatch_for_event(
        self,
        payload_template: NotificationPayload,
        is_recovery: bool = False,
    ) -> list[dict[str, Any]]:
        """Dispatch notifications across all enabled & preferred channels."""
        prefs = await self.repository.get_preferences_for_website(
            payload_template.website_id
        )
        pref_by_channel = {p.channel: p for p in prefs}
        dispatched: list[dict[str, Any]] = []
        now_utc = datetime.now(timezone.utc)

        for channel_name, channel in self.channels.items():
            pref = pref_by_channel.get(channel_name)
            if pref is not None:
                if not pref.enabled:
                    continue
                if is_recovery and not pref.notify_on_recovery:
                    continue
                if not is_recovery and not severity_meets_minimum(
                    payload_template.severity, pref.min_severity
                ):
                    continue

            if not channel.is_configured() and channel_name != "in_app":
                continue
            if channel_name == "in_app" and not channel.is_configured():
                continue

            dedup_key = (
                f"{payload_template.dedup_key}:{channel_name}"
                if payload_template.dedup_key
                else None
            )
            if dedup_key and await self.repository.notification_dedup_exists(dedup_key):
                continue

            recipient = payload_template.recipient
            if channel_name == "email" and not recipient:
                email_ch = channel
                recipient = (
                    ", ".join(getattr(email_ch, "default_recipients", []) or [])
                    or "unconfigured"
                )
            elif channel_name == "slack":
                from notifications.slack import mask_webhook_url

                recipient = mask_webhook_url(getattr(channel, "webhook_url", ""))
            elif channel_name == "in_app" and not recipient:
                recipient = "in_app_inbox"

            payload = NotificationPayload(
                channel=channel_name,
                recipient=recipient,
                subject=payload_template.subject,
                message=payload_template.message,
                severity=payload_template.severity,
                event_kind=payload_template.event_kind,
                incident_id=payload_template.incident_id,
                incident_uid=payload_template.incident_uid,
                alert_id=payload_template.alert_id,
                website_id=payload_template.website_id,
                dedup_key=dedup_key,
                metadata=payload_template.metadata,
            )

            notif_row = await self.repository.create_notification(
                {
                    "alert_id": payload.alert_id,
                    "incident_id": payload.incident_id,
                    "channel": channel_name,
                    "recipient": recipient,
                    "subject": payload.subject,
                    "message": payload.message,
                    "status": "PENDING",
                    "attempt_count": 0,
                    "dedup_key": dedup_key,
                }
            )
            if notif_row is None:
                continue

            if channel_name != "in_app" and not self._within_rate_limit(now_utc):
                updated = await self.repository.update_notification_delivery(
                    notif_row.id,
                    status="PENDING",
                    attempt_count=0,
                    last_error="Rate limit reached; queued for retry.",
                )
                dispatched.append(updated.to_dict())
                continue

            res = await channel.send(payload)
            if res.status == "SENT":
                self._send_timestamps.append(now_utc)
            updated = await self.repository.update_notification_delivery(
                notif_row.id,
                status=res.status,
                attempt_count=1,
                last_error=res.error,
                sent_at=res.sent_at,
                recipient=res.recipient,
            )
            dispatched.append(updated.to_dict())

        return dispatched

    async def retry_pending_notifications(self) -> dict[str, int]:
        """Retry PENDING or FAILED notifications within bounded retry attempts."""
        pending = await self.repository.list_retryable_notifications(
            max_retries=self.max_retries
        )
        sent = 0
        failed = 0
        skipped = 0

        for row in pending:
            channel = self.channels.get(row.channel)
            if channel is None or not channel.is_configured():
                await self.repository.update_notification_delivery(
                    row.id,
                    status="SKIPPED",
                    attempt_count=row.attempt_count + 1,
                    last_error="Channel unavailable or unconfigured.",
                )
                skipped += 1
                continue

            payload = NotificationPayload(
                channel=row.channel,
                recipient=row.recipient,
                subject=row.subject,
                message=row.message,
                incident_id=row.incident_id,
                alert_id=row.alert_id,
            )
            res = await channel.send(payload)
            await self.repository.update_notification_delivery(
                row.id,
                status=res.status,
                attempt_count=row.attempt_count + 1,
                last_error=res.error,
                sent_at=res.sent_at,
            )
            if res.status == "SENT":
                sent += 1
            elif res.status == "SKIPPED":
                skipped += 1
            else:
                failed += 1

        return {
            "retried": len(pending),
            "sent": sent,
            "failed": failed,
            "skipped": skipped,
        }
