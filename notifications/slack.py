"""Slack Webhook Notification Channel (Phase 8)."""

from __future__ import annotations

from datetime import datetime, timezone
import logging

import httpx

import config as app_config
from notifications.base import (
    BaseNotificationChannel,
    DeliveryResult,
    NotificationPayload,
)
from notifications.templates import build_slack_blocks_payload

logger = logging.getLogger("aiops.notifications.slack")


def mask_webhook_url(url: str) -> str:
    """Return a masked Slack webhook identifier safe for logs and DB records."""
    if not url:
        return "unconfigured"
    if len(url) <= 24:
        return "slack://***"
    return f"{url[:22]}...***"


class SlackNotificationChannel(BaseNotificationChannel):
    """Async Slack webhook dispatcher that never exposes raw webhook URLs."""

    channel_name = "slack"

    def __init__(
        self,
        enabled: bool | None = None,
        webhook_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.enabled = (
            enabled if enabled is not None else app_config.NOTIFICATIONS_SLACK_ENABLED
        )
        self.webhook_url = (
            webhook_url if webhook_url is not None else app_config.SLACK_WEBHOOK_URL
        )
        self._http_client = http_client

    def is_configured(self) -> bool:
        """Return True if Slack is enabled and a valid HTTPS webhook URL is set."""
        return bool(
            self.enabled
            and self.webhook_url
            and self.webhook_url.startswith("https://")
        )

    def build_payload(self, payload: NotificationPayload) -> dict:
        """Build Slack Block Kit JSON payload."""
        return build_slack_blocks_payload(
            subject=payload.subject,
            message=payload.message,
            severity=payload.severity,
        )

    async def send(self, payload: NotificationPayload) -> DeliveryResult:
        """Post notification payload to Slack webhook without exposing the URL."""
        masked = mask_webhook_url(self.webhook_url)
        if not self.is_configured():
            return DeliveryResult(
                channel=self.channel_name,
                status="SKIPPED",
                recipient=masked,
                error="Slack channel disabled or webhook URL not configured.",
            )

        body = self.build_payload(payload)
        try:
            if self._http_client is not None:
                resp = await self._http_client.post(
                    self.webhook_url, json=body, timeout=10.0
                )
            else:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(self.webhook_url, json=body)

            if 200 <= resp.status_code < 300:
                return DeliveryResult(
                    channel=self.channel_name,
                    status="SENT",
                    recipient=masked,
                    sent_at=datetime.now(timezone.utc),
                )
            return DeliveryResult(
                channel=self.channel_name,
                status="FAILED",
                recipient=masked,
                error=f"Slack webhook returned HTTP {resp.status_code}.",
            )
        except Exception as exc:
            logger.warning("Slack notification failed (%s): %s", masked, exc)
            return DeliveryResult(
                channel=self.channel_name,
                status="FAILED",
                recipient=masked,
                error="Slack webhook request failed.",
            )
