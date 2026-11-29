"""SMTP Email Notification Channel (Phase 8)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from email.message import EmailMessage
import logging
import smtplib
from typing import Callable

import config as app_config
from notifications.base import (
    BaseNotificationChannel,
    DeliveryResult,
    NotificationPayload,
)

logger = logging.getLogger("aiops.notifications.email")


class EmailNotificationChannel(BaseNotificationChannel):
    """Configurable SMTP email dispatcher with TLS and credential isolation."""

    channel_name = "email"

    def __init__(
        self,
        enabled: bool | None = None,
        smtp_host: str | None = None,
        smtp_port: int | None = None,
        smtp_username: str | None = None,
        smtp_password: str | None = None,
        sender: str | None = None,
        use_tls: bool | None = None,
        default_recipients: list[str] | None = None,
        smtp_factory: Callable[..., smtplib.SMTP] | None = None,
    ) -> None:
        self.enabled = (
            enabled if enabled is not None else app_config.NOTIFICATIONS_EMAIL_ENABLED
        )
        self.smtp_host = smtp_host if smtp_host is not None else app_config.SMTP_HOST
        self.smtp_port = smtp_port if smtp_port is not None else app_config.SMTP_PORT
        self.smtp_username = (
            smtp_username if smtp_username is not None else app_config.SMTP_USERNAME
        )
        self.smtp_password = (
            smtp_password if smtp_password is not None else app_config.SMTP_PASSWORD
        )
        self.sender = sender if sender is not None else app_config.SMTP_SENDER
        self.use_tls = use_tls if use_tls is not None else app_config.SMTP_USE_TLS
        self.default_recipients = (
            default_recipients
            if default_recipients is not None
            else list(app_config.ALERT_EMAIL_RECIPIENTS)
        )
        self._smtp_factory = smtp_factory or smtplib.SMTP

    def is_configured(self) -> bool:
        """Check whether email notifications are enabled and SMTP host is set."""
        return bool(self.enabled and self.smtp_host and self.sender)

    def build_email_message(self, payload: NotificationPayload) -> EmailMessage:
        """Construct RFC-5322 EmailMessage without leaking secrets."""
        msg = EmailMessage()
        msg["Subject"] = payload.subject
        msg["From"] = self.sender
        msg["To"] = payload.recipient
        msg.set_content(payload.message)
        return msg

    def _send_sync(self, msg: EmailMessage) -> None:
        with self._smtp_factory(self.smtp_host, self.smtp_port, timeout=10) as client:
            if self.use_tls:
                client.starttls()
            if self.smtp_username and self.smtp_password:
                client.login(self.smtp_username, self.smtp_password)
            client.send_message(msg)

    async def send(self, payload: NotificationPayload) -> DeliveryResult:
        """Send email asynchronously via thread executor; never log credentials."""
        recipient = payload.recipient or ", ".join(self.default_recipients)
        if not self.is_configured():
            return DeliveryResult(
                channel=self.channel_name,
                status="SKIPPED",
                recipient=recipient or "unconfigured",
                error="Email channel disabled or SMTP host not configured.",
            )
        if not recipient:
            return DeliveryResult(
                channel=self.channel_name,
                status="SKIPPED",
                recipient="none",
                error="No email recipient configured.",
            )

        msg = self.build_email_message(
            NotificationPayload(
                channel=payload.channel,
                recipient=recipient,
                subject=payload.subject,
                message=payload.message,
                severity=payload.severity,
                event_kind=payload.event_kind,
            )
        )
        try:
            await asyncio.to_thread(self._send_sync, msg)
            return DeliveryResult(
                channel=self.channel_name,
                status="SENT",
                recipient=recipient,
                sent_at=datetime.now(timezone.utc),
            )
        except Exception as exc:
            logger.warning("Email delivery failed to %s: %s", recipient, exc)
            return DeliveryResult(
                channel=self.channel_name,
                status="FAILED",
                recipient=recipient,
                error=str(exc),
            )
