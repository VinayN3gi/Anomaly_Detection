"""Modular Notification Channels Package (Phase 8)."""

from notifications.base import (
    BaseNotificationChannel,
    DeliveryResult,
    NotificationPayload,
)
from notifications.email import EmailNotificationChannel
from notifications.in_app import InAppNotificationChannel
from notifications.notification_service import NotificationService
from notifications.slack import SlackNotificationChannel, mask_webhook_url

__all__ = [
    "BaseNotificationChannel",
    "DeliveryResult",
    "NotificationPayload",
    "EmailNotificationChannel",
    "SlackNotificationChannel",
    "InAppNotificationChannel",
    "NotificationService",
    "mask_webhook_url",
]
