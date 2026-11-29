"""Notification Message & Slack Payload Templates (Phase 8)."""

from __future__ import annotations

from typing import Any


def format_incident_subject(
    event_kind: str,
    severity: str,
    title: str,
) -> str:
    """Format concise subject line for Email, Slack, and In-App notifications."""
    prefix = {
        "INCIDENT_OPENED": f"[{severity}] Incident Opened",
        "ESCALATED": f"[{severity}] Severity Escalated",
        "RECOVERED": "[RESOLVED] Incident Recovered",
        "TEST": "[TEST] Notification Verification",
    }.get(event_kind, f"[{severity}] Alert")
    return f"{prefix}: {title}"[:250]


def format_incident_body(
    event_kind: str,
    incident: dict[str, Any],
    website_name: str | None = None,
    extra_note: str | None = None,
) -> str:
    """Format human-readable operational alert body."""
    site_label = website_name or f"Website #{incident.get('website_id')}"
    metrics = ", ".join(incident.get("affected_metrics") or []) or "N/A"
    lines = [
        f"Event: {event_kind}",
        f"Incident ID: {incident.get('incident_id')}",
        f"Website: {site_label}",
        f"Category: {incident.get('alert_category')}",
        f"Severity: {incident.get('severity')}",
        f"Status: {incident.get('status')}",
        f"Detection Method: {incident.get('primary_detection_method')}",
        f"Affected Metrics: {metrics}",
        f"Occurrences: {incident.get('occurrence_count', 1)}",
        f"First Detected: {incident.get('first_detected_at')}",
        f"Last Detected: {incident.get('last_detected_at')}",
    ]
    if incident.get("resolved_at"):
        lines.append(f"Resolved At: {incident.get('resolved_at')}")
    if extra_note:
        lines.append(f"Details: {extra_note}")
    return "\n".join(lines)


def build_slack_blocks_payload(
    subject: str,
    message: str,
    severity: str,
) -> dict[str, Any]:
    """Build Slack Block Kit webhook JSON payload."""
    color_map = {
        "CRITICAL": "#D32F2F",
        "HIGH": "#F57C00",
        "MEDIUM": "#FBC02D",
        "LOW": "#1976D2",
        "NONE": "#388E3C",
    }
    return {
        "text": subject,
        "attachments": [
            {
                "color": color_map.get(severity.upper(), "#607D8B"),
                "blocks": [
                    {
                        "type": "header",
                        "text": {"type": "plain_text", "text": subject[:150]},
                    },
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": f"```{message[:2800]}```"},
                    },
                ],
            }
        ],
    }
