"""Pydantic Schemas for Phase 8 Alerting, Incidents & Notifications API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AlertRuleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    description: str | None = Field(default=None, max_length=500)
    rule_type: str = Field(
        ..., description="availability | performance | ssl | ml_anomaly"
    )
    condition_config: dict[str, Any] = Field(default_factory=dict)
    severity: str = Field(default="MEDIUM")
    enabled: bool = Field(default=True)
    website_id: int | None = Field(default=None)


class AlertRuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=128)
    description: str | None = Field(default=None, max_length=500)
    rule_type: str | None = Field(default=None)
    condition_config: dict[str, Any] | None = Field(default=None)
    severity: str | None = Field(default=None)
    enabled: bool | None = Field(default=None)
    website_id: int | None = Field(default=None)


class AlertRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None = None
    rule_type: str
    condition_config: dict[str, Any]
    severity: str
    enabled: bool
    website_id: int | None = None
    created_at: datetime
    updated_at: datetime


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    website_id: int
    incident_id: int | None = None
    anomaly_detection_id: int | None = None
    rule_id: int | None = None
    window_start: datetime | None = None
    title: str
    description: str | None = None
    severity: str
    status: str
    detection_method: str
    metric_details: dict[str, Any]
    contributing_observations: list[dict[str, Any]]
    is_suppressed: bool
    created_at: datetime


class AlertStatisticsResponse(BaseModel):
    total_alerts: int
    suppressed_alerts: int
    confirmed_alerts: int
    active_incidents: int
    resolved_incidents: int
    by_severity: dict[str, int]


class IncidentActionRequest(BaseModel):
    note: str | None = Field(default=None, max_length=500)


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    website_id: int
    alert_category: str
    title: str
    description: str | None = None
    severity: str
    status: str
    primary_detection_method: str
    affected_metrics: list[str]
    first_detected_at: datetime
    last_detected_at: datetime
    acknowledged_at: datetime | None = None
    resolved_at: datetime | None = None
    last_notified_at: datetime | None = None
    occurrence_count: int
    created_at: datetime
    updated_at: datetime


class IncidentEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    event_type: str
    description: str | None = None
    event_metadata: dict[str, Any]
    created_at: datetime


class NotificationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int | None = None
    incident_id: int | None = None
    channel: str
    recipient: str
    subject: str
    message: str
    status: str
    attempt_count: int
    last_error: str | None = None
    dedup_key: str | None = None
    is_read: bool
    read_at: datetime | None = None
    sent_at: datetime | None = None
    created_at: datetime


class NotificationTestRequest(BaseModel):
    channel: str = Field(default="in_app", description="in_app | email | slack")
    subject: str = Field(default="AIOps Test Notification", max_length=200)
    message: str = Field(
        default="Test notification from AIOps Smart Alerting System.",
        max_length=1000,
    )


class AlertingProcessRequest(BaseModel):
    website_id: int | None = Field(default=None)
    window_duration: int = Field(default=60, ge=10)


class AlertingProcessResponse(BaseModel):
    status: str
    detections_scanned: int
    alerts_created: int
    alerts_suppressed: int
    incidents_created: int
    incidents_updated: int
    incidents_resolved: int
    notifications_dispatched: int
    duration_ms: float
