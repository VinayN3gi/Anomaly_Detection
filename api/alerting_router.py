"""FastAPI Routers for Phase 8 Alert Rules, Alerts, Incidents & Notifications."""

from __future__ import annotations

from datetime import datetime
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from alerting.alert_repository import (
    AlertNotFoundError,
    AlertRepository,
    AlertRuleNotFoundError,
    IncidentNotFoundError,
    NotificationNotFoundError,
)
from alerting.alert_service import AlertProcessingPipeline
from alerting.incident_service import IncidentService
from alerting.rule_engine import validate_rule_config
from alerting.schemas import (
    AlertingProcessRequest,
    AlertingProcessResponse,
    AlertResponse,
    AlertRuleCreate,
    AlertRuleResponse,
    AlertRuleUpdate,
    AlertStatisticsResponse,
    IncidentActionRequest,
    IncidentEventResponse,
    IncidentResponse,
    NotificationResponse,
    NotificationTestRequest,
)
from database.repository import WebsiteNotFoundError
from notifications.base import NotificationPayload
from notifications.notification_service import NotificationService
from api.dependencies import (
    get_auth_repository,
    get_current_principal,
    require_roles,
    verify_website_access,
)
from api.auth_repository import AuthRepository
from api.auth_security import AuthPrincipal

logger = logging.getLogger("aiops.api.alerting")

auth_dependency = [Depends(get_current_principal)]
rules_router = APIRouter(
    prefix="/api/alert-rules", tags=["Alert Rules"], dependencies=auth_dependency
)
alerts_router = APIRouter(
    prefix="/api/alerts", tags=["Alerts"], dependencies=auth_dependency
)
incidents_router = APIRouter(
    prefix="/api/incidents", tags=["Incidents"], dependencies=auth_dependency
)
notifications_router = APIRouter(
    prefix="/api/notifications",
    tags=["Notifications"],
    dependencies=auth_dependency,
)
alerting_router = APIRouter(
    prefix="/api/alerting", tags=["Alert Processing"], dependencies=auth_dependency
)

_alert_repository: AlertRepository | None = None
_alert_pipeline: AlertProcessingPipeline | None = None
_incident_service: IncidentService | None = None
_notification_service: NotificationService | None = None


def set_alerting_components(
    repository: AlertRepository,
    pipeline: AlertProcessingPipeline | None = None,
    incident_service: IncidentService | None = None,
    notification_service: NotificationService | None = None,
) -> None:
    """Bind shared Phase 8 alerting repository, pipeline, incident, and notification services."""
    global _alert_repository, _alert_pipeline, _incident_service, _notification_service
    _alert_repository = repository
    _notification_service = notification_service or NotificationService(
        repository=repository
    )
    _incident_service = incident_service or IncidentService(repository=repository)
    _alert_pipeline = pipeline or AlertProcessingPipeline(
        repository=repository, notification_service=_notification_service
    )


def get_alert_repository() -> AlertRepository:
    if _alert_repository is None:
        set_alerting_components(AlertRepository())
    return _alert_repository  # type: ignore[return-value]


def get_alert_pipeline() -> AlertProcessingPipeline:
    if _alert_pipeline is None:
        set_alerting_components(get_alert_repository())
    return _alert_pipeline  # type: ignore[return-value]


def get_incident_service() -> IncidentService:
    if _incident_service is None:
        set_alerting_components(get_alert_repository())
    return _incident_service  # type: ignore[return-value]


def get_notification_service() -> NotificationService:
    if _notification_service is None:
        set_alerting_components(get_alert_repository())
    return _notification_service  # type: ignore[return-value]


_require_alert_admin = require_roles("ADMIN", "USER", strict=True)


# ---------------------------------------------------------------------------
# Alert Rules (/api/alert-rules)
# ---------------------------------------------------------------------------


@rules_router.post(
    "",
    response_model=AlertRuleResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(_require_alert_admin)],
)
async def create_alert_rule(
    payload: AlertRuleCreate,
    repo: AlertRepository = Depends(get_alert_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    try:
        if payload.website_id is not None:
            await verify_website_access(payload.website_id, principal, auth_repo)
        validate_rule_config(
            payload.rule_type, payload.severity, payload.condition_config
        )
        return await repo.create_rule(payload.model_dump())
    except WebsiteNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.warning("Alert rule creation conflict/error: %s", exc)
        raise HTTPException(
            status_code=409, detail="Alert rule already exists or invalid."
        ) from exc


@rules_router.get("", response_model=list[AlertRuleResponse])
async def list_alert_rules(
    website_id: int | None = Query(default=None),
    enabled_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    await repo.ensure_default_rules()
    return await repo.list_rules(
        website_id=website_id, enabled_only=enabled_only, limit=limit, offset=offset
    )


@rules_router.get("/{rule_id}", response_model=AlertRuleResponse)
async def get_alert_rule(
    rule_id: int,
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    try:
        return await repo.get_rule_or_raise(rule_id)
    except AlertRuleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@rules_router.patch(
    "/{rule_id}",
    response_model=AlertRuleResponse,
    dependencies=[Depends(_require_alert_admin)],
)
async def update_alert_rule(
    rule_id: int,
    payload: AlertRuleUpdate,
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    try:
        existing = await repo.get_rule_or_raise(rule_id)
        r_type = payload.rule_type or existing.rule_type
        sev = payload.severity or existing.severity
        cond = (
            payload.condition_config
            if payload.condition_config is not None
            else (existing.condition_config or {})
        )
        validate_rule_config(r_type, sev, cond)
        return await repo.update_rule(rule_id, payload.model_dump(exclude_unset=True))
    except AlertRuleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@rules_router.delete(
    "/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(_require_alert_admin)],
)
async def delete_alert_rule(
    rule_id: int,
    repo: AlertRepository = Depends(get_alert_repository),
) -> None:
    try:
        await repo.delete_rule(rule_id)
    except AlertRuleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Alerts (/api/alerts)
# ---------------------------------------------------------------------------


@alerts_router.get("/statistics", response_model=AlertStatisticsResponse)
async def get_alert_statistics(
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    return AlertStatisticsResponse(**(await repo.get_alert_statistics()))


@alerts_router.get("/website/{website_id}", response_model=list[AlertResponse])
async def get_website_alerts(
    website_id: int,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: AlertRepository = Depends(get_alert_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    try:
        await verify_website_access(website_id, principal, auth_repo)
        await repo.get_website_or_raise(website_id)
        return await repo.list_alerts(website_id=website_id, limit=limit, offset=offset)
    except WebsiteNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@alerts_router.get("", response_model=list[AlertResponse])
async def list_alerts(
    website_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: AlertRepository = Depends(get_alert_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    if website_id is not None:
        await verify_website_access(website_id, principal, auth_repo)
    return await repo.list_alerts(
        website_id=website_id,
        severity=severity,
        status=status_filter,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset,
    )


@alerts_router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: int,
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    try:
        return await repo.get_alert_or_raise(alert_id)
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Incidents (/api/incidents)
# ---------------------------------------------------------------------------


@incidents_router.get("/active", response_model=list[IncidentResponse])
async def list_active_incidents(
    website_id: int | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    repo: AlertRepository = Depends(get_alert_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    if website_id is not None:
        await verify_website_access(website_id, principal, auth_repo)
    return await repo.list_incidents(
        website_id=website_id, active_only=True, limit=limit
    )


@incidents_router.get("", response_model=list[IncidentResponse])
async def list_incidents(
    website_id: int | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: AlertRepository = Depends(get_alert_repository),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    if website_id is not None:
        await verify_website_access(website_id, principal, auth_repo)
    return await repo.list_incidents(
        website_id=website_id,
        status=status_filter,
        severity=severity,
        limit=limit,
        offset=offset,
    )


@incidents_router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(
    incident_id: int,
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    try:
        return await repo.get_incident_or_raise(incident_id)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@incidents_router.post(
    "/{incident_id}/acknowledge",
    response_model=IncidentResponse,
    dependencies=[Depends(_require_alert_admin)],
)
async def acknowledge_incident(
    incident_id: int,
    payload: IncidentActionRequest | None = None,
    inc_service: IncidentService = Depends(get_incident_service),
) -> Any:
    try:
        return await inc_service.acknowledge_incident(
            incident_id, note=payload.note if payload else None
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@incidents_router.post(
    "/{incident_id}/resolve",
    response_model=IncidentResponse,
    dependencies=[Depends(_require_alert_admin)],
)
async def resolve_incident(
    incident_id: int,
    payload: IncidentActionRequest | None = None,
    inc_service: IncidentService = Depends(get_incident_service),
) -> Any:
    try:
        return await inc_service.resolve_incident(
            incident_id, note=payload.note if payload else None, automatic=False
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@incidents_router.get(
    "/{incident_id}/events", response_model=list[IncidentEventResponse]
)
async def list_incident_events(
    incident_id: int,
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    try:
        return await repo.list_incident_events(incident_id)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Notifications (/api/notifications)
# ---------------------------------------------------------------------------


@notifications_router.get("/unread", response_model=list[NotificationResponse])
async def list_unread_notifications(
    limit: int = Query(default=100, ge=1, le=500),
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    return await repo.list_notifications(unread_only=True, limit=limit)


@notifications_router.get("", response_model=list[NotificationResponse])
async def list_notifications(
    unread_only: bool = Query(default=False),
    channel: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    return await repo.list_notifications(
        unread_only=unread_only, channel=channel, limit=limit, offset=offset
    )


@notifications_router.post(
    "/{notification_id}/read",
    response_model=NotificationResponse,
    dependencies=[Depends(_require_alert_admin)],
)
async def mark_notification_read(
    notification_id: int,
    repo: AlertRepository = Depends(get_alert_repository),
) -> Any:
    try:
        return await repo.mark_notification_read(notification_id)
    except NotificationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@notifications_router.post(
    "/test",
    dependencies=[Depends(_require_alert_admin)],
)
async def test_notification_channel(
    payload: NotificationTestRequest,
    notif_service: NotificationService = Depends(get_notification_service),
) -> Any:
    ch = notif_service.channels.get(payload.channel)
    if ch is None:
        raise HTTPException(status_code=400, detail="Unsupported notification channel.")
    test_payload = NotificationPayload(
        channel=payload.channel,
        recipient="in_app_inbox" if payload.channel == "in_app" else "",
        subject=payload.subject,
        message=payload.message,
        severity="LOW",
        event_kind="TEST",
    )
    res = await ch.send(test_payload)
    return {
        "channel": res.channel,
        "status": res.status,
        "recipient": res.recipient,
        "error": res.error,
    }


# ---------------------------------------------------------------------------
# Alert Processing Trigger (/api/alerting/process)
# ---------------------------------------------------------------------------


@alerting_router.post(
    "/process",
    response_model=AlertingProcessResponse,
    dependencies=[Depends(_require_alert_admin)],
)
async def trigger_alert_processing(
    payload: AlertingProcessRequest,
    pipeline: AlertProcessingPipeline = Depends(get_alert_pipeline),
    principal: AuthPrincipal = Depends(get_current_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    try:
        if payload.website_id is not None:
            await verify_website_access(payload.website_id, principal, auth_repo)
        res = await pipeline.process_detections(
            website_id=payload.website_id,
            window_duration=payload.window_duration,
        )
        return AlertingProcessResponse(**res)
    except WebsiteNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Alert processing execution failed")
        raise HTTPException(
            status_code=500, detail="Alert processing execution failed."
        ) from exc
