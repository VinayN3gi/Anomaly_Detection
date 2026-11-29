"""Asynchronous Repository for Phase 8 Alerts, Rules, Incidents & Notifications."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from alerting.rule_engine import DEFAULT_ALERT_RULES
from anomaly_detection.utils import ensure_utc
from database.connection import (
    create_async_db_engine,
    get_async_session,
    get_global_async_sessionmaker,
)
from database.models import (
    Alert,
    AlertRule,
    AnomalyDetection,
    Base,
    Incident,
    IncidentEvent,
    MonitoringResult,
    Notification,
    NotificationPreference,
    Website,
    WebsiteFeature,
)
from database.repository import WebsiteNotFoundError


class AlertRuleNotFoundError(LookupError):
    """Raised when an AlertRule ID is not found."""


class AlertNotFoundError(LookupError):
    """Raised when an Alert ID is not found."""


class IncidentNotFoundError(LookupError):
    """Raised when an Incident ID is not found."""


class NotificationNotFoundError(LookupError):
    """Raised when a Notification ID is not found."""


class AlertRepository:
    """Async persistence layer for Phase 8 alerting, incidents, and notifications."""

    def __init__(
        self,
        engine: AsyncEngine | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        db_url_or_path: str | Path | None = None,
    ) -> None:
        if session_factory is not None:
            self.session_factory = session_factory
            self.engine = engine
        elif engine is not None:
            self.engine = engine
            self.session_factory = async_sessionmaker(
                bind=engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
        elif db_url_or_path is not None:
            self.engine = create_async_db_engine(db_url_or_path)
            self.session_factory = async_sessionmaker(
                bind=self.engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
        else:
            self.engine = None
            self.session_factory = get_global_async_sessionmaker()

    async def init_tables(self) -> None:
        """Create ORM schema tables if an engine is directly attached."""
        if self.engine is not None:
            async with self.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

    async def get_website_or_raise(self, website_id: int) -> Website:
        async with get_async_session(self.session_factory) as session:
            site = await session.get(Website, website_id)
            if site is None:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")
            return site

    # ------------------------------------------------------------------
    # Alert Rules
    # ------------------------------------------------------------------

    async def ensure_default_rules(self) -> list[AlertRule]:
        """Seed default alert rules idempotently and safely under concurrency."""
        async with get_async_session(self.session_factory) as session:
            existing = list((await session.execute(select(AlertRule))).scalars().all())
            existing_names = {r.name for r in existing}
            for rule_def in DEFAULT_ALERT_RULES:
                if rule_def["name"] in existing_names:
                    continue
                session.add(
                    AlertRule(
                        name=rule_def["name"],
                        description=rule_def["description"],
                        rule_type=rule_def["rule_type"],
                        condition_config=rule_def["condition_config"],
                        severity=rule_def["severity"],
                        enabled=rule_def["enabled"],
                        website_id=rule_def["website_id"],
                    )
                )
                try:
                    await session.commit()
                except IntegrityError:
                    await session.rollback()
            return list((await session.execute(select(AlertRule))).scalars().all())

    async def create_rule(self, data: dict[str, Any]) -> AlertRule:
        if data.get("website_id") is not None:
            await self.get_website_or_raise(int(data["website_id"]))
        async with get_async_session(self.session_factory) as session:
            rule = AlertRule(
                name=data["name"],
                description=data.get("description"),
                rule_type=data["rule_type"],
                condition_config=data.get("condition_config") or {},
                severity=str(data.get("severity") or "MEDIUM").upper(),
                enabled=bool(data.get("enabled", True)),
                website_id=data.get("website_id"),
            )
            session.add(rule)
            await session.commit()
            await session.refresh(rule)
            return rule

    async def list_rules(
        self,
        website_id: int | None = None,
        enabled_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AlertRule]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(AlertRule)
            if website_id is not None:
                stmt = stmt.where(
                    (AlertRule.website_id == website_id)
                    | (AlertRule.website_id.is_(None))
                )
            if enabled_only:
                stmt = stmt.where(AlertRule.enabled.is_(True))
            stmt = stmt.order_by(AlertRule.id).limit(limit).offset(offset)
            return list((await session.execute(stmt)).scalars().all())

    async def get_rule_or_raise(self, rule_id: int) -> AlertRule:
        async with get_async_session(self.session_factory) as session:
            row = await session.get(AlertRule, rule_id)
            if row is None:
                raise AlertRuleNotFoundError(f"Alert rule ID {rule_id} not found.")
            return row

    async def update_rule(self, rule_id: int, updates: dict[str, Any]) -> AlertRule:
        async with get_async_session(self.session_factory) as session:
            row = await session.get(AlertRule, rule_id)
            if row is None:
                raise AlertRuleNotFoundError(f"Alert rule ID {rule_id} not found.")
            for key in (
                "name",
                "description",
                "rule_type",
                "condition_config",
                "severity",
                "enabled",
                "website_id",
            ):
                if key in updates and updates[key] is not None:
                    val = (
                        str(updates[key]).upper() if key == "severity" else updates[key]
                    )
                    setattr(row, key, val)
            row.updated_at = datetime.now(timezone.utc)
            await session.commit()
            await session.refresh(row)
            return row

    async def delete_rule(self, rule_id: int) -> None:
        async with get_async_session(self.session_factory) as session:
            row = await session.get(AlertRule, rule_id)
            if row is None:
                raise AlertRuleNotFoundError(f"Alert rule ID {rule_id} not found.")
            await session.delete(row)
            await session.commit()

    # ------------------------------------------------------------------
    # Phase 6/5/3 Inputs for Alert & Recovery Processing
    # ------------------------------------------------------------------

    async def list_recent_detections(
        self,
        website_id: int | None = None,
        window_duration: int = 60,
        limit: int = 500,
    ) -> list[AnomalyDetection]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(AnomalyDetection).where(
                AnomalyDetection.window_duration == window_duration
            )
            if website_id is not None:
                stmt = stmt.where(AnomalyDetection.website_id == website_id)
            stmt = stmt.order_by(
                AnomalyDetection.window_start, AnomalyDetection.id
            ).limit(limit)
            return list((await session.execute(stmt)).scalars().all())

    async def get_feature_for_window(
        self,
        website_id: int,
        window_start: datetime,
        window_duration: int = 60,
    ) -> WebsiteFeature | None:
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(WebsiteFeature)
                .where(
                    WebsiteFeature.website_id == website_id,
                    WebsiteFeature.window_start == ensure_utc(window_start),
                    WebsiteFeature.window_duration == window_duration,
                )
                .limit(1)
            )
            return (await session.execute(stmt)).scalar_one_or_none()

    async def list_recent_probes(
        self,
        website_id: int,
        limit: int = 20,
    ) -> list[MonitoringResult]:
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(MonitoringResult)
                .where(MonitoringResult.website_id == website_id)
                .order_by(desc(MonitoringResult.timestamp))
                .limit(limit)
            )
            return list((await session.execute(stmt)).scalars().all())

    # ------------------------------------------------------------------
    # Alerts & Idempotency
    # ------------------------------------------------------------------

    async def alert_exists(
        self,
        website_id: int,
        anomaly_detection_id: int | None,
        rule_id: int | None,
    ) -> bool:
        if anomaly_detection_id is None or rule_id is None:
            return False
        async with get_async_session(self.session_factory) as session:
            stmt = select(Alert.id).where(
                Alert.website_id == website_id,
                Alert.anomaly_detection_id == anomaly_detection_id,
                Alert.rule_id == rule_id,
            )
            return (await session.execute(stmt)).scalar_one_or_none() is not None

    async def create_alert(self, data: dict[str, Any]) -> Alert | None:
        async with get_async_session(self.session_factory) as session:
            row = Alert(
                website_id=data["website_id"],
                incident_id=data.get("incident_id"),
                anomaly_detection_id=data.get("anomaly_detection_id"),
                rule_id=data.get("rule_id"),
                window_start=(
                    ensure_utc(data["window_start"])
                    if data.get("window_start")
                    else None
                ),
                title=data["title"],
                description=data.get("description"),
                severity=str(data.get("severity") or "MEDIUM").upper(),
                status=str(data.get("status") or "CONFIRMED").upper(),
                detection_method=data["detection_method"],
                metric_details=data.get("metric_details") or {},
                contributing_observations=data.get("contributing_observations") or [],
                is_suppressed=bool(data.get("is_suppressed", False)),
            )
            session.add(row)
            try:
                await session.commit()
            except IntegrityError:
                await session.rollback()
                return None
            await session.refresh(row)
            return row

    async def list_alerts(
        self,
        website_id: int | None = None,
        severity: str | None = None,
        status: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Alert]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(Alert)
            if website_id is not None:
                stmt = stmt.where(Alert.website_id == website_id)
            if severity is not None:
                stmt = stmt.where(Alert.severity == severity.upper())
            if status is not None:
                stmt = stmt.where(Alert.status == status.upper())
            if start_time is not None:
                stmt = stmt.where(Alert.created_at >= ensure_utc(start_time))
            if end_time is not None:
                stmt = stmt.where(Alert.created_at <= ensure_utc(end_time))
            stmt = (
                stmt.order_by(desc(Alert.created_at), desc(Alert.id))
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_alert_or_raise(self, alert_id: int) -> Alert:
        async with get_async_session(self.session_factory) as session:
            row = await session.get(Alert, alert_id)
            if row is None:
                raise AlertNotFoundError(f"Alert ID {alert_id} not found.")
            return row

    async def get_alert_statistics(self) -> dict[str, Any]:
        async with get_async_session(self.session_factory) as session:
            total = (
                await session.execute(select(func.count(Alert.id)))
            ).scalar_one() or 0
            suppressed = (
                await session.execute(
                    select(func.count(Alert.id)).where(Alert.is_suppressed.is_(True))
                )
            ).scalar_one() or 0
            active_inc = (
                await session.execute(
                    select(func.count(Incident.id)).where(
                        Incident.status.in_(["OPEN", "ACKNOWLEDGED"])
                    )
                )
            ).scalar_one() or 0
            resolved_inc = (
                await session.execute(
                    select(func.count(Incident.id)).where(Incident.status == "RESOLVED")
                )
            ).scalar_one() or 0
            sev_rows = (
                await session.execute(
                    select(Alert.severity, func.count(Alert.id)).group_by(
                        Alert.severity
                    )
                )
            ).all()
            return {
                "total_alerts": int(total),
                "suppressed_alerts": int(suppressed),
                "confirmed_alerts": int(total - suppressed),
                "active_incidents": int(active_inc),
                "resolved_incidents": int(resolved_inc),
                "by_severity": {str(s): int(c) for s, c in sev_rows},
            }

    # ------------------------------------------------------------------
    # Incidents & Incident Events
    # ------------------------------------------------------------------

    async def find_grouping_incident(
        self,
        website_id: int,
        alert_category: str,
        include_recently_resolved_after: datetime | None = None,
    ) -> Incident | None:
        """Find active incident (or recently resolved for reopen) matching site+category."""
        async with get_async_session(self.session_factory) as session:
            active_stmt = (
                select(Incident)
                .where(
                    Incident.website_id == website_id,
                    Incident.alert_category == alert_category,
                    Incident.status.in_(["OPEN", "ACKNOWLEDGED"]),
                )
                .order_by(desc(Incident.last_detected_at))
                .limit(1)
            )
            active = (await session.execute(active_stmt)).scalar_one_or_none()
            if active is not None:
                return active

            if include_recently_resolved_after is not None:
                res_stmt = (
                    select(Incident)
                    .where(
                        Incident.website_id == website_id,
                        Incident.alert_category == alert_category,
                        Incident.status == "RESOLVED",
                        Incident.resolved_at
                        >= ensure_utc(include_recently_resolved_after),
                    )
                    .order_by(desc(Incident.resolved_at))
                    .limit(1)
                )
                return (await session.execute(res_stmt)).scalar_one_or_none()
            return None

    async def create_incident(
        self,
        data: dict[str, Any],
        initial_event: dict[str, Any],
    ) -> Incident:
        async with get_async_session(self.session_factory) as session:
            inc = Incident(
                incident_id=data["incident_id"],
                website_id=data["website_id"],
                alert_category=data["alert_category"],
                title=data["title"],
                description=data.get("description"),
                severity=str(data.get("severity") or "MEDIUM").upper(),
                status=str(data.get("status") or "OPEN").upper(),
                primary_detection_method=data["primary_detection_method"],
                affected_metrics=data.get("affected_metrics") or [],
                first_detected_at=ensure_utc(data["first_detected_at"]),
                last_detected_at=ensure_utc(data["last_detected_at"]),
                last_notified_at=(
                    ensure_utc(data["last_notified_at"])
                    if data.get("last_notified_at")
                    else None
                ),
                occurrence_count=int(data.get("occurrence_count", 1)),
            )
            session.add(inc)
            await session.flush()
            session.add(
                IncidentEvent(
                    incident_id=inc.id,
                    event_type=initial_event["event_type"],
                    description=initial_event.get("description"),
                    event_metadata=initial_event.get("metadata") or {},
                )
            )
            await session.commit()
            await session.refresh(inc)
            return inc

    async def update_incident(
        self,
        incident_pk: int,
        updates: dict[str, Any],
        event_data: dict[str, Any] | None = None,
    ) -> Incident:
        async with get_async_session(self.session_factory) as session:
            inc = await session.get(Incident, incident_pk)
            if inc is None:
                raise IncidentNotFoundError(f"Incident ID {incident_pk} not found.")
            for k, v in updates.items():
                setattr(inc, k, v)
            inc.updated_at = datetime.now(timezone.utc)
            if event_data is not None:
                session.add(
                    IncidentEvent(
                        incident_id=inc.id,
                        event_type=event_data["event_type"],
                        description=event_data.get("description"),
                        event_metadata=event_data.get("metadata") or {},
                    )
                )
            await session.commit()
            await session.refresh(inc)
            return inc

    async def add_incident_event(
        self,
        incident_pk: int,
        event_type: str,
        description: str,
        metadata: dict[str, Any] | None = None,
    ) -> IncidentEvent:
        async with get_async_session(self.session_factory) as session:
            inc = await session.get(Incident, incident_pk)
            if inc is None:
                raise IncidentNotFoundError(f"Incident ID {incident_pk} not found.")
            ev = IncidentEvent(
                incident_id=incident_pk,
                event_type=event_type,
                description=description,
                event_metadata=metadata or {},
            )
            session.add(ev)
            await session.commit()
            await session.refresh(ev)
            return ev

    async def list_incidents(
        self,
        website_id: int | None = None,
        status: str | None = None,
        severity: str | None = None,
        active_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Incident]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(Incident)
            if website_id is not None:
                stmt = stmt.where(Incident.website_id == website_id)
            if active_only:
                stmt = stmt.where(Incident.status.in_(["OPEN", "ACKNOWLEDGED"]))
            elif status is not None:
                stmt = stmt.where(Incident.status == status.upper())
            if severity is not None:
                stmt = stmt.where(Incident.severity == severity.upper())
            stmt = (
                stmt.order_by(desc(Incident.last_detected_at), desc(Incident.id))
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_incident_or_raise(self, incident_pk: int) -> Incident:
        async with get_async_session(self.session_factory) as session:
            inc = await session.get(Incident, incident_pk)
            if inc is None:
                raise IncidentNotFoundError(f"Incident ID {incident_pk} not found.")
            return inc

    async def list_incident_events(self, incident_pk: int) -> list[IncidentEvent]:
        await self.get_incident_or_raise(incident_pk)
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(IncidentEvent)
                .where(IncidentEvent.incident_id == incident_pk)
                .order_by(IncidentEvent.created_at, IncidentEvent.id)
            )
            return list((await session.execute(stmt)).scalars().all())

    # ------------------------------------------------------------------
    # Notifications & Preferences
    # ------------------------------------------------------------------

    async def notification_dedup_exists(self, dedup_key: str) -> bool:
        async with get_async_session(self.session_factory) as session:
            stmt = select(Notification.id).where(Notification.dedup_key == dedup_key)
            return (await session.execute(stmt)).scalar_one_or_none() is not None

    async def create_notification(self, data: dict[str, Any]) -> Notification | None:
        async with get_async_session(self.session_factory) as session:
            row = Notification(
                alert_id=data.get("alert_id"),
                incident_id=data.get("incident_id"),
                channel=data["channel"],
                recipient=data["recipient"],
                subject=data["subject"],
                message=data["message"],
                status=data.get("status", "PENDING"),
                attempt_count=int(data.get("attempt_count", 0)),
                last_error=data.get("last_error"),
                dedup_key=data.get("dedup_key"),
            )
            session.add(row)
            try:
                await session.commit()
            except IntegrityError:
                await session.rollback()
                return None
            await session.refresh(row)
            return row

    async def update_notification_delivery(
        self,
        notif_id: int,
        status: str,
        attempt_count: int,
        last_error: str | None = None,
        sent_at: datetime | None = None,
        recipient: str | None = None,
    ) -> Notification:
        async with get_async_session(self.session_factory) as session:
            row = await session.get(Notification, notif_id)
            if row is None:
                raise NotificationNotFoundError(
                    f"Notification ID {notif_id} not found."
                )
            row.status = status
            row.attempt_count = attempt_count
            row.last_error = last_error
            if sent_at is not None:
                row.sent_at = ensure_utc(sent_at)
            if recipient is not None:
                row.recipient = recipient
            await session.commit()
            await session.refresh(row)
            return row

    async def list_notifications(
        self,
        unread_only: bool = False,
        channel: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Notification]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(Notification)
            if unread_only:
                stmt = stmt.where(Notification.is_read.is_(False))
            if channel is not None:
                stmt = stmt.where(Notification.channel == channel)
            stmt = (
                stmt.order_by(desc(Notification.created_at), desc(Notification.id))
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def mark_notification_read(self, notif_id: int) -> Notification:
        async with get_async_session(self.session_factory) as session:
            row = await session.get(Notification, notif_id)
            if row is None:
                raise NotificationNotFoundError(
                    f"Notification ID {notif_id} not found."
                )
            row.is_read = True
            row.read_at = datetime.now(timezone.utc)
            await session.commit()
            await session.refresh(row)
            return row

    async def list_retryable_notifications(
        self, max_retries: int = 3
    ) -> list[Notification]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(Notification).where(
                Notification.status.in_(["PENDING", "FAILED"]),
                Notification.attempt_count < max_retries,
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_preferences_for_website(
        self, website_id: int | None
    ) -> list[NotificationPreference]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(NotificationPreference).where(
                (NotificationPreference.website_id == website_id)
                | (NotificationPreference.website_id.is_(None))
            )
            return list((await session.execute(stmt)).scalars().all())
