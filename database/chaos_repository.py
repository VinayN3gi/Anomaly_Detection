"""Asynchronous Repository for Chaos Experiments, Fault Events, and Ground-Truth Labels."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
from typing import Any
import uuid
from urllib.parse import urlparse

from sqlalchemy import asc, desc, or_, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from database.connection import (
    create_async_db_engine,
    get_async_session,
    get_global_async_sessionmaker,
)
from database.models import Base, ChaosEvent, ChaosExperiment, MonitoringResult, Website
from database.repository import WebsiteNotFoundError
from monitoring.security import SecurityValidationError, is_controlled_chaos_host

logger = logging.getLogger("aiops.database.chaos_repository")

# Valid lifecycle states
VALID_CHAOS_STATUSES = frozenset(
    {"PENDING", "RUNNING", "COMPLETED", "FAILED", "CANCELLED"}
)
EXECUTED_STATUSES = frozenset({"RUNNING", "COMPLETED", "FAILED"})


def _ensure_utc(dt: datetime | str) -> datetime:
    """Parse ISO string or normalize datetime to timezone-aware UTC."""
    if isinstance(dt, str):
        parsed = datetime.fromisoformat(dt.replace("Z", "+00:00"))
    else:
        parsed = dt
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def default_ground_truth_label(fault_type: str) -> str:
    """Map chaos fault type to standard ML ground-truth label."""
    mapping = {
        "baseline_normal": "NORMAL",
        "latency": "HIGH_LATENCY",
        "http_error": "HTTP_ERROR",
        "performance_degradation": "PERFORMANCE_DEGRADATION",
        "connection_failure": "CONNECTION_FAILURE",
        "ssl_anomaly": "SSL_ANOMALY",
    }
    return mapping.get(fault_type, fault_type.upper())


def validate_chaos_target_url(target_url: str) -> str:
    """Ensure chaos experiments only target an explicitly allowlisted test website."""
    parsed = urlparse(target_url.strip())
    hostname = (parsed.hostname or "").lower()
    if not hostname or not is_controlled_chaos_host(hostname):
        raise SecurityValidationError(
            f"Chaos target '{target_url}' is rejected. Fault injection is strictly "
            "restricted to allowlisted controlled test services."
        )
    return target_url.strip()


class ExperimentNotFoundError(Exception):
    """Raised when a chaos experiment record cannot be found."""


class ChaosEventNotFoundError(Exception):
    """Raised when a chaos event record cannot be found."""


class ChaosStateError(Exception):
    """Raised on invalid experiment/event state transitions or overlap conflict."""


class ChaosRepository:
    """Async repository for chaos experiments, events, and ground-truth labels."""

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
        """Create schema tables if an engine is directly attached."""
        if self.engine is not None:
            async with self.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

    async def create_experiment(
        self,
        name: str,
        website_id: int,
        fault_specs: list[dict[str, Any]],
        description: str | None = None,
        scenario_name: str | None = None,
        planned_start_time: datetime | str | None = None,
    ) -> ChaosExperiment:
        """Persist a new experiment and ordered child fault event schedules."""
        if not fault_specs:
            raise ValueError("Experiment must include at least one fault scenario.")

        async with get_async_session(self.session_factory) as session:
            site = await session.get(Website, website_id)
            if not site:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")

            validate_chaos_target_url(site.url)

            now_utc = datetime.now(timezone.utc)
            exp_start = (
                _ensure_utc(planned_start_time) if planned_start_time else now_utc
            )

            cursor_time = exp_start
            event_models: list[ChaosEvent] = []
            for idx, spec in enumerate(fault_specs):
                fault_type = spec["fault_type"]
                duration_sec = float(spec.get("duration_seconds", 60.0))
                if duration_sec <= 0:
                    raise ValueError("Fault duration_seconds must be greater than 0.")

                ev_start = (
                    _ensure_utc(spec["scheduled_start_time"])
                    if spec.get("scheduled_start_time")
                    else cursor_time
                )
                ev_end = (
                    _ensure_utc(spec["scheduled_end_time"])
                    if spec.get("scheduled_end_time")
                    else ev_start + timedelta(seconds=duration_sec)
                )
                if ev_end <= ev_start:
                    raise ValueError(
                        "Fault scheduled_end_time must be after scheduled_start_time."
                    )

                label = spec.get("ground_truth_label") or default_ground_truth_label(
                    fault_type
                )
                severity = spec.get(
                    "severity",
                    "NONE" if label == "NORMAL" else "MEDIUM",
                )

                ev = ChaosEvent(
                    fault_uuid=str(uuid.uuid4()),
                    website_id=website_id,
                    target_url=site.url,
                    fault_type=fault_type,
                    fault_parameters=dict(spec.get("fault_parameters") or {}),
                    sequence_order=idx,
                    scheduled_start_time=ev_start,
                    scheduled_end_time=ev_end,
                    status="PENDING",
                    ground_truth_label=label,
                    severity=severity,
                    created_at=now_utc,
                )
                event_models.append(ev)
                cursor_time = ev_end

            exp_end = max(ev.scheduled_end_time for ev in event_models)
            exp = ChaosExperiment(
                name=name.strip(),
                description=description,
                website_id=website_id,
                target_url=site.url,
                scenario_name=scenario_name,
                status="PENDING",
                created_at=now_utc,
                planned_start_time=exp_start,
                planned_end_time=exp_end,
                events=event_models,
            )
            session.add(exp)
            await session.commit()

            stmt = (
                select(ChaosExperiment)
                .options(selectinload(ChaosExperiment.events))
                .where(ChaosExperiment.id == exp.id)
            )
            return (await session.execute(stmt)).scalar_one()

    async def get_experiment(self, experiment_id: int) -> ChaosExperiment:
        """Fetch an experiment with all child fault scenarios."""
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(ChaosExperiment)
                .options(selectinload(ChaosExperiment.events))
                .where(ChaosExperiment.id == experiment_id)
            )
            exp = (await session.execute(stmt)).scalar_one_or_none()
            if not exp:
                raise ExperimentNotFoundError(
                    f"Chaos experiment {experiment_id} not found."
                )
            return exp

    async def list_experiments(
        self,
        status: str | None = None,
        website_id: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[ChaosExperiment]:
        """List chaos experiments ordered by newest first."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(ChaosExperiment).options(selectinload(ChaosExperiment.events))
            if status:
                stmt = stmt.where(ChaosExperiment.status == status.upper())
            if website_id is not None:
                stmt = stmt.where(ChaosExperiment.website_id == website_id)
            stmt = (
                stmt.order_by(
                    desc(ChaosExperiment.created_at), desc(ChaosExperiment.id)
                )
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def update_experiment_status(
        self,
        experiment_id: int,
        status: str,
        actual_start_time: datetime | None = None,
        actual_end_time: datetime | None = None,
        error_message: str | None = None,
    ) -> ChaosExperiment:
        """Transition experiment execution state and timestamps safely."""
        if status not in VALID_CHAOS_STATUSES:
            raise ValueError(f"Unsupported chaos status: {status}")

        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(ChaosExperiment)
                .options(selectinload(ChaosExperiment.events))
                .where(ChaosExperiment.id == experiment_id)
            )
            exp = (await session.execute(stmt)).scalar_one_or_none()
            if not exp:
                raise ExperimentNotFoundError(
                    f"Chaos experiment {experiment_id} not found."
                )
            exp.status = status
            if actual_start_time is not None and exp.actual_start_time is None:
                exp.actual_start_time = _ensure_utc(actual_start_time)
            if actual_end_time is not None:
                exp.actual_end_time = _ensure_utc(actual_end_time)
            if error_message is not None:
                exp.error_message = error_message
            await session.commit()
            await session.refresh(exp)
            return exp

    async def get_event(self, event_id: int) -> ChaosEvent:
        """Fetch a single chaos event / ground-truth record by ID."""
        async with get_async_session(self.session_factory) as session:
            ev = await session.get(ChaosEvent, event_id)
            if not ev:
                raise ChaosEventNotFoundError(f"Chaos event {event_id} not found.")
            return ev

    async def list_events(
        self,
        experiment_id: int | None = None,
        website_id: int | None = None,
        fault_type: str | None = None,
        status: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[ChaosEvent]:
        """Query chaos fault events with optional filters."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(ChaosEvent)
            if experiment_id is not None:
                stmt = stmt.where(ChaosEvent.experiment_id == experiment_id)
            if website_id is not None:
                stmt = stmt.where(ChaosEvent.website_id == website_id)
            if fault_type is not None:
                stmt = stmt.where(ChaosEvent.fault_type == fault_type)
            if status is not None:
                stmt = stmt.where(ChaosEvent.status == status.upper())
            stmt = (
                stmt.order_by(
                    asc(ChaosEvent.scheduled_start_time), asc(ChaosEvent.sequence_order)
                )
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def mark_event_running(
        self, event_id: int, actual_start_time: datetime | None = None
    ) -> ChaosEvent:
        """Mark a pending chaos event as RUNNING with exact UTC start time."""
        start_dt = _ensure_utc(actual_start_time or datetime.now(timezone.utc))
        async with get_async_session(self.session_factory) as session:
            ev = await session.get(ChaosEvent, event_id)
            if not ev:
                raise ChaosEventNotFoundError(f"Chaos event {event_id} not found.")
            if ev.status in {"COMPLETED", "FAILED", "CANCELLED"}:
                raise ChaosStateError(
                    f"Cannot start event {event_id} in terminal state '{ev.status}'."
                )
            ev.status = "RUNNING"
            if ev.actual_start_time is None:
                ev.actual_start_time = start_dt
            await session.commit()
            await session.refresh(ev)
            return ev

    async def mark_event_finished(
        self,
        event_id: int,
        status: str,
        actual_end_time: datetime | None = None,
        error_message: str | None = None,
        metadata_updates: dict[str, Any] | None = None,
    ) -> ChaosEvent:
        """Finalize a chaos event preserving historical records and exact timestamps."""
        if status not in {"COMPLETED", "FAILED", "CANCELLED"}:
            raise ValueError(f"Invalid terminal chaos event status: {status}")

        end_dt = _ensure_utc(actual_end_time or datetime.now(timezone.utc))
        async with get_async_session(self.session_factory) as session:
            ev = await session.get(ChaosEvent, event_id)
            if not ev:
                raise ChaosEventNotFoundError(f"Chaos event {event_id} not found.")
            if ev.status in {"COMPLETED", "FAILED", "CANCELLED"}:
                # Preserve existing historical record without overwriting timestamps/labels
                return ev
            ev.status = status
            ev.actual_end_time = end_dt
            if error_message is not None:
                ev.error_message = error_message
            if metadata_updates:
                merged = dict(ev.fault_parameters or {})
                merged.update(metadata_updates)
                ev.fault_parameters = merged
            await session.commit()
            await session.refresh(ev)
            return ev

    async def get_ground_truth_labels(
        self,
        website_id: int | None = None,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        include_normal: bool = True,
        limit: int = 500,
    ) -> list[ChaosEvent]:
        """Query ground-truth chaos labels filtered by website and time window."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(ChaosEvent).where(ChaosEvent.status.in_(EXECUTED_STATUSES))
            if website_id is not None:
                stmt = stmt.where(ChaosEvent.website_id == website_id)
            if not include_normal:
                stmt = stmt.where(ChaosEvent.ground_truth_label != "NORMAL")
            if start_time is not None:
                st = _ensure_utc(start_time)
                stmt = stmt.where(
                    or_(
                        ChaosEvent.actual_end_time >= st,
                        ChaosEvent.actual_end_time.is_(None),
                    )
                )
            if end_time is not None:
                et = _ensure_utc(end_time)
                stmt = stmt.where(ChaosEvent.actual_start_time <= et)

            stmt = stmt.order_by(asc(ChaosEvent.actual_start_time)).limit(limit)
            return list((await session.execute(stmt)).scalars().all())

    async def classify_probe_timestamp(
        self,
        website_id: int,
        probe_timestamp: datetime | str,
    ) -> dict[str, Any]:
        """Determine whether a monitoring probe timestamp overlaps an actual fault interval."""
        ts = _ensure_utc(probe_timestamp)
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(ChaosEvent)
                .where(
                    ChaosEvent.website_id == website_id,
                    ChaosEvent.status.in_(("RUNNING", "COMPLETED")),
                    ChaosEvent.ground_truth_label != "NORMAL",
                    ChaosEvent.actual_start_time.isnot(None),
                    ChaosEvent.actual_start_time <= ts,
                    or_(
                        ChaosEvent.actual_end_time.is_(None),
                        ChaosEvent.actual_end_time >= ts,
                    ),
                )
                .order_by(desc(ChaosEvent.actual_start_time))
                .limit(1)
            )
            match = (await session.execute(stmt)).scalar_one_or_none()
            if match is None:
                return {
                    "website_id": website_id,
                    "timestamp": ts.isoformat(),
                    "is_anomalous": False,
                    "ground_truth_label": "NORMAL",
                    "severity": "NONE",
                    "fault_type": None,
                    "event_id": None,
                    "fault_uuid": None,
                    "experiment_id": None,
                }

            return {
                "website_id": website_id,
                "timestamp": ts.isoformat(),
                "is_anomalous": True,
                "ground_truth_label": match.ground_truth_label,
                "severity": match.severity,
                "fault_type": match.fault_type,
                "event_id": match.id,
                "fault_uuid": match.fault_uuid,
                "experiment_id": match.experiment_id,
            }

    async def get_labeled_monitoring_results(
        self,
        website_id: int,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        """Join MonitoringResult time-series probes with ChaosEvent ground-truth intervals."""
        async with get_async_session(self.session_factory) as session:
            probe_stmt = select(MonitoringResult).where(
                MonitoringResult.website_id == website_id
            )
            if start_time is not None:
                probe_stmt = probe_stmt.where(
                    MonitoringResult.timestamp >= _ensure_utc(start_time)
                )
            if end_time is not None:
                probe_stmt = probe_stmt.where(
                    MonitoringResult.timestamp <= _ensure_utc(end_time)
                )
            probe_stmt = probe_stmt.order_by(asc(MonitoringResult.timestamp)).limit(
                limit
            )
            probes = list((await session.execute(probe_stmt)).scalars().all())
            if not probes:
                return []

            ev_stmt = select(ChaosEvent).where(
                ChaosEvent.website_id == website_id,
                ChaosEvent.status.in_(("RUNNING", "COMPLETED")),
                ChaosEvent.ground_truth_label != "NORMAL",
                ChaosEvent.actual_start_time.isnot(None),
            )
            events = list((await session.execute(ev_stmt)).scalars().all())

        labeled_rows: list[dict[str, Any]] = []
        for probe in probes:
            ts = _ensure_utc(probe.timestamp)
            matched_ev: ChaosEvent | None = None
            for ev in events:
                ev_start = _ensure_utc(ev.actual_start_time)
                ev_end = _ensure_utc(ev.actual_end_time) if ev.actual_end_time else None
                if ev_start <= ts and (ev_end is None or ts <= ev_end):
                    matched_ev = ev
                    break

            row_dict = probe.to_dict()
            if matched_ev is not None:
                row_dict["is_anomalous"] = True
                row_dict["ground_truth_label"] = matched_ev.ground_truth_label
                row_dict["fault_id"] = matched_ev.id
                row_dict["fault_uuid"] = matched_ev.fault_uuid
                row_dict["experiment_id"] = matched_ev.experiment_id
                row_dict["fault_severity"] = matched_ev.severity
            else:
                row_dict["is_anomalous"] = False
                row_dict["ground_truth_label"] = "NORMAL"
                row_dict["fault_id"] = None
                row_dict["fault_uuid"] = None
                row_dict["experiment_id"] = None
                row_dict["fault_severity"] = "NONE"
            labeled_rows.append(row_dict)

        return labeled_rows
