"""SQLAlchemy Repository Pattern for Websites and Monitoring Results.

Encapsulates asynchronous and synchronous database access, atomic transactions,
entity persistence, TimescaleDB time-series querying, and aggregate metrics computation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from pathlib import Path
import sqlite3
from typing import Any

import numpy as np
from sqlalchemy import (
    asc,
    case,
    create_engine,
    desc,
    event,
    func,
    select,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)
from sqlalchemy.orm import Session, sessionmaker

import config
from database.connection import (
    create_async_db_engine,
    get_async_session,
    get_global_async_sessionmaker,
)
from database.models import Base, MonitoringResult, Website
from monitoring.probe_engine import ProbeResult
from monitoring.url_validator import validate_url_security

logger = logging.getLogger("aiops.database.repository")


@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Enforce SQLite foreign key cascades on every connection."""
    connection_module = type(dbapi_connection).__module__
    if not (
        isinstance(dbapi_connection, sqlite3.Connection)
        or connection_module.startswith("sqlalchemy.dialects.sqlite.")
    ):
        return

    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


class WebsiteNotFoundError(Exception):
    """Raised when a website record does not exist."""

    pass


class WebsiteAlreadyExistsError(Exception):
    """Raised when registering a URL that is already monitored."""

    pass


def _calculate_python_percentiles(
    values: list[float],
) -> tuple[float | None, float | None, float | None]:
    """Calculate P50, P95, and P99 percentiles in Python for databases lacking percentile_cont."""
    clean = [v for v in values if v is not None]
    if not clean:
        return None, None, None
    clean.sort()
    p50 = float(np.percentile(clean, 50))
    p95 = float(np.percentile(clean, 95))
    p99 = float(np.percentile(clean, 99))
    return round(p50, 2), round(p95, 2), round(p99, 2)


# ==============================================================================
# Asynchronous Repository (Task 4 & 5)
# ==============================================================================


class AsyncMonitoringRepository:
    """Asynchronous repository for websites and historical telemetry results."""

    def __init__(
        self,
        engine: AsyncEngine | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        db_url_or_path: str | Path | None = None,
    ) -> None:
        """Initialize asynchronous engine and session maker."""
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
        """Create tables asynchronously if an engine is directly associated."""
        if self.engine is not None:
            async with self.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

    # --- Website Entity Operations ---

    async def create_website(
        self,
        url: str,
        name: str | None = None,
        check_interval: int = 60,
    ) -> Website:
        """Validate and asynchronously register a new website for monitoring.

        Args:
            url: Target URL (HTTP/HTTPS only).
            name: Optional display name.
            check_interval: Monitoring interval in seconds (minimum 60s enforced).

        Returns:
            Created Website instance.

        Raises:
            SecurityValidationError: If URL violates security or anti-SSRF rules.
            WebsiteAlreadyExistsError: If normalized URL is already monitored.
        """
        norm_url, _, _ = validate_url_security(url)
        min_interval = max(60, check_interval)
        display_name = name.strip() if name and name.strip() else norm_url
        now_utc = datetime.now(timezone.utc)

        async with get_async_session(self.session_factory) as session:
            existing = (
                await session.execute(select(Website).where(Website.url == norm_url))
            ).scalar_one_or_none()
            if existing:
                raise WebsiteAlreadyExistsError(
                    f"Website '{norm_url}' is already registered for monitoring."
                )

            website = Website(
                url=norm_url,
                name=display_name,
                check_interval=min_interval,
                is_active=True,
                created_at=now_utc,
                updated_at=now_utc,
            )
            session.add(website)
            try:
                await session.commit()
                await session.refresh(website)
                return website
            except IntegrityError as exc:
                await session.rollback()
                raise WebsiteAlreadyExistsError(
                    f"Website '{norm_url}' already exists."
                ) from exc

    async def get_website_by_id(self, website_id: int) -> Website | None:
        """Fetch a website by its primary key ID asynchronously."""
        async with get_async_session(self.session_factory) as session:
            return await session.get(Website, website_id)

    async def get_all_websites(
        self,
        active_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Website]:
        """Retrieve paginated registered websites asynchronously."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(Website)
            if active_only:
                stmt = stmt.where(Website.is_active == True)  # noqa: E712
            stmt = stmt.order_by(Website.id).limit(limit).offset(offset)
            res = await session.execute(stmt)
            return list(res.scalars().all())

    async def update_website(
        self,
        website_id: int,
        name: str | None = None,
        check_interval: int | None = None,
        is_active: bool | None = None,
    ) -> Website:
        """Update website metadata, active status, or check interval asynchronously."""
        now_utc = datetime.now(timezone.utc)
        async with get_async_session(self.session_factory) as session:
            website = await session.get(Website, website_id)
            if not website:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")

            if name is not None:
                website.name = name.strip() or website.url
            if check_interval is not None:
                website.check_interval = max(60, check_interval)
            if is_active is not None:
                website.is_active = is_active

            website.updated_at = now_utc
            await session.commit()
            await session.refresh(website)
            return website

    async def delete_website(self, website_id: int) -> bool:
        """Permanently delete a website and cascade all monitoring results."""
        async with get_async_session(self.session_factory) as session:
            website = await session.get(Website, website_id)
            if not website:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")
            await session.delete(website)
            await session.commit()
            return True

    # --- Monitoring Result Persistence & Queries ---

    async def save_monitoring_result(
        self,
        website_id: int,
        result: ProbeResult | dict[str, Any] | Any,
    ) -> MonitoringResult:
        """Persist a probe telemetry result with duplicate write prevention (idempotency)."""
        # Extract fields
        if isinstance(result, dict):
            timestamp_val = result.get("timestamp")
            http_code = result.get("http_status") or result.get("http_status_code")
            is_up_bool = result.get("is_success", result.get("is_up", True))
            total_time = result.get("total_time_ms") or result.get("response_time_ms")
            dns_time = result.get("dns_lookup_ms") or result.get("dns_time_ms")
            ssl_days = result.get("ssl_expiry_days") or result.get("ssl_days_remaining")
            ssl_valid_val = result.get("ssl_valid")
            ssl_exp_date = result.get("ssl_expiry_date")
            dns_succ = result.get("dns_success", True)
            is_succ = result.get("is_success", is_up_bool)
            err_type = result.get("error_type")
            err_msg = result.get("error_message")
            res_ip = result.get("resolved_ip")
            resp_size = result.get("response_size_bytes", 0)
            red_count = result.get("redirect_count", 0)
            tcp_time = result.get("tcp_connect_ms")
            tls_time = result.get("tls_handshake_ms")
            ttfb_time = result.get("ttfb_ms")
            down_time = result.get("download_ms")
        else:
            timestamp_val = result.timestamp
            http_code = getattr(
                result, "http_status", getattr(result, "http_status_code", None)
            )
            is_up_bool = getattr(result, "is_up", result.status == "UP")
            total_time = getattr(
                result, "total_time_ms", getattr(result, "response_time_ms", None)
            )
            dns_time = getattr(
                result, "dns_lookup_ms", getattr(result, "dns_time_ms", None)
            )
            ssl_days = getattr(
                result, "ssl_expiry_days", getattr(result, "ssl_days_remaining", None)
            )
            ssl_valid_val = (
                1
                if result.ssl_valid is True
                else (0 if result.ssl_valid is False else None)
            )
            ssl_exp_date = result.ssl_expiry_date
            dns_succ = getattr(result, "dns_success", True)
            is_succ = getattr(result, "is_success", is_up_bool)
            err_type = getattr(result, "error_type", None)
            err_msg = result.error_message
            res_ip = result.resolved_ip
            resp_size = result.response_size_bytes or 0
            red_count = result.redirect_count or 0
            tcp_time = getattr(result, "tcp_connect_ms", None)
            tls_time = getattr(result, "tls_handshake_ms", None)
            ttfb_time = getattr(result, "ttfb_ms", None)
            down_time = getattr(result, "download_ms", None)

        async with get_async_session(self.session_factory) as session:
            # Verify parent website exists
            site = await session.get(Website, website_id)
            if not site:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")

            # Idempotency check: prevent duplicate writes for identical timestamp
            existing_stmt = select(MonitoringResult).where(
                MonitoringResult.website_id == website_id,
                MonitoringResult.timestamp == timestamp_val,
            )
            existing = (await session.execute(existing_stmt)).scalar_one_or_none()
            if existing:
                logger.debug(
                    "Duplicate probe write prevented for website %d at %s.",
                    website_id,
                    timestamp_val,
                )
                return existing

            record = MonitoringResult(
                website_id=website_id,
                timestamp=timestamp_val,
                dns_lookup_ms=dns_time,
                tcp_connect_ms=tcp_time,
                tls_handshake_ms=tls_time,
                ttfb_ms=ttfb_time,
                download_ms=down_time,
                total_time_ms=total_time,
                http_status=http_code,
                response_size_bytes=resp_size,
                redirect_count=red_count,
                ssl_expiry_days=ssl_days,
                ssl_valid=ssl_valid_val,
                ssl_expiry_date=ssl_exp_date,
                dns_success=dns_succ,
                is_success=is_succ,
                error_type=err_type,
                error_message=err_msg,
                resolved_ip=res_ip,
                # Compatibility columns
                is_up=1 if is_up_bool else 0,
                status="UP" if is_up_bool else "DOWN",
                http_status_code=http_code,
                response_time_ms=total_time or 0.0,
                dns_time_ms=dns_time or 0.0,
                ssl_days_remaining=ssl_days,
            )
            session.add(record)
            await session.commit()
            await session.refresh(record)
            return record

    async def get_latest_monitoring_result(
        self, website_id: int
    ) -> MonitoringResult | None:
        """Fetch the most recent probe result for a specific website asynchronously."""
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(MonitoringResult)
                .where(MonitoringResult.website_id == website_id)
                .order_by(desc(MonitoringResult.timestamp))
                .limit(1)
            )
            return (await session.execute(stmt)).scalar_one_or_none()

    async def get_latest_results_all_websites(self) -> list[MonitoringResult]:
        """Fetch the most recent probe result for every registered website."""
        async with get_async_session(self.session_factory) as session:
            # Use ANSI SQL ROW_NUMBER window function for cross-database compatibility
            ranked_subq = select(
                MonitoringResult.id,
                func.row_number()
                .over(
                    partition_by=MonitoringResult.website_id,
                    order_by=desc(MonitoringResult.timestamp),
                )
                .label("rn"),
            ).subquery()
            stmt = (
                select(MonitoringResult)
                .join(ranked_subq, MonitoringResult.id == ranked_subq.c.id)
                .where(ranked_subq.c.rn == 1)
                .order_by(MonitoringResult.website_id)
            )
            res = await session.execute(stmt)
            return list(res.scalars().all())

    async def get_monitoring_history(
        self,
        website_id: int,
        limit: int = 50,
        offset: int = 0,
    ) -> list[MonitoringResult]:
        """Retrieve paginated historical probe results in reverse chronological order."""
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(MonitoringResult)
                .where(MonitoringResult.website_id == website_id)
                .order_by(desc(MonitoringResult.timestamp))
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_results_by_time_range(
        self,
        website_id: int,
        start_time: datetime | str,
        end_time: datetime | str,
        limit: int = 1000,
    ) -> list[MonitoringResult]:
        """Retrieve probe results within a specified time range ordered chronologically."""
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(MonitoringResult)
                .where(
                    MonitoringResult.website_id == website_id,
                    MonitoringResult.timestamp >= start_time,
                    MonitoringResult.timestamp <= end_time,
                )
                .order_by(asc(MonitoringResult.timestamp))
                .limit(limit)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_failed_probes(
        self,
        website_id: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[MonitoringResult]:
        """Retrieve failed probe records where is_success is False or HTTP status >= 500."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(MonitoringResult).where(
                (MonitoringResult.is_success == False)  # noqa: E712
                | (MonitoringResult.http_status >= 500)
                | (MonitoringResult.error_type.isnot(None))
            )
            if website_id is not None:
                stmt = stmt.where(MonitoringResult.website_id == website_id)

            stmt = (
                stmt.order_by(desc(MonitoringResult.timestamp))
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_http_status_distribution(self, website_id: int) -> dict[int, int]:
        """Calculate frequency distribution of recorded HTTP status codes."""
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(MonitoringResult.http_status, func.count().label("count"))
                .where(
                    MonitoringResult.website_id == website_id,
                    MonitoringResult.http_status.isnot(None),
                )
                .group_by(MonitoringResult.http_status)
                .order_by(desc("count"))
            )
            rows = (await session.execute(stmt)).all()
            return {r[0]: r[1] for r in rows}

    async def get_ssl_expiry_history(
        self, website_id: int, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Retrieve SSL expiration days history for tracking certificate lifespan."""
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(MonitoringResult.timestamp, MonitoringResult.ssl_expiry_days)
                .where(
                    MonitoringResult.website_id == website_id,
                    MonitoringResult.ssl_expiry_days.isnot(None),
                )
                .order_by(desc(MonitoringResult.timestamp))
                .limit(limit)
            )
            rows = (await session.execute(stmt)).all()
            return [
                {
                    "timestamp": (
                        r[0].isoformat() if isinstance(r[0], datetime) else str(r[0])
                    ),
                    "ssl_expiry_days": r[1],
                }
                for r in rows
            ]

    async def get_website_statistics(
        self,
        website_id: int,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
    ) -> dict[str, Any]:
        """Calculate comprehensive statistics including P50, P95, and P99 latency percentiles."""
        async with get_async_session(self.session_factory) as session:
            filter_conditions = [MonitoringResult.website_id == website_id]
            if start_time is not None:
                filter_conditions.append(MonitoringResult.timestamp >= start_time)
            if end_time is not None:
                filter_conditions.append(MonitoringResult.timestamp <= end_time)

            # Probe counts and availability
            count_stmt = select(
                func.count().label("total"),
                func.sum(
                    case((MonitoringResult.is_success.is_(True), 1), else_=0)
                ).label("success"),
                func.sum(
                    case((MonitoringResult.is_success.is_(False), 1), else_=0)
                ).label("failed"),
                func.sum(
                    case((MonitoringResult.dns_success.is_(False), 1), else_=0)
                ).label("dns_failures"),
                func.avg(MonitoringResult.total_time_ms).label("avg_latency"),
                func.avg(MonitoringResult.ttfb_ms).label("avg_ttfb"),
                func.min(MonitoringResult.total_time_ms).label("min_latency"),
                func.max(MonitoringResult.total_time_ms).label("max_latency"),
            ).where(*filter_conditions)

            row = (await session.execute(count_stmt)).one()
            total = row.total or 0
            if total == 0:
                return {
                    "total_probes": 0,
                    "successful_probes": 0,
                    "failed_probes": 0,
                    "dns_failures": 0,
                    "availability_percentage": 0.0,
                    "avg_latency_ms": 0.0,
                    "avg_ttfb_ms": 0.0,
                    "min_latency_ms": 0.0,
                    "max_latency_ms": 0.0,
                    "p50_latency_ms": None,
                    "p95_latency_ms": None,
                    "p99_latency_ms": None,
                }

            succ = row.success or 0
            failed = row.failed or 0
            dns_fails = row.dns_failures or 0
            avail_pct = round((succ / total) * 100.0, 2)

            # Latency Percentiles (P50, P95, P99 excluding NULLs)
            p50: float | None = None
            p95: float | None = None
            p99: float | None = None

            bind = session.bind or getattr(self, "engine", None)
            is_postgres = (
                bind is not None and getattr(bind.dialect, "name", "") == "postgresql"
            )

            if is_postgres:
                try:
                    pct_stmt = select(
                        func.percentile_cont(0.50)
                        .within_group(MonitoringResult.total_time_ms)
                        .label("p50"),
                        func.percentile_cont(0.95)
                        .within_group(MonitoringResult.total_time_ms)
                        .label("p95"),
                        func.percentile_cont(0.99)
                        .within_group(MonitoringResult.total_time_ms)
                        .label("p99"),
                    ).where(
                        *filter_conditions,
                        MonitoringResult.total_time_ms.isnot(None),
                    )
                    pct_row = (await session.execute(pct_stmt)).one()
                    p50 = (
                        round(float(pct_row.p50), 2)
                        if pct_row.p50 is not None
                        else None
                    )
                    p95 = (
                        round(float(pct_row.p95), 2)
                        if pct_row.p95 is not None
                        else None
                    )
                    p99 = (
                        round(float(pct_row.p99), 2)
                        if pct_row.p99 is not None
                        else None
                    )
                except Exception as exc:
                    logger.debug(
                        "PostgreSQL percentile_cont fallback to python: %s", exc
                    )
                    is_postgres = False

            if not is_postgres:
                # Query clean total_time_ms values for exact numpy percentile calculation
                val_stmt = select(MonitoringResult.total_time_ms).where(
                    *filter_conditions,
                    MonitoringResult.total_time_ms.isnot(None),
                )
                vals = list((await session.execute(val_stmt)).scalars().all())
                p50, p95, p99 = _calculate_python_percentiles(vals)

            return {
                "total_probes": total,
                "successful_probes": succ,
                "failed_probes": failed,
                "dns_failures": dns_fails,
                "availability_percentage": avail_pct,
                "avg_latency_ms": round(float(row.avg_latency or 0.0), 2),
                "avg_ttfb_ms": round(float(row.avg_ttfb or 0.0), 2),
                "min_latency_ms": round(float(row.min_latency or 0.0), 2),
                "max_latency_ms": round(float(row.max_latency or 0.0), 2),
                "p50_latency_ms": p50,
                "p95_latency_ms": p95,
                "p99_latency_ms": p99,
            }


# ==============================================================================
# Synchronous Repository (Phase 1 & 2 Backward Compatibility)
# ==============================================================================


class MonitoringRepository:
    """Synchronous repository handling CRUD operations for websites and probe results."""

    def __init__(self, db_url_or_path: str | Path | None = None) -> None:
        """Initialize database engine and session factory."""
        if db_url_or_path is None:
            db_url = config.DATABASE_URL
        elif isinstance(db_url_or_path, Path) or (
            isinstance(db_url_or_path, str) and not ("://" in db_url_or_path)
        ):
            path = Path(db_url_or_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            db_url = f"sqlite:///{path}"
        else:
            db_url = str(db_url_or_path)

        connect_args = {}
        if db_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
            connect_args["timeout"] = 15.0

        self.engine = create_engine(
            db_url,
            connect_args=connect_args,
            pool_pre_ping=True,
        )
        self.SessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=self.engine,
        )

        # Ensure tables exist
        Base.metadata.create_all(bind=self.engine)

    def get_session(self) -> Session:
        """Create a new database session."""
        return self.SessionLocal()

    # --- Synchronous Website CRUD ---

    def register_website(
        self,
        url: str,
        name: str | None = None,
        check_interval: int = 60,
    ) -> Website:
        """Validate and register a new website for monitoring."""
        norm_url, _, _ = validate_url_security(url)
        min_interval = max(60, check_interval)
        display_name = name.strip() if name and name.strip() else norm_url
        now_utc = datetime.now(timezone.utc)

        with self.get_session() as session:
            existing = session.execute(
                select(Website).where(Website.url == norm_url)
            ).scalar_one_or_none()
            if existing:
                raise WebsiteAlreadyExistsError(
                    f"Website '{norm_url}' is already registered for monitoring."
                )

            website = Website(
                url=norm_url,
                name=display_name,
                check_interval=min_interval,
                is_active=True,
                created_at=now_utc,
                updated_at=now_utc,
            )
            session.add(website)
            session.commit()
            session.refresh(website)
            return website

    create_website = register_website

    def get_website(self, website_id: int) -> Website:
        """Fetch a website by its primary key ID."""
        with self.get_session() as session:
            website = session.get(Website, website_id)
            if not website:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")
            return website

    get_website_by_id = get_website

    def get_website_by_url(self, url: str) -> Website | None:
        """Fetch a website by normalized URL."""
        with self.get_session() as session:
            return session.execute(
                select(Website).where(Website.url == url)
            ).scalar_one_or_none()

    def list_websites(self, active_only: bool = False) -> list[Website]:
        """Retrieve list of registered websites."""
        with self.get_session() as session:
            stmt = select(Website)
            if active_only:
                stmt = stmt.where(Website.is_active == True)  # noqa: E712
            stmt = stmt.order_by(Website.id)
            return list(session.execute(stmt).scalars().all())

    get_all_websites = list_websites

    def update_website(
        self,
        website_id: int,
        name: str | None = None,
        check_interval: int | None = None,
        is_active: bool | None = None,
    ) -> Website:
        """Update website metadata, active status, or check interval."""
        now_utc = datetime.now(timezone.utc)
        with self.get_session() as session:
            website = session.get(Website, website_id)
            if not website:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")

            if name is not None:
                website.name = name.strip() or website.url
            if check_interval is not None:
                website.check_interval = max(60, check_interval)
            if is_active is not None:
                website.is_active = is_active

            website.updated_at = now_utc
            session.commit()
            session.refresh(website)
            return website

    def set_website_active(self, website_id: int, is_active: bool) -> Website:
        """Activate or deactivate a website's monitoring status."""
        return self.update_website(website_id, is_active=is_active)

    def delete_website(self, website_id: int) -> None:
        """Permanently delete a website and all associated monitoring results."""
        with self.get_session() as session:
            website = session.get(Website, website_id)
            if not website:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")
            session.delete(website)
            session.commit()

    # --- Synchronous Probe Persistence & Queries ---

    def save_probe_result(
        self,
        website_id: int,
        result: ProbeResult | Any,
    ) -> MonitoringResult:
        """Persist a completed or failed probe result to the database."""
        http_code = getattr(
            result, "http_status", getattr(result, "http_status_code", None)
        )
        is_up_bool = getattr(result, "is_up", result.status == "UP")
        total_time = getattr(
            result, "total_time_ms", getattr(result, "response_time_ms", None)
        )
        dns_time = getattr(
            result, "dns_lookup_ms", getattr(result, "dns_time_ms", None)
        )
        ssl_days = getattr(
            result, "ssl_expiry_days", getattr(result, "ssl_days_remaining", None)
        )
        ssl_valid_val = (
            1
            if result.ssl_valid is True
            else (0 if result.ssl_valid is False else None)
        )

        with self.get_session() as session:
            record = MonitoringResult(
                website_id=website_id,
                timestamp=result.timestamp,
                dns_lookup_ms=dns_time,
                tcp_connect_ms=getattr(result, "tcp_connect_ms", None),
                tls_handshake_ms=getattr(result, "tls_handshake_ms", None),
                ttfb_ms=getattr(result, "ttfb_ms", None),
                download_ms=getattr(result, "download_ms", None),
                total_time_ms=total_time,
                http_status=http_code,
                response_size_bytes=result.response_size_bytes or 0,
                redirect_count=result.redirect_count or 0,
                ssl_expiry_days=ssl_days,
                ssl_valid=ssl_valid_val,
                ssl_expiry_date=result.ssl_expiry_date,
                dns_success=getattr(result, "dns_success", True),
                is_success=getattr(result, "is_success", is_up_bool),
                error_type=getattr(result, "error_type", None),
                error_message=result.error_message,
                resolved_ip=result.resolved_ip,
                # Phase 1 backward compatibility
                is_up=1 if is_up_bool else 0,
                status="UP" if is_up_bool else "DOWN",
                http_status_code=http_code,
                response_time_ms=total_time or 0.0,
                dns_time_ms=dns_time or 0.0,
                ssl_days_remaining=ssl_days,
            )
            session.add(record)
            session.commit()
            session.refresh(record)
            return record

    save_monitoring_result = save_probe_result

    def get_recent_results(
        self,
        website_id: int,
        limit: int = 50,
    ) -> list[MonitoringResult]:
        """Retrieve recent monitoring results for a website in reverse chronological order."""
        with self.get_session() as session:
            stmt = (
                select(MonitoringResult)
                .where(MonitoringResult.website_id == website_id)
                .order_by(desc(MonitoringResult.timestamp))
                .limit(limit)
            )
            return list(session.execute(stmt).scalars().all())

    get_monitoring_history = get_recent_results

    def get_latest_result(self, website_id: int) -> MonitoringResult | None:
        """Fetch the most recent probe result for a website."""
        with self.get_session() as session:
            stmt = (
                select(MonitoringResult)
                .where(MonitoringResult.website_id == website_id)
                .order_by(desc(MonitoringResult.timestamp))
                .limit(1)
            )
            return session.execute(stmt).scalar_one_or_none()

    get_latest_monitoring_result = get_latest_result

    def get_aggregate_stats(
        self,
        website_id: int,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Compute aggregate uptime percentage, average response time, TTFB, and DNS."""
        with self.get_session() as session:
            subq = (
                select(
                    MonitoringResult.is_up,
                    MonitoringResult.is_success,
                    MonitoringResult.response_time_ms,
                    MonitoringResult.total_time_ms,
                    MonitoringResult.ttfb_ms,
                    MonitoringResult.dns_time_ms,
                )
                .where(MonitoringResult.website_id == website_id)
                .order_by(desc(MonitoringResult.timestamp))
                .limit(limit)
                .subquery()
            )

            stmt = select(
                func.count().label("total_checks"),
                func.sum(subq.c.is_up).label("up_checks"),
                func.avg(subq.c.response_time_ms).label("avg_response_time_ms"),
                func.avg(subq.c.ttfb_ms).label("avg_ttfb_ms"),
                func.avg(subq.c.dns_time_ms).label("avg_dns_time_ms"),
                func.min(subq.c.response_time_ms).label("min_response_time_ms"),
                func.max(subq.c.response_time_ms).label("max_response_time_ms"),
            )

            row = session.execute(stmt).one()
            total = row.total_checks or 0
            if total == 0:
                return {
                    "total_checks": 0,
                    "uptime_percentage": 0.0,
                    "error_rate_percentage": 0.0,
                    "avg_response_time_ms": 0.0,
                    "avg_ttfb_ms": 0.0,
                    "avg_dns_time_ms": 0.0,
                    "min_response_time_ms": 0.0,
                    "max_response_time_ms": 0.0,
                }

            up = row.up_checks or 0
            uptime_pct = round((up / total) * 100, 2)
            error_rate_pct = round(((total - up) / total) * 100, 2)

            return {
                "total_checks": total,
                "uptime_percentage": uptime_pct,
                "error_rate_percentage": error_rate_pct,
                "avg_response_time_ms": round(row.avg_response_time_ms or 0.0, 2),
                "avg_ttfb_ms": round(row.avg_ttfb_ms or 0.0, 2),
                "avg_dns_time_ms": round(row.avg_dns_time_ms or 0.0, 2),
                "min_response_time_ms": round(row.min_response_time_ms or 0.0, 2),
                "max_response_time_ms": round(row.max_response_time_ms or 0.0, 2),
            }
