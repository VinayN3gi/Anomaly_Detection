"""Asynchronous Repository for Engineered Website Features (Phase 5)."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from pathlib import Path
from typing import Any

from sqlalchemy import asc, delete, desc, func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from database.chaos_repository import _ensure_utc
from database.connection import (
    create_async_db_engine,
    get_async_session,
    get_global_async_sessionmaker,
)
from database.models import (
    Base,
    ChaosEvent,
    MonitoringResult,
    Website,
    WebsiteFeature,
)
from database.repository import WebsiteNotFoundError

logger = logging.getLogger("aiops.database.feature_repository")

PERSISTABLE_FEATURE_FIELDS: tuple[str, ...] = (
    "website_id",
    "window_start",
    "window_end",
    "window_duration",
    "feature_version",
    "probe_count",
    "mean_dns_lookup_ms",
    "mean_tcp_connect_ms",
    "mean_tls_handshake_ms",
    "mean_ttfb_ms",
    "mean_download_ms",
    "mean_total_time_ms",
    "p50_total_time_ms",
    "p95_total_time_ms",
    "p99_total_time_ms",
    "min_total_time_ms",
    "max_total_time_ms",
    "std_total_time_ms",
    "successful_probe_count",
    "failed_probe_count",
    "success_rate",
    "failure_rate",
    "http_4xx_count",
    "http_5xx_count",
    "http_error_rate",
    "timeout_count",
    "connection_failure_count",
    "min_ssl_expiry_days",
    "avg_ssl_expiry_days",
    "ssl_anomaly_count",
    "dns_failure_count",
    "rolling_stats",
    "rolling_mean_latency_ms",
    "rolling_std_latency_ms",
    "rolling_median_latency_ms",
    "rolling_p95_latency_ms",
    "rolling_min_latency_ms",
    "rolling_max_latency_ms",
    "latency_diff_from_rolling_mean_ms",
    "latency_pct_change",
    "latency_diff_from_rolling_median_ms",
    "latency_rolling_zscore",
    "ewma_ttfb_ms",
    "ewma_total_time_ms",
    "ewma_failure_rate",
    "log_mean_ttfb_ms",
    "log_mean_total_time_ms",
    "log_p95_total_time_ms",
    "log_max_total_time_ms",
    "consecutive_latency_increases",
    "rolling_latency_increase_pct",
    "consecutive_failed_probes",
    "failure_rate_trend",
    "ground_truth_labels",
    "primary_ground_truth_label",
    "is_anomalous",
)


class FeatureRepository:
    """Async storage and retrieval operations for engineered WebsiteFeature records."""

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
        """Verify website exists or raise WebsiteNotFoundError."""
        async with get_async_session(self.session_factory) as session:
            site = await session.get(Website, website_id)
            if not site:
                raise WebsiteNotFoundError(f"Website with ID {website_id} not found.")
            return site

    async def list_active_websites(self) -> list[Website]:
        """Return all active websites ordered by ID."""
        async with get_async_session(self.session_factory) as session:
            stmt = (
                select(Website)
                .where(Website.is_active == True)  # noqa: E712
                .order_by(Website.id)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def fetch_raw_probes_in_range(
        self,
        website_id: int,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        batch_size: int = 2000,
    ) -> list[MonitoringResult]:
        """Load raw MonitoringResult rows in bounded chronological batches without full-history scan."""
        rows: list[MonitoringResult] = []
        offset = 0
        async with get_async_session(self.session_factory) as session:
            while True:
                stmt = select(MonitoringResult).where(
                    MonitoringResult.website_id == website_id
                )
                if start_time is not None:
                    stmt = stmt.where(
                        MonitoringResult.timestamp >= _ensure_utc(start_time)
                    )
                if end_time is not None:
                    stmt = stmt.where(
                        MonitoringResult.timestamp <= _ensure_utc(end_time)
                    )
                stmt = (
                    stmt.order_by(
                        asc(MonitoringResult.timestamp), asc(MonitoringResult.id)
                    )
                    .limit(batch_size)
                    .offset(offset)
                )
                batch = list((await session.execute(stmt)).scalars().all())
                if not batch:
                    break
                rows.extend(batch)
                if len(batch) < batch_size:
                    break
                offset += batch_size
        return rows

    async def fetch_chaos_events_in_range(
        self,
        website_id: int,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> list[ChaosEvent]:
        """Fetch executed/running chaos events overlapping a candidate time span."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(ChaosEvent).where(
                ChaosEvent.website_id == website_id,
                ChaosEvent.status.in_(("RUNNING", "COMPLETED", "FAILED")),
                ChaosEvent.actual_start_time.isnot(None),
            )
            if end_time is not None:
                stmt = stmt.where(ChaosEvent.actual_start_time < _ensure_utc(end_time))
            if start_time is not None:
                st = _ensure_utc(start_time)
                stmt = stmt.where(
                    (ChaosEvent.actual_end_time.is_(None))
                    | (ChaosEvent.actual_end_time > st)
                )
            stmt = stmt.order_by(asc(ChaosEvent.actual_start_time))
            return list((await session.execute(stmt)).scalars().all())

    async def get_latest_window_end(
        self, website_id: int, window_duration: int, feature_version: str
    ) -> datetime | None:
        """Fetch latest stored window_end for incremental scheduling."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(func.max(WebsiteFeature.window_end)).where(
                WebsiteFeature.website_id == website_id,
                WebsiteFeature.window_duration == window_duration,
                WebsiteFeature.feature_version == feature_version,
            )
            val = (await session.execute(stmt)).scalar_one_or_none()
            return _ensure_utc(val) if val is not None else None

    async def delete_features_in_range(
        self,
        website_id: int,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        window_duration: int | None = None,
        feature_version: str | None = None,
    ) -> int:
        """Delete previously computed feature records for clean historical reprocessing."""
        async with get_async_session(self.session_factory) as session:
            stmt = delete(WebsiteFeature).where(
                WebsiteFeature.website_id == website_id
            )
            if start_time is not None:
                stmt = stmt.where(
                    WebsiteFeature.window_start >= _ensure_utc(start_time)
                )
            if end_time is not None:
                stmt = stmt.where(WebsiteFeature.window_end <= _ensure_utc(end_time))
            if window_duration is not None:
                stmt = stmt.where(WebsiteFeature.window_duration == window_duration)
            if feature_version is not None:
                stmt = stmt.where(WebsiteFeature.feature_version == feature_version)
            res = await session.execute(stmt)
            await session.commit()
            return res.rowcount or 0

    async def upsert_features(
        self,
        records: list[dict[str, Any]],
        reprocess: bool = False,
    ) -> dict[str, int]:
        """Idempotently persist feature records respecting unique window constraint."""
        if not records:
            return {"inserted": 0, "updated": 0, "skipped": 0}

        now_utc = datetime.now(timezone.utc)
        inserted = 0
        updated = 0
        skipped = 0

        async with get_async_session(self.session_factory) as session:
            for rec in records:
                win_start = _ensure_utc(rec["window_start"])
                stmt = select(WebsiteFeature).where(
                    WebsiteFeature.website_id == rec["website_id"],
                    WebsiteFeature.window_start == win_start,
                    WebsiteFeature.window_duration == rec["window_duration"],
                    WebsiteFeature.feature_version == rec["feature_version"],
                )
                existing = (await session.execute(stmt)).scalar_one_or_none()

                if existing is not None:
                    if not reprocess:
                        skipped += 1
                        continue
                    for field_name in PERSISTABLE_FEATURE_FIELDS:
                        if field_name in rec:
                            setattr(existing, field_name, rec[field_name])
                    existing.created_at = now_utc
                    updated += 1
                else:
                    payload = {
                        field_name: rec.get(field_name)
                        for field_name in PERSISTABLE_FEATURE_FIELDS
                    }
                    payload["created_at"] = now_utc
                    session.add(WebsiteFeature(**payload))
                    inserted += 1

            await session.commit()

        return {"inserted": inserted, "updated": updated, "skipped": skipped}

    async def get_latest_features(
        self,
        window_duration: int | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[WebsiteFeature]:
        """Retrieve latest engineered feature records across websites."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(WebsiteFeature)
            if window_duration is not None:
                stmt = stmt.where(WebsiteFeature.window_duration == window_duration)
            stmt = (
                stmt.order_by(
                    desc(WebsiteFeature.window_start), desc(WebsiteFeature.id)
                )
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_website_latest_features(
        self,
        website_id: int,
        window_duration: int | None = None,
        limit: int = 10,
    ) -> list[WebsiteFeature]:
        """Retrieve latest feature windows for a specific website."""
        await self.get_website_or_raise(website_id)
        async with get_async_session(self.session_factory) as session:
            stmt = select(WebsiteFeature).where(
                WebsiteFeature.website_id == website_id
            )
            if window_duration is not None:
                stmt = stmt.where(WebsiteFeature.window_duration == window_duration)
            stmt = stmt.order_by(desc(WebsiteFeature.window_start)).limit(limit)
            return list((await session.execute(stmt)).scalars().all())

    async def get_features_history(
        self,
        website_id: int,
        window_duration: int | None = None,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[WebsiteFeature]:
        """Retrieve paginated historical feature records for a website and date range."""
        await self.get_website_or_raise(website_id)
        async with get_async_session(self.session_factory) as session:
            stmt = select(WebsiteFeature).where(
                WebsiteFeature.website_id == website_id
            )
            if window_duration is not None:
                stmt = stmt.where(WebsiteFeature.window_duration == window_duration)
            if start_time is not None:
                stmt = stmt.where(
                    WebsiteFeature.window_start >= _ensure_utc(start_time)
                )
            if end_time is not None:
                stmt = stmt.where(WebsiteFeature.window_end <= _ensure_utc(end_time))
            stmt = (
                stmt.order_by(asc(WebsiteFeature.window_start))
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_statistics(self) -> dict[str, Any]:
        """Compute aggregate counts and label distributions across stored features."""
        async with get_async_session(self.session_factory) as session:
            total = (
                await session.execute(select(func.count(WebsiteFeature.id)))
            ).scalar_one() or 0

            anomalous_count = (
                await session.execute(
                    select(func.count(WebsiteFeature.id)).where(
                        WebsiteFeature.is_anomalous.is_(True)
                    )
                )
            ).scalar_one() or 0

            normal_count = (
                await session.execute(
                    select(func.count(WebsiteFeature.id)).where(
                        WebsiteFeature.is_anomalous.is_(False)
                    )
                )
            ).scalar_one() or 0

            unlabeled_count = (
                await session.execute(
                    select(func.count(WebsiteFeature.id)).where(
                        WebsiteFeature.is_anomalous.is_(None)
                    )
                )
            ).scalar_one() or 0

            dur_rows = (
                await session.execute(
                    select(
                        WebsiteFeature.window_duration,
                        func.count(WebsiteFeature.id),
                    ).group_by(WebsiteFeature.window_duration)
                )
            ).all()

            latest_ts = (
                await session.execute(select(func.max(WebsiteFeature.window_start)))
            ).scalar_one_or_none()

            return {
                "total_feature_records": int(total),
                "anomalous_windows": int(anomalous_count),
                "normal_windows": int(normal_count),
                "unlabeled_windows": int(unlabeled_count),
                "windows_by_duration_seconds": {
                    str(dur): int(cnt) for dur, cnt in dur_rows
                },
                "latest_window_start": (
                    _ensure_utc(latest_ts).isoformat() if latest_ts else None
                ),
            }
