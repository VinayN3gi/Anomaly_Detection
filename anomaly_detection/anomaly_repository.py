"""Asynchronous Repository for Anomaly Detections and ML Model Metadata (Phase 6)."""

from __future__ import annotations

from datetime import datetime
import logging
from pathlib import Path
from typing import Any

from sqlalchemy import asc, desc, func, select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from anomaly_detection.utils import ensure_utc
from database.connection import (
    create_async_db_engine,
    get_async_session,
    get_global_async_sessionmaker,
)
from database.models import (
    AnomalyDetection,
    AnomalyModelMetadata,
    Base,
    Website,
    WebsiteFeature,
)
from database.repository import WebsiteNotFoundError

logger = logging.getLogger("aiops.anomaly_detection.repository")


class AnomalyRepository:
    """Async persistence and query layer for Phase 6 detections and ML models."""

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

    async def fetch_features_for_detection(
        self,
        website_id: int | None = None,
        window_duration: int = 60,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        limit: int = 5000,
    ) -> list[WebsiteFeature]:
        """Load Phase 5 WebsiteFeature rows chronologically for detection or training."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(WebsiteFeature).where(
                WebsiteFeature.window_duration == window_duration
            )
            if website_id is not None:
                stmt = stmt.where(WebsiteFeature.website_id == website_id)
            if start_time is not None:
                stmt = stmt.where(
                    WebsiteFeature.window_start >= ensure_utc(start_time)
                )
            if end_time is not None:
                stmt = stmt.where(
                    WebsiteFeature.window_end <= ensure_utc(end_time)
                )
            stmt = stmt.order_by(
                asc(WebsiteFeature.window_start), asc(WebsiteFeature.website_id)
            ).limit(limit)
            return list((await session.execute(stmt)).scalars().all())

    async def get_latest_detected_window_start(
        self,
        website_id: int,
        window_duration: int,
        detection_method: str = "ensemble_n_of_m",
    ) -> datetime | None:
        """Return the latest window_start already evaluated for a website."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(func.max(AnomalyDetection.window_start)).where(
                AnomalyDetection.website_id == website_id,
                AnomalyDetection.window_duration == window_duration,
                AnomalyDetection.detection_method == detection_method,
            )
            res = (await session.execute(stmt)).scalar_one_or_none()
            return ensure_utc(res) if res is not None else None

    async def save_detections_batch(
        self,
        records: list[dict[str, Any]],
    ) -> dict[str, int]:
        """Idempotently persist anomaly detection records without duplicates."""
        if not records:
            return {"saved": 0, "skipped": 0}

        saved = 0
        skipped = 0
        async with get_async_session(self.session_factory) as session:
            for rec in records:
                win_start = ensure_utc(rec["window_start"])
                stmt = select(AnomalyDetection.id).where(
                    AnomalyDetection.website_id == rec["website_id"],
                    AnomalyDetection.window_start == win_start,
                    AnomalyDetection.window_duration == rec["window_duration"],
                    AnomalyDetection.detection_method == rec["detection_method"],
                    AnomalyDetection.model_version == rec["model_version"],
                )
                existing_id = (await session.execute(stmt)).scalar_one_or_none()
                if existing_id is not None:
                    skipped += 1
                    continue

                row = AnomalyDetection(
                    website_id=rec["website_id"],
                    window_start=win_start,
                    window_end=ensure_utc(rec["window_end"]),
                    window_duration=rec["window_duration"],
                    is_anomaly=bool(rec["is_anomaly"]),
                    severity=rec["severity"],
                    detection_method=rec["detection_method"],
                    anomaly_score=rec.get("anomaly_score"),
                    detected_metrics=rec.get("detected_metrics") or [],
                    explanation=rec.get("explanation"),
                    model_version=rec["model_version"],
                    detector_metadata=rec.get("detector_metadata") or {},
                    detected_at=ensure_utc(rec["detected_at"]),
                )
                session.add(row)
                saved += 1
            await session.commit()

        return {"saved": saved, "skipped": skipped}

    async def get_anomalies(
        self,
        website_id: int | None = None,
        only_anomalies: bool | None = None,
        severity: str | None = None,
        detection_method: str | None = None,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AnomalyDetection]:
        """Query anomaly detection records with optional filters and pagination."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(AnomalyDetection)
            if website_id is not None:
                stmt = stmt.where(AnomalyDetection.website_id == website_id)
            if only_anomalies is not None:
                stmt = stmt.where(AnomalyDetection.is_anomaly.is_(only_anomalies))
            if severity is not None:
                stmt = stmt.where(AnomalyDetection.severity == severity.upper())
            if detection_method is not None:
                stmt = stmt.where(
                    AnomalyDetection.detection_method == detection_method
                )
            if start_time is not None:
                stmt = stmt.where(
                    AnomalyDetection.window_start >= ensure_utc(start_time)
                )
            if end_time is not None:
                stmt = stmt.where(
                    AnomalyDetection.window_end <= ensure_utc(end_time)
                )
            stmt = (
                stmt.order_by(
                    desc(AnomalyDetection.window_start), desc(AnomalyDetection.id)
                )
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_latest_anomalies(
        self,
        limit: int = 50,
        offset: int = 0,
        only_anomalies: bool = True,
    ) -> list[AnomalyDetection]:
        """Retrieve most recent flagged anomalies (or all detections) across websites."""
        return await self.get_anomalies(
            only_anomalies=True if only_anomalies else None,
            limit=limit,
            offset=offset,
        )

    async def get_website_latest_anomalies(
        self,
        website_id: int,
        limit: int = 20,
        only_anomalies: bool | None = None,
    ) -> list[AnomalyDetection]:
        """Retrieve latest detection records for a single website."""
        await self.get_website_or_raise(website_id)
        return await self.get_anomalies(
            website_id=website_id,
            only_anomalies=only_anomalies,
            limit=limit,
            offset=0,
        )

    async def get_anomalies_history(
        self,
        website_id: int,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        detection_method: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[AnomalyDetection]:
        """Retrieve paginated chronological anomaly history for a website."""
        await self.get_website_or_raise(website_id)
        async with get_async_session(self.session_factory) as session:
            stmt = select(AnomalyDetection).where(
                AnomalyDetection.website_id == website_id
            )
            if detection_method is not None:
                stmt = stmt.where(
                    AnomalyDetection.detection_method == detection_method
                )
            if start_time is not None:
                stmt = stmt.where(
                    AnomalyDetection.window_start >= ensure_utc(start_time)
                )
            if end_time is not None:
                stmt = stmt.where(
                    AnomalyDetection.window_end <= ensure_utc(end_time)
                )
            stmt = (
                stmt.order_by(
                    asc(AnomalyDetection.window_start), asc(AnomalyDetection.id)
                )
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_statistics(self) -> dict[str, Any]:
        """Compute aggregate counts across stored anomaly detection records."""
        async with get_async_session(self.session_factory) as session:
            total = (
                await session.execute(select(func.count(AnomalyDetection.id)))
            ).scalar_one() or 0
            anomalies = (
                await session.execute(
                    select(func.count(AnomalyDetection.id)).where(
                        AnomalyDetection.is_anomaly.is_(True)
                    )
                )
            ).scalar_one() or 0
            normal = (
                await session.execute(
                    select(func.count(AnomalyDetection.id)).where(
                        AnomalyDetection.is_anomaly.is_(False)
                    )
                )
            ).scalar_one() or 0

            sev_rows = (
                await session.execute(
                    select(
                        AnomalyDetection.severity,
                        func.count(AnomalyDetection.id),
                    ).group_by(AnomalyDetection.severity)
                )
            ).all()
            method_rows = (
                await session.execute(
                    select(
                        AnomalyDetection.detection_method,
                        func.count(AnomalyDetection.id),
                    ).group_by(AnomalyDetection.detection_method)
                )
            ).all()
            latest_dt = (
                await session.execute(select(func.max(AnomalyDetection.detected_at)))
            ).scalar_one_or_none()

            return {
                "total_detection_records": int(total),
                "total_anomalies": int(anomalies),
                "total_normal": int(normal),
                "by_severity": {str(sev): int(cnt) for sev, cnt in sev_rows},
                "by_method": {str(m): int(cnt) for m, cnt in method_rows},
                "latest_detected_at": (
                    ensure_utc(latest_dt).isoformat() if latest_dt else None
                ),
            }

    # ------------------------------------------------------------------
    # Model Metadata Registry CRUD
    # ------------------------------------------------------------------

    async def save_model_metadata(
        self,
        metadata: dict[str, Any],
        deactivate_previous: bool = True,
    ) -> AnomalyModelMetadata:
        """Persist trained model metadata and optionally deactivate prior active models."""
        async with get_async_session(self.session_factory) as session:
            if deactivate_previous:
                stmt = (
                    update(AnomalyModelMetadata)
                    .where(
                        AnomalyModelMetadata.model_type == metadata["model_type"],
                        AnomalyModelMetadata.website_id == metadata.get("website_id"),
                        AnomalyModelMetadata.is_active.is_(True),
                    )
                    .values(is_active=False)
                )
                await session.execute(stmt)

            row = AnomalyModelMetadata(
                model_id=metadata["model_id"],
                model_type=metadata["model_type"],
                model_version=metadata["model_version"],
                website_id=metadata.get("website_id"),
                feature_version=metadata["feature_version"],
                feature_columns=metadata["feature_columns"],
                preprocessing_config=metadata["preprocessing_config"],
                hyperparameters=metadata["hyperparameters"],
                training_sample_count=metadata["training_sample_count"],
                training_start_time=metadata.get("training_start_time"),
                training_end_time=metadata.get("training_end_time"),
                artifact_path=metadata["artifact_path"],
                status=metadata.get("status", "READY"),
                is_active=bool(metadata.get("is_active", True)),
                trained_at=ensure_utc(metadata["trained_at"]),
            )
            session.add(row)
            await session.commit()
            await session.refresh(row)
            return row

    async def list_models(
        self,
        website_id: int | None = None,
        limit: int = 50,
    ) -> list[AnomalyModelMetadata]:
        """List registered ML models ordered newest-first."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(AnomalyModelMetadata)
            if website_id is not None:
                stmt = stmt.where(AnomalyModelMetadata.website_id == website_id)
            stmt = stmt.order_by(desc(AnomalyModelMetadata.trained_at)).limit(limit)
            return list((await session.execute(stmt)).scalars().all())

    async def get_model_by_id(self, model_id: str) -> AnomalyModelMetadata | None:
        """Fetch model metadata by unique model_id."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(AnomalyModelMetadata).where(
                AnomalyModelMetadata.model_id == model_id
            )
            return (await session.execute(stmt)).scalar_one_or_none()

    async def get_active_model_for_website(
        self,
        website_id: int | None,
        model_type: str = "isolation_forest",
    ) -> AnomalyModelMetadata | None:
        """Return active website-specific model, or fall back to active pooled model."""
        async with get_async_session(self.session_factory) as session:
            if website_id is not None:
                site_stmt = (
                    select(AnomalyModelMetadata)
                    .where(
                        AnomalyModelMetadata.model_type == model_type,
                        AnomalyModelMetadata.website_id == website_id,
                        AnomalyModelMetadata.is_active.is_(True),
                    )
                    .order_by(desc(AnomalyModelMetadata.trained_at))
                    .limit(1)
                )
                site_model = (await session.execute(site_stmt)).scalar_one_or_none()
                if site_model is not None:
                    return site_model

            pooled_stmt = (
                select(AnomalyModelMetadata)
                .where(
                    AnomalyModelMetadata.model_type == model_type,
                    AnomalyModelMetadata.website_id.is_(None),
                    AnomalyModelMetadata.is_active.is_(True),
                )
                .order_by(desc(AnomalyModelMetadata.trained_at))
                .limit(1)
            )
            return (await session.execute(pooled_stmt)).scalar_one_or_none()
