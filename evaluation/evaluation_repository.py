"""Asynchronous Repository for Phase 7 Evaluation Runs & Metrics."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from anomaly_detection.utils import ensure_utc
from database.connection import (
    create_async_db_engine,
    get_async_session,
    get_global_async_sessionmaker,
)
from database.models import (
    AnomalyDetection,
    Base,
    ChaosEvent,
    EvaluationMetric,
    EvaluationRun,
    WebsiteFeature,
)


class EvaluationRunNotFoundError(LookupError):
    """Raised when an EvaluationRun ID is not found."""


class EvaluationRepository:
    """Async persistence and query layer for Phase 7 evaluation runs and metrics."""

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

    async def load_evaluation_inputs(
        self,
        website_id: int | None = None,
        window_duration: int = 60,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
    ) -> dict[str, list[Any]]:
        """Fetch Phase 6 predictions, Phase 4 chaos events, and Phase 5 features."""
        start_dt = ensure_utc(start_time) if start_time is not None else None
        end_dt = ensure_utc(end_time) if end_time is not None else None

        async with get_async_session(self.session_factory) as session:
            pred_stmt = select(AnomalyDetection).where(
                AnomalyDetection.window_duration == window_duration
            )
            ev_stmt = select(ChaosEvent)
            feat_stmt = select(WebsiteFeature).where(
                WebsiteFeature.window_duration == window_duration
            )

            if website_id is not None:
                pred_stmt = pred_stmt.where(AnomalyDetection.website_id == website_id)
                ev_stmt = ev_stmt.where(ChaosEvent.website_id == website_id)
                feat_stmt = feat_stmt.where(WebsiteFeature.website_id == website_id)

            if start_dt is not None:
                pred_stmt = pred_stmt.where(AnomalyDetection.window_start >= start_dt)
                feat_stmt = feat_stmt.where(WebsiteFeature.window_start >= start_dt)
            if end_dt is not None:
                pred_stmt = pred_stmt.where(AnomalyDetection.window_end <= end_dt)
                feat_stmt = feat_stmt.where(WebsiteFeature.window_end <= end_dt)

            preds = list((await session.execute(pred_stmt)).scalars().all())
            events = list((await session.execute(ev_stmt)).scalars().all())
            features = list((await session.execute(feat_stmt)).scalars().all())
            return {"predictions": preds, "events": events, "features": features}

    async def save_evaluation_run(
        self,
        run_data: dict[str, Any],
        metrics: list[dict[str, Any]],
    ) -> EvaluationRun:
        """Persist an EvaluationRun and its EvaluationMetric rows idempotently."""
        async with get_async_session(self.session_factory) as session:
            existing = (
                await session.execute(
                    select(EvaluationRun).where(
                        EvaluationRun.run_uuid == run_data["run_uuid"]
                    )
                )
            ).scalar_one_or_none()
            if existing is not None:
                return existing

            run = EvaluationRun(
                run_uuid=run_data["run_uuid"],
                experiment_name=run_data["experiment_name"],
                mlflow_run_id=run_data.get("mlflow_run_id"),
                detection_method=run_data["detection_method"],
                model_version=run_data.get("model_version", "v1"),
                feature_version=run_data.get("feature_version", "1.0.0"),
                dataset_start=(
                    ensure_utc(run_data["dataset_start"])
                    if run_data.get("dataset_start")
                    else None
                ),
                dataset_end=(
                    ensure_utc(run_data["dataset_end"])
                    if run_data.get("dataset_end")
                    else None
                ),
                training_period=run_data.get("training_period") or {},
                evaluation_period=run_data.get("evaluation_period") or {},
                parameters=run_data.get("parameters") or {},
                evaluation_config=run_data.get("evaluation_config") or {},
                git_commit_hash=run_data.get("git_commit_hash"),
                status=run_data.get("status", "COMPLETED"),
                error_message=run_data.get("error_message"),
                started_at=ensure_utc(run_data["started_at"]),
                completed_at=(
                    ensure_utc(run_data["completed_at"])
                    if run_data.get("completed_at")
                    else None
                ),
            )
            session.add(run)
            await session.flush()

            seen_metric_keys: set[tuple[str, str, str]] = set()
            for m in metrics:
                m_name = str(m["metric_name"])
                m_cat = str(m.get("metric_category", "classification"))
                f_cat = str(m.get("fault_category") or "ALL")
                if (m_name, m_cat, f_cat) in seen_metric_keys:
                    continue
                seen_metric_keys.add((m_name, m_cat, f_cat))
                session.add(
                    EvaluationMetric(
                        evaluation_run_id=run.id,
                        metric_name=m_name,
                        metric_value=(
                            float(m["metric_value"])
                            if m.get("metric_value") is not None
                            else None
                        ),
                        metric_category=m_cat,
                        fault_category=f_cat,
                    )
                )

            await session.commit()
            await session.refresh(run)
            return run

    async def list_runs(
        self,
        detection_method: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[EvaluationRun]:
        """List persisted evaluation runs ordered newest-first."""
        async with get_async_session(self.session_factory) as session:
            stmt = select(EvaluationRun)
            if detection_method is not None:
                stmt = stmt.where(EvaluationRun.detection_method == detection_method)
            if status is not None:
                stmt = stmt.where(EvaluationRun.status == status.upper())
            stmt = (
                stmt.order_by(desc(EvaluationRun.started_at), desc(EvaluationRun.id))
                .limit(limit)
                .offset(offset)
            )
            return list((await session.execute(stmt)).scalars().all())

    async def get_run_by_id(self, run_id: int) -> EvaluationRun:
        """Fetch an EvaluationRun by primary key or raise EvaluationRunNotFoundError."""
        async with get_async_session(self.session_factory) as session:
            row = await session.get(EvaluationRun, run_id)
            if row is None:
                raise EvaluationRunNotFoundError(
                    f"Evaluation run with ID {run_id} not found."
                )
            return row

    async def get_run_metrics(
        self,
        run_id: int,
        fault_category: str | None = None,
    ) -> list[EvaluationMetric]:
        """Retrieve all persisted metrics for an EvaluationRun."""
        await self.get_run_by_id(run_id)
        async with get_async_session(self.session_factory) as session:
            stmt = select(EvaluationMetric).where(
                EvaluationMetric.evaluation_run_id == run_id
            )
            if fault_category is not None:
                stmt = stmt.where(
                    EvaluationMetric.fault_category == fault_category.upper()
                )
            return list((await session.execute(stmt)).scalars().all())
