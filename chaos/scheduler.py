"""Chaos Experiment Scheduler integrated with APScheduler (Phase 4)."""

from __future__ import annotations

from datetime import datetime, timezone
import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

from chaos.engine import ChaosEngine
from database.chaos_repository import ChaosStateError, _ensure_utc

logger = logging.getLogger("aiops.chaos.scheduler")


class ChaosScheduler:
    """Dispatches due scheduled chaos experiments using the shared APScheduler instance."""

    def __init__(
        self,
        engine: ChaosEngine | None = None,
        apscheduler_instance: AsyncIOScheduler | None = None,
        poll_interval: float = 2.0,
    ) -> None:
        self.engine = engine or ChaosEngine()
        self._owns_scheduler = apscheduler_instance is None
        self.scheduler = apscheduler_instance or AsyncIOScheduler()
        self.poll_interval = poll_interval
        self._dispatched_experiments: set[int] = set()
        self._is_running = False

    async def startup(self) -> None:
        """Recover any interrupted experiments and register periodic dispatch job."""
        if self._is_running:
            return

        await self.engine.recover_interrupted_experiments()
        self._is_running = True

        self.scheduler.add_job(
            self.run_due_experiments,
            trigger=IntervalTrigger(seconds=self.poll_interval),
            id="chaos_experiment_scheduler_job",
            replace_existing=True,
            max_instances=1,
        )
        if self._owns_scheduler and not self.scheduler.running:
            self.scheduler.start()
        logger.info("ChaosScheduler started (poll=%.1fs).", self.poll_interval)

    async def shutdown(self) -> None:
        """Cancel active experiments cleanly and remove chaos scheduler job."""
        self._is_running = False
        try:
            if self.scheduler.get_job("chaos_experiment_scheduler_job"):
                self.scheduler.remove_job("chaos_experiment_scheduler_job")
        except Exception:
            pass

        if self._owns_scheduler and self.scheduler.running:
            self.scheduler.shutdown(wait=False)

        # Cancel any currently running background chaos experiments cleanly
        for exp_id in list(self.engine._running_tasks.keys()):
            try:
                await self.engine.cancel_experiment(exp_id)
            except Exception as exc:
                logger.warning(
                    "Cleanup warning stopping experiment %d: %s", exp_id, exc
                )

    async def run_due_experiments(self) -> list[int]:
        """Start PENDING experiments whose planned_start_time has arrived."""
        now_utc = datetime.now(timezone.utc)
        pending = await self.engine.repository.list_experiments(
            status="PENDING", limit=50
        )
        launched: list[int] = []

        for exp in pending:
            if exp.id in self._dispatched_experiments:
                continue
            planned_start = _ensure_utc(exp.planned_start_time)
            if planned_start <= now_utc:
                try:
                    self._dispatched_experiments.add(exp.id)
                    self.engine.start_experiment_background(exp.id)
                    launched.append(exp.id)
                    logger.info(
                        "ChaosScheduler dispatched due experiment id=%d ('%s').",
                        exp.id,
                        exp.name,
                    )
                except ChaosStateError as exc:
                    logger.debug("Skipping experiment %d dispatch: %s", exp.id, exc)

        return launched
