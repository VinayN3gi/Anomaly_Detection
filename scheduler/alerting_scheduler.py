"""Periodic Alert Processing, Recovery & Notification Retry Scheduler (Phase 8)."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

import config
from alerting.alert_service import AlertProcessingPipeline

logger = logging.getLogger("aiops.scheduler.alerting")


class AlertingScheduler:
    """Periodically processes Phase 6 detections, checks recovery, and retries notifications."""

    def __init__(
        self,
        pipeline: AlertProcessingPipeline | None = None,
        apscheduler_instance: AsyncIOScheduler | None = None,
        processing_interval: int | None = None,
        window_duration: int = 60,
    ) -> None:
        self.pipeline = pipeline or AlertProcessingPipeline()
        self._owns_scheduler = apscheduler_instance is None
        self.scheduler = apscheduler_instance or AsyncIOScheduler()
        self.processing_interval = processing_interval or config.ALERTING_INTERVAL
        self.window_duration = window_duration
        self._job_lock = asyncio.Lock()
        self._is_running = False
        self.last_run_summary: dict[str, Any] | None = None

    def start(self) -> None:
        """Register periodic alert-processing job on the shared APScheduler."""
        if self._is_running:
            return
        self._is_running = True
        self.scheduler.add_job(
            self.run_alerting_cycle,
            trigger=IntervalTrigger(seconds=self.processing_interval),
            id="alerting_processing_job",
            replace_existing=True,
            max_instances=1,
        )
        if self._owns_scheduler and not self.scheduler.running:
            self.scheduler.start()
        logger.info(
            "AlertingScheduler started (interval=%ds).",
            self.processing_interval,
        )

    async def stop(self) -> None:
        """Stop periodic alert processing cleanly without touching monitor jobs."""
        self._is_running = False
        try:
            if self.scheduler.get_job("alerting_processing_job"):
                self.scheduler.remove_job("alerting_processing_job")
        except Exception:
            pass
        if self._owns_scheduler and self.scheduler.running:
            self.scheduler.shutdown(wait=False)
            await asyncio.sleep(0.01)
        logger.info("AlertingScheduler stopped cleanly.")

    async def run_alerting_cycle(self) -> dict[str, Any]:
        """Run alert evaluation, recovery monitoring, and pending notification retries."""
        if self._job_lock.locked():
            logger.debug("Skipping alerting cycle: previous run still active.")
            return {"status": "skipped", "reason": "overlap_guard"}

        async with self._job_lock:
            t0 = time.perf_counter()
            try:
                proc_res = await self.pipeline.process_detections(
                    window_duration=self.window_duration
                )
            except Exception as exc:
                logger.exception("Alert processing cycle failed: %s", exc)
                proc_res = {"status": "error", "error": str(exc)}

            try:
                retry_res = (
                    await self.pipeline.notification_service.retry_pending_notifications()
                )
            except Exception as exc:
                logger.exception("Notification retry cycle failed: %s", exc)
                retry_res = {"retried": 0, "sent": 0, "failed": 0, "skipped": 0}

            summary = {
                "status": "completed",
                "processing": proc_res,
                "retries": retry_res,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
            self.last_run_summary = summary
            logger.info("Alerting cycle summary: %s", summary)
            return summary
