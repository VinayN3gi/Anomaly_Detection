"""Periodic Anomaly Detection Scheduler integrated with APScheduler (Phase 6)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import logging
import time
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

import config
from anomaly_detection.detection_engine import AnomalyDetectionEngine

logger = logging.getLogger("aiops.scheduler.anomalies")


class AnomalyDetectionScheduler:
    """Periodically runs Phase 6 anomaly detection over newly completed Phase 5 windows."""

    def __init__(
        self,
        engine: AnomalyDetectionEngine | None = None,
        apscheduler_instance: AsyncIOScheduler | None = None,
        detection_interval: int | None = None,
        window_duration: int = 60,
        max_retries: int = 2,
    ) -> None:
        self.engine = engine or AnomalyDetectionEngine()
        self._owns_scheduler = apscheduler_instance is None
        self.scheduler = apscheduler_instance or AsyncIOScheduler()
        self.detection_interval = (
            detection_interval or config.ANOMALY_DETECTION_INTERVAL
        )
        self.window_duration = window_duration
        self.max_retries = max_retries
        self._job_lock = asyncio.Lock()
        self._is_running = False
        self.last_run_summary: dict[str, Any] | None = None

    def start(self) -> None:
        """Register periodic anomaly detection job on the shared APScheduler."""
        if self._is_running:
            return
        self._is_running = True
        self.scheduler.add_job(
            self.run_detection_cycle,
            trigger=IntervalTrigger(seconds=self.detection_interval),
            id="anomaly_detection_job",
            replace_existing=True,
            max_instances=1,
        )
        if self._owns_scheduler and not self.scheduler.running:
            self.scheduler.start()
        logger.info(
            "AnomalyDetectionScheduler started (interval=%ds).",
            self.detection_interval,
        )

    async def stop(self) -> None:
        """Stop periodic anomaly detection cleanly without affecting monitor jobs."""
        self._is_running = False
        try:
            if self.scheduler.get_job("anomaly_detection_job"):
                self.scheduler.remove_job("anomaly_detection_job")
        except Exception:
            pass
        if self._owns_scheduler and self.scheduler.running:
            self.scheduler.shutdown(wait=False)
            await asyncio.sleep(0.01)
        logger.info("AnomalyDetectionScheduler stopped cleanly.")

    async def run_detection_cycle(self) -> dict[str, Any]:
        """Evaluate newly completed Phase 5 feature windows with overlap guard and retries."""
        if self._job_lock.locked():
            logger.debug("Skipping anomaly detection cycle: previous run active.")
            return {"status": "skipped", "reason": "overlap_guard"}

        async with self._job_lock:
            t0 = time.perf_counter()
            now_utc = datetime.now(timezone.utc)
            # Only evaluate closed feature windows (window_end <= now_utc)
            sites = await self.engine.repository.list_active_websites()
            websites_evaluated = 0
            anomalies_flagged = 0
            records_saved = 0
            failures = 0

            strat = self.engine.config.combination_strategy.lower()
            method_key = (
                "combined_individual" if strat == "individual" else f"ensemble_{strat}"
            )
            for site in sites:
                last_start = (
                    await self.engine.repository.get_latest_detected_window_start(
                        website_id=site.id,
                        window_duration=self.window_duration,
                        detection_method=method_key,
                    )
                )
                start_from = (
                    last_start + timedelta(seconds=1)
                    if last_start is not None
                    else None
                )

                attempt = 0
                while attempt <= self.max_retries:
                    try:
                        res = await self.engine.detect_website(
                            website_id=site.id,
                            window_duration=self.window_duration,
                            start_time=start_from,
                            end_time=now_utc,
                            persist=True,
                        )
                        websites_evaluated += 1
                        anomalies_flagged += res["anomalies_flagged"]
                        records_saved += res["records_saved"]
                        break
                    except Exception as exc:
                        attempt += 1
                        if attempt > self.max_retries:
                            failures += 1
                            logger.error(
                                "Anomaly detection failed permanently for website %d "
                                "after %d attempts: %s",
                                site.id,
                                attempt,
                                exc,
                            )
                        else:
                            await asyncio.sleep(0.05 * attempt)

            summary = {
                "status": "completed",
                "websites_evaluated": websites_evaluated,
                "anomalies_flagged": anomalies_flagged,
                "records_saved": records_saved,
                "failures": failures,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
            self.last_run_summary = summary
            logger.info("Anomaly detection cycle summary: %s", summary)
            return summary
