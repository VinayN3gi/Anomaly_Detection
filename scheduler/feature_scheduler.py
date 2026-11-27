"""Optional Periodic Feature-Processing Scheduler integrated with APScheduler (Phase 5)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import logging
import time
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

import config
from feature_engineering.feature_pipeline import FeaturePipeline

logger = logging.getLogger("aiops.scheduler.features")


class FeatureProcessingScheduler:
    """Periodically aggregates newly closed telemetry windows into WebsiteFeature rows."""

    def __init__(
        self,
        pipeline: FeaturePipeline | None = None,
        apscheduler_instance: AsyncIOScheduler | None = None,
        processing_interval: int | None = None,
        max_retries: int = 2,
    ) -> None:
        self.pipeline = pipeline or FeaturePipeline()
        self._owns_scheduler = apscheduler_instance is None
        self.scheduler = apscheduler_instance or AsyncIOScheduler()
        self.processing_interval = (
            processing_interval or config.FEATURE_PROCESSING_INTERVAL
        )
        self.max_retries = max_retries
        self._job_lock = asyncio.Lock()
        self._is_running = False
        self.last_run_summary: dict[str, Any] | None = None

    def start(self) -> None:
        """Register periodic feature-processing job on the shared APScheduler."""
        if self._is_running:
            return
        self._is_running = True
        self.scheduler.add_job(
            self.run_processing_cycle,
            trigger=IntervalTrigger(seconds=self.processing_interval),
            id="feature_processing_job",
            replace_existing=True,
            max_instances=1,
        )
        if self._owns_scheduler and not self.scheduler.running:
            self.scheduler.start()
        logger.info(
            "FeatureProcessingScheduler started (interval=%ds).",
            self.processing_interval,
        )

    async def stop(self) -> None:
        """Stop periodic feature processing cleanly without touching monitor jobs."""
        self._is_running = False
        try:
            if self.scheduler.get_job("feature_processing_job"):
                self.scheduler.remove_job("feature_processing_job")
        except Exception:
            pass
        if self._owns_scheduler and self.scheduler.running:
            self.scheduler.shutdown(wait=False)
            await asyncio.sleep(0.01)
        logger.info("FeatureProcessingScheduler stopped cleanly.")

    async def run_processing_cycle(self) -> dict[str, Any]:
        """Process closed incremental feature windows with overlap guard and retries."""
        if self._job_lock.locked():
            logger.debug(
                "Skipping feature processing cycle: previous run still active."
            )
            return {"status": "skipped", "reason": "overlap_guard"}

        async with self._job_lock:
            t0 = time.perf_counter()
            now_utc = datetime.now(timezone.utc)
            sites = await self.pipeline.repository.list_active_websites()
            processed = 0
            windows_inserted = 0
            failures = 0

            for site in sites:
                # Look back smoothly from latest closed window (or 2h initial backfill)
                min_dur = min(self.pipeline.feature_config.window_durations)
                last_end = await self.pipeline.repository.get_latest_window_end(
                    site.id,
                    min_dur,
                    self.pipeline.feature_config.feature_version,
                )
                start_from = last_end if last_end else (now_utc - timedelta(hours=2))

                attempt = 0
                while attempt <= self.max_retries:
                    try:
                        res = await self.pipeline.process_website(
                            website_id=site.id,
                            start_time=start_from,
                            end_time=now_utc,
                            reprocess=False,
                            only_closed_windows=True,
                        )
                        processed += 1
                        windows_inserted += res["inserted"]
                        break
                    except Exception as exc:
                        attempt += 1
                        if attempt > self.max_retries:
                            failures += 1
                            logger.error(
                                "Feature processing failed permanently for website %d "
                                "after %d attempts: %s",
                                site.id,
                                attempt,
                                exc,
                            )
                        else:
                            await asyncio.sleep(0.05 * attempt)

            summary = {
                "status": "completed",
                "websites_processed": processed,
                "windows_inserted": windows_inserted,
                "failures": failures,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
            self.last_run_summary = summary
            logger.info("Feature processing cycle summary: %s", summary)
            return summary
