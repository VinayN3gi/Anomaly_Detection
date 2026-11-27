"""Chaos Engineering Execution Engine (Phase 4).

Orchestrates lifecycle transitions for experiments and sequential fault events,
controls the dedicated test website via ChaosTargetClient, prevents overlapping
incompatible faults, guarantees target recovery on completion/cancellation/error,
and records exact UTC ground-truth timestamps.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
from typing import Any

from chaos.target_client import ChaosTargetClient
from chaos_target.fault_state import FaultConfig
from database.chaos_repository import (
    ChaosRepository,
    ChaosStateError,
    validate_chaos_target_url,
)
from database.models import ChaosEvent

logger = logging.getLogger("aiops.chaos.engine")


class ChaosEngine:
    """Asynchronous chaos fault orchestrator and recovery manager."""

    def __init__(
        self,
        repository: ChaosRepository | None = None,
        target_client: ChaosTargetClient | None = None,
    ) -> None:
        self.repository = repository or ChaosRepository()
        self.target_client = target_client or ChaosTargetClient()
        self._target_locks: dict[int, asyncio.Lock] = {}
        self._running_tasks: dict[int, asyncio.Task[dict[str, Any]]] = {}
        self._cancel_flags: dict[int, asyncio.Event] = {}

    def _lock_for_website(self, website_id: int) -> asyncio.Lock:
        if website_id not in self._target_locks:
            self._target_locks[website_id] = asyncio.Lock()
        return self._target_locks[website_id]

    def _build_fault_config(self, event: ChaosEvent) -> FaultConfig:
        """Translate a ChaosEvent model into a target FaultConfig payload."""
        params = dict(event.fault_parameters or {})
        ft = event.fault_type

        if ft == "baseline_normal":
            return FaultConfig(
                latency_mode="none",
                active_fault_id=event.fault_uuid,
                experiment_id=event.experiment_id,
            )

        if ft == "latency":
            mode = params.get("latency_mode", "fixed")
            return FaultConfig(
                latency_mode=mode,
                fixed_latency_ms=float(params.get("fixed_latency_ms", 2000.0)),
                min_latency_ms=float(params.get("min_latency_ms", 1000.0)),
                max_latency_ms=float(params.get("max_latency_ms", 3000.0)),
                active_fault_id=event.fault_uuid,
                experiment_id=event.experiment_id,
            )

        if ft == "performance_degradation":
            planned_dur = max(
                1.0,
                (event.scheduled_end_time - event.scheduled_start_time).total_seconds(),
            )
            return FaultConfig(
                latency_mode="gradual",
                start_latency_ms=float(params.get("start_latency_ms", 150.0)),
                target_latency_ms=float(params.get("target_latency_ms", 3000.0)),
                ramp_duration_seconds=float(
                    params.get("ramp_duration_seconds", planned_dur)
                ),
                active_fault_id=event.fault_uuid,
                experiment_id=event.experiment_id,
            )

        if ft == "http_error":
            return FaultConfig(
                http_error_status=int(params.get("http_error_status", 503)),
                error_rate=float(params.get("error_rate", 1.0)),
                burst_count=int(params.get("burst_count", 0)),
                active_fault_id=event.fault_uuid,
                experiment_id=event.experiment_id,
            )

        if ft == "connection_failure":
            return FaultConfig(
                connection_drop=True,
                active_fault_id=event.fault_uuid,
                experiment_id=event.experiment_id,
            )

        if ft == "ssl_anomaly":
            return FaultConfig(
                latency_mode="none",
                active_fault_id=event.fault_uuid,
                experiment_id=event.experiment_id,
            )

        raise ValueError(f"Unsupported fault type '{ft}'.")

    async def start_fault(self, event: ChaosEvent) -> dict[str, Any]:
        """Inject an individual fault scenario onto the controlled test website."""
        validate_chaos_target_url(event.target_url)
        params = dict(event.fault_parameters or {})
        ft = event.fault_type
        meta_updates: dict[str, Any] = {}

        if ft == "baseline_normal":
            await self.target_client.reset_target()
        elif ft == "connection_failure":
            method = params.get("method", "listener")
            await self.target_client.set_connection_enabled(False, method=method)
        elif ft == "ssl_anomaly":
            cert_meta = await self.target_client.set_ssl_mode(
                mode=params.get("mode", "expired"),
                days_until_expiry=params.get("days_until_expiry"),
                self_signed=bool(params.get("self_signed", False)),
            )
            meta_updates["cert_metadata"] = cert_meta
        else:
            cfg = self._build_fault_config(event)
            await self.target_client.apply_fault(cfg)

        updated = await self.repository.mark_event_running(
            event.id, actual_start_time=datetime.now(timezone.utc)
        )
        logger.info(
            "Started chaos fault id=%d uuid=%s type=%s label=%s target=%s",
            updated.id,
            updated.fault_uuid,
            updated.fault_type,
            updated.ground_truth_label,
            updated.target_url,
        )
        return meta_updates

    async def stop_fault(
        self,
        event: ChaosEvent,
        final_status: str = "COMPLETED",
        error_message: str | None = None,
        metadata_updates: dict[str, Any] | None = None,
    ) -> ChaosEvent:
        """Stop an active fault, restore the test website cleanly, and record end time."""
        try:
            await self.target_client.reset_target()
        except Exception as reset_exc:
            logger.exception(
                "Error resetting chaos target after fault %d: %s", event.id, reset_exc
            )
            if error_message is None:
                error_message = f"Target reset warning: {reset_exc}"

        finished = await self.repository.mark_event_finished(
            event_id=event.id,
            status=final_status,
            actual_end_time=datetime.now(timezone.utc),
            error_message=error_message,
            metadata_updates=metadata_updates,
        )
        logger.info(
            "Stopped chaos fault id=%d uuid=%s status=%s end=%s",
            finished.id,
            finished.fault_uuid,
            finished.status,
            finished.actual_end_time,
        )
        return finished

    async def run_experiment(self, experiment_id: int) -> dict[str, Any]:
        """Execute an experiment's sequential fault events under target isolation lock."""
        exp = await self.repository.get_experiment(experiment_id)
        if exp.status == "CANCELLED":
            raise ChaosStateError(f"Experiment {experiment_id} was cancelled.")
        if exp.status in {"COMPLETED", "FAILED"}:
            raise ChaosStateError(
                f"Experiment {experiment_id} is already in terminal state '{exp.status}'."
            )

        validate_chaos_target_url(exp.target_url)
        lock = self._lock_for_website(exp.website_id)
        if lock.locked():
            raise ChaosStateError(
                f"Another chaos experiment is currently active on target website {exp.website_id}."
            )

        cancel_event = self._cancel_flags.setdefault(experiment_id, asyncio.Event())

        async with lock:
            exp = await self.repository.update_experiment_status(
                experiment_id=experiment_id,
                status="RUNNING",
                actual_start_time=datetime.now(timezone.utc),
            )
            logger.info(
                "Chaos experiment %d ('%s') started on target %s.",
                exp.id,
                exp.name,
                exp.target_url,
            )

            final_exp_status = "COMPLETED"
            exp_error: str | None = None

            try:
                for ev in sorted(exp.events, key=lambda x: x.sequence_order):
                    if cancel_event.is_set():
                        await self.repository.mark_event_finished(
                            ev.id,
                            status="CANCELLED",
                            actual_end_time=datetime.now(timezone.utc),
                        )
                        final_exp_status = "CANCELLED"
                        continue

                    duration_sec = max(
                        0.05,
                        (
                            ev.scheduled_end_time - ev.scheduled_start_time
                        ).total_seconds(),
                    )
                    meta_updates: dict[str, Any] = {}
                    ev_status = "COMPLETED"
                    ev_error: str | None = None

                    try:
                        meta_updates = await self.start_fault(ev)
                        # Wait for fault duration or immediate cancellation wakeup
                        try:
                            await asyncio.wait_for(
                                cancel_event.wait(), timeout=duration_sec
                            )
                            # cancel_event was set before timeout
                            ev_status = "CANCELLED"
                            final_exp_status = "CANCELLED"
                        except asyncio.TimeoutError:
                            # Normal completion of fault window
                            pass
                    except asyncio.CancelledError:
                        ev_status = "CANCELLED"
                        final_exp_status = "CANCELLED"
                        raise
                    except Exception as exc:
                        ev_status = "FAILED"
                        final_exp_status = "FAILED"
                        ev_error = str(exc)
                        exp_error = f"Fault {ev.id} ({ev.fault_type}) failed: {exc}"
                        logger.exception("Fault execution failed for event %d", ev.id)
                    finally:
                        await self.stop_fault(
                            ev,
                            final_status=ev_status,
                            error_message=ev_error,
                            metadata_updates=meta_updates,
                        )

                    if final_exp_status == "FAILED":
                        # Cancel remaining unstarted events cleanly
                        for rem in exp.events:
                            if (
                                rem.sequence_order > ev.sequence_order
                                and rem.status == "PENDING"
                            ):
                                await self.repository.mark_event_finished(
                                    rem.id,
                                    status="CANCELLED",
                                    actual_end_time=datetime.now(timezone.utc),
                                    error_message="Aborted due to prior fault failure.",
                                )
                        break

            except asyncio.CancelledError:
                final_exp_status = "CANCELLED"
                exp_error = "Experiment execution cancelled."
                await self.target_client.reset_target()
            finally:
                try:
                    await self.target_client.reset_target()
                except Exception as exc:
                    logger.warning("Final cleanup reset warning: %s", exc)
                updated_exp = await self.repository.update_experiment_status(
                    experiment_id=experiment_id,
                    status=final_exp_status,
                    actual_end_time=datetime.now(timezone.utc),
                    error_message=exp_error,
                )
                self._running_tasks.pop(experiment_id, None)
                self._cancel_flags.pop(experiment_id, None)

        return updated_exp.to_dict(include_events=True)

    def start_experiment_background(
        self, experiment_id: int
    ) -> asyncio.Task[dict[str, Any]]:
        """Schedule run_experiment on the running asyncio event loop without duplicates."""
        existing = self._running_tasks.get(experiment_id)
        if existing is not None and not existing.done():
            raise ChaosStateError(
                f"Experiment {experiment_id} is already running in background."
            )
        self._cancel_flags[experiment_id] = asyncio.Event()
        task = asyncio.create_task(self.run_experiment(experiment_id))
        self._running_tasks[experiment_id] = task
        return task

    async def cancel_experiment(self, experiment_id: int) -> dict[str, Any]:
        """Cancel a running or pending experiment and restore target immediately."""
        exp = await self.repository.get_experiment(experiment_id)
        if exp.status in {"COMPLETED", "FAILED", "CANCELLED"}:
            return exp.to_dict(include_events=True)

        flag = self._cancel_flags.get(experiment_id)
        if flag is not None:
            flag.set()

        task = self._running_tasks.get(experiment_id)
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(task, timeout=5.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                task.cancel()
        else:
            # Experiment was PENDING and not yet running
            now_utc = datetime.now(timezone.utc)
            for ev in exp.events:
                if ev.status in {"PENDING", "RUNNING"}:
                    await self.repository.mark_event_finished(
                        ev.id, status="CANCELLED", actual_end_time=now_utc
                    )
            await self.repository.update_experiment_status(
                experiment_id=experiment_id,
                status="CANCELLED",
                actual_end_time=now_utc,
            )
            try:
                await self.target_client.reset_target()
            except Exception:
                pass

        refreshed = await self.repository.get_experiment(experiment_id)
        return refreshed.to_dict(include_events=True)

    async def recover_interrupted_experiments(self) -> int:
        """Recover the test service and finalize stale RUNNING experiments after restart."""
        running_exps = await self.repository.list_experiments(
            status="RUNNING", limit=100
        )
        now_utc = datetime.now(timezone.utc)
        recovered = 0

        if running_exps:
            logger.warning(
                "Detected %d interrupted RUNNING chaos experiments on startup; recovering...",
                len(running_exps),
            )
            try:
                await self.target_client.reset_target()
            except Exception as exc:
                logger.warning("Startup target recovery reset warning: %s", exc)

        for exp in running_exps:
            if exp.id in self._running_tasks and not self._running_tasks[exp.id].done():
                continue
            for ev in exp.events:
                if ev.status in {"RUNNING", "PENDING"}:
                    await self.repository.mark_event_finished(
                        ev.id,
                        status="FAILED",
                        actual_end_time=now_utc,
                        error_message="Interrupted by application restart; target recovered.",
                    )
            await self.repository.update_experiment_status(
                experiment_id=exp.id,
                status="FAILED",
                actual_end_time=now_utc,
                error_message="Interrupted by application restart; target recovered.",
            )
            recovered += 1

        return recovered
