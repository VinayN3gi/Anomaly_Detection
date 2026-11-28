"""Integration Tests for ChaosEngine, Fault Scheduler, Ground-Truth Labels & Monitoring."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import ssl
import threading
import socket

from alembic import command
from alembic.config import Config as AlembicConfig
from apscheduler.schedulers.asyncio import AsyncIOScheduler
import httpx
import pytest
from sqlalchemy import create_engine, inspect

from chaos.engine import ChaosEngine
from chaos.scenarios import build_predefined_scenario
from chaos.scheduler import ChaosScheduler
from chaos.target_client import ChaosTargetClient
from chaos_target.app import create_target_apps
from chaos_target.cert_manager import TestCertificateManager
from chaos_target.fault_state import ChaosTargetState
import config
from database.chaos_repository import (
    ChaosRepository,
    ChaosStateError,
    validate_chaos_target_url,
)
from database.repository import AsyncMonitoringRepository
from monitoring.http_checker import check_http
from monitoring.security import SecurityValidationError
from monitoring.ssl_checker import check_ssl


@pytest.fixture
async def chaos_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provision isolated SQLite async DB, ASGI target website, and ChaosEngine."""
    db_file = tmp_path / "chaos_integration.db"
    monkeypatch.setattr(config, "CHAOS_ALLOWED_HOSTS", ("chaos-target",))
    monkeypatch.setattr(
        "monitoring.security.resolve_and_validate_hostname",
        lambda host: ["10.99.0.10"] if host == "chaos-target" else ["93.184.216.34"],
    )

    state = ChaosTargetState()
    certs = TestCertificateManager(cert_dir=tmp_path / "certs")
    certs.issue_certificate(mode="valid")
    t_app, c_app, _, _ = create_target_apps(state=state, cert_manager=certs)

    target_client = ChaosTargetClient(
        control_url="http://chaos-target:8081",
        transport=httpx.ASGITransport(app=c_app),
    )
    mon_repo = AsyncMonitoringRepository(db_url_or_path=db_file)
    await mon_repo.init_tables()
    chaos_repo = ChaosRepository(engine=mon_repo.engine)

    site = await mon_repo.create_website(
        url="http://chaos-target:8080/",
        name="Controlled Chaos Website",
        check_interval=60,
    )
    engine = ChaosEngine(repository=chaos_repo, target_client=target_client)

    yield {
        "db_file": db_file,
        "site": site,
        "mon_repo": mon_repo,
        "chaos_repo": chaos_repo,
        "engine": engine,
        "target_app": t_app,
        "control_app": c_app,
        "state": state,
        "certs": certs,
    }

    await mon_repo.engine.dispose()


def test_rejects_public_and_non_allowlisted_targets() -> None:
    """Verify SSRF safety: chaos faults cannot target public or non-allowlisted hosts."""
    with pytest.raises(SecurityValidationError):
        validate_chaos_target_url("https://example.com/")
    with pytest.raises(SecurityValidationError):
        validate_chaos_target_url("http://127.0.0.1:8080/")


def test_alembic_phase4_migration_creates_and_drops_chaos_tables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Alembic upgrades to 002_phase4_chaos and downgrades cleanly."""
    db_file = tmp_path / "alembic_phase4.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")

    cfg = AlembicConfig("alembic.ini")
    command.upgrade(cfg, "head")

    engine = create_engine(f"sqlite:///{db_file}")
    tables = set(inspect(engine).get_table_names())
    assert {
        "websites",
        "monitoring_results",
        "chaos_experiments",
        "chaos_events",
    } <= tables

    command.downgrade(cfg, "001_phase3_timescale")
    tables_after = set(inspect(engine).get_table_names())
    assert {"websites", "monitoring_results"} <= tables_after
    assert "chaos_experiments" not in tables_after
    assert "chaos_events" not in tables_after
    engine.dispose()


@pytest.mark.asyncio
class TestChaosEngineAndLabeling:
    """End-to-end validation of fault injection, recovery, scheduling, and ML labels."""

    async def test_monitoring_engine_observes_injected_faults_and_recovery(
        self, chaos_env
    ) -> None:
        """Verify Phase 2 check_http observes real latency, HTTP 503, and recovery."""
        engine: ChaosEngine = chaos_env["engine"]
        chaos_repo: ChaosRepository = chaos_env["chaos_repo"]
        mon_repo: AsyncMonitoringRepository = chaos_env["mon_repo"]
        site = chaos_env["site"]
        target_app = chaos_env["target_app"]

        # Create multi-step scenario: baseline -> latency -> HTTP 503 -> recovery
        exp = await chaos_repo.create_experiment(
            name="Fault Observability Integration",
            website_id=site.id,
            scenario_name="mixed_short",
            fault_specs=[
                {
                    "fault_type": "baseline_normal",
                    "duration_seconds": 0.4,
                    "ground_truth_label": "NORMAL",
                    "severity": "NONE",
                },
                {
                    "fault_type": "latency",
                    "duration_seconds": 0.5,
                    "ground_truth_label": "HIGH_LATENCY",
                    "severity": "HIGH",
                    "fault_parameters": {
                        "latency_mode": "fixed",
                        "fixed_latency_ms": 180.0,
                    },
                },
                {
                    "fault_type": "http_error",
                    "duration_seconds": 0.4,
                    "ground_truth_label": "HTTP_ERROR",
                    "severity": "CRITICAL",
                    "fault_parameters": {"http_error_status": 503, "error_rate": 1.0},
                },
            ],
        )

        # Start experiment asynchronously and execute REAL check_http probes at each phase
        task = engine.start_experiment_background(exp.id)

        recorded_timestamps: dict[str, datetime] = {}
        target_transport = httpx.ASGITransport(app=target_app)

        # Poll until each phase enters RUNNING, capture real probe telemetry, store in DB
        seen_phases: set[str] = set()
        deadline = datetime.now(timezone.utc) + timedelta(seconds=10)
        while len(seen_phases) < 3 and datetime.now(timezone.utc) < deadline:
            events = await chaos_repo.list_events(experiment_id=exp.id)
            for ev in events:
                if ev.status == "RUNNING" and ev.fault_type not in seen_phases:
                    seen_phases.add(ev.fault_type)
                    probe_ts = datetime.now(timezone.utc)
                    recorded_timestamps[ev.fault_type] = probe_ts
                    async with httpx.AsyncClient(
                        transport=target_transport, base_url="http://chaos-target:8080"
                    ) as client:
                        http_res = await check_http(
                            "http://chaos-target:8080/", client=client
                        )
                    await mon_repo.save_monitoring_result(
                        site.id,
                        {
                            "timestamp": probe_ts,
                            "http_status": http_res.status_code,
                            "ttfb_ms": http_res.ttfb_ms,
                            "total_time_ms": http_res.total_time_ms,
                            "is_success": http_res.is_success,
                            "is_up": (http_res.status_code or 500) < 500,
                            "error_type": http_res.error_type,
                            "error_message": http_res.error_message,
                        },
                    )
            await asyncio.sleep(0.05)

        summary = await task
        assert summary["status"] == "COMPLETED"
        assert seen_phases == {"baseline_normal", "latency", "http_error"}

        # Recovery probe AFTER completion must return fast HTTP 200
        recovery_ts = datetime.now(timezone.utc)
        async with httpx.AsyncClient(
            transport=target_transport, base_url="http://chaos-target:8080"
        ) as client:
            rec_res = await check_http("http://chaos-target:8080/", client=client)
        assert rec_res.status_code == 200
        assert rec_res.is_success is True
        assert (rec_res.total_time_ms or 0.0) < 100.0
        await mon_repo.save_monitoring_result(
            site.id,
            {
                "timestamp": recovery_ts,
                "http_status": rec_res.status_code,
                "ttfb_ms": rec_res.ttfb_ms,
                "total_time_ms": rec_res.total_time_ms,
                "is_success": True,
                "is_up": True,
            },
        )

        # Verify ground-truth classification & labeled join dataset
        c_base = await chaos_repo.classify_probe_timestamp(
            site.id, recorded_timestamps["baseline_normal"]
        )
        c_lat = await chaos_repo.classify_probe_timestamp(
            site.id, recorded_timestamps["latency"]
        )
        c_err = await chaos_repo.classify_probe_timestamp(
            site.id, recorded_timestamps["http_error"]
        )
        c_rec = await chaos_repo.classify_probe_timestamp(site.id, recovery_ts)

        assert c_base["is_anomalous"] is False
        assert c_base["ground_truth_label"] == "NORMAL"
        assert c_lat["is_anomalous"] is True
        assert c_lat["ground_truth_label"] == "HIGH_LATENCY"
        assert c_err["is_anomalous"] is True
        assert c_err["ground_truth_label"] == "HTTP_ERROR"
        assert c_rec["is_anomalous"] is False
        assert c_rec["ground_truth_label"] == "NORMAL"

        joined = await chaos_repo.get_labeled_monitoring_results(site.id)
        assert len(joined) == 4
        by_label = {row["ground_truth_label"]: row for row in joined}
        assert by_label["HIGH_LATENCY"]["total_time_ms"] >= 170.0
        assert by_label["HTTP_ERROR"]["http_status"] == 503
        assert by_label["HTTP_ERROR"]["is_success"] is False
        assert by_label["NORMAL"]["http_status"] == 200

    async def test_prevent_overlapping_incompatible_faults(self, chaos_env) -> None:
        engine: ChaosEngine = chaos_env["engine"]
        chaos_repo: ChaosRepository = chaos_env["chaos_repo"]
        site = chaos_env["site"]

        exp1 = await chaos_repo.create_experiment(
            name="Exp 1",
            website_id=site.id,
            fault_specs=[{"fault_type": "latency", "duration_seconds": 2.0}],
        )
        exp2 = await chaos_repo.create_experiment(
            name="Exp 2",
            website_id=site.id,
            fault_specs=[{"fault_type": "http_error", "duration_seconds": 1.0}],
        )

        task1 = engine.start_experiment_background(exp1.id)
        await asyncio.sleep(0.1)
        with pytest.raises(ChaosStateError, match="currently active"):
            await engine.run_experiment(exp2.id)
        await engine.cancel_experiment(exp1.id)
        await asyncio.gather(task1, return_exceptions=True)

    async def test_cancellation_recovers_target_and_preserves_history(
        self, chaos_env
    ) -> None:
        engine: ChaosEngine = chaos_env["engine"]
        chaos_repo: ChaosRepository = chaos_env["chaos_repo"]
        site = chaos_env["site"]
        state: ChaosTargetState = chaos_env["state"]

        exp = await chaos_repo.create_experiment(
            name="Cancel Test",
            website_id=site.id,
            fault_specs=[
                {
                    "fault_type": "http_error",
                    "duration_seconds": 0.2,
                    "fault_parameters": {"http_error_status": 500, "error_rate": 1.0},
                },
                {
                    "fault_type": "latency",
                    "duration_seconds": 5.0,
                    "fault_parameters": {"fixed_latency_ms": 500.0},
                },
            ],
        )

        task = engine.start_experiment_background(exp.id)
        await asyncio.sleep(0.35)
        cancelled = await engine.cancel_experiment(exp.id)
        await asyncio.gather(task, return_exceptions=True)

        assert cancelled["status"] == "CANCELLED"
        ev0, ev1 = cancelled["events"]
        assert ev0["status"] == "COMPLETED"
        assert ev1["status"] == "CANCELLED"
        # Target must be fully reset to clean baseline
        assert state.config.latency_mode == "none"
        assert state.config.http_error_status is None

    async def test_recover_interrupted_experiments_after_restart(
        self, chaos_env
    ) -> None:
        engine: ChaosEngine = chaos_env["engine"]
        chaos_repo: ChaosRepository = chaos_env["chaos_repo"]
        site = chaos_env["site"]
        state: ChaosTargetState = chaos_env["state"]

        # Simulate crash leaving experiment & event in RUNNING state with fault active
        state.config.http_error_status = 503
        exp = await chaos_repo.create_experiment(
            name="Crashed Experiment",
            website_id=site.id,
            fault_specs=[{"fault_type": "http_error", "duration_seconds": 60.0}],
        )
        await chaos_repo.update_experiment_status(
            exp.id, status="RUNNING", actual_start_time=datetime.now(timezone.utc)
        )
        await chaos_repo.mark_event_running(exp.events[0].id)

        recovered_count = await engine.recover_interrupted_experiments()
        assert recovered_count == 1
        assert state.config.http_error_status is None

        refreshed = await chaos_repo.get_experiment(exp.id)
        assert refreshed.status == "FAILED"
        assert "restart" in (refreshed.error_message or "").lower()
        assert refreshed.events[0].status == "FAILED"
        assert refreshed.events[0].actual_end_time is not None

    async def test_scheduler_dispatches_scheduled_experiment_without_duplication(
        self, chaos_env
    ) -> None:
        engine: ChaosEngine = chaos_env["engine"]
        chaos_repo: ChaosRepository = chaos_env["chaos_repo"]
        site = chaos_env["site"]

        ap = AsyncIOScheduler()
        scheduler = ChaosScheduler(
            engine=engine, apscheduler_instance=ap, poll_interval=5.0
        )
        await scheduler.startup()

        future_exp = await chaos_repo.create_experiment(
            name="Future Experiment",
            website_id=site.id,
            planned_start_time=datetime.now(timezone.utc) + timedelta(minutes=10),
            fault_specs=[{"fault_type": "baseline_normal", "duration_seconds": 1.0}],
        )
        due_exp = await chaos_repo.create_experiment(
            name="Due Experiment",
            website_id=site.id,
            planned_start_time=datetime.now(timezone.utc) - timedelta(seconds=1),
            fault_specs=[{"fault_type": "baseline_normal", "duration_seconds": 0.2}],
        )

        dispatched_1 = await scheduler.run_due_experiments()
        assert dispatched_1 == [due_exp.id]
        assert future_exp.id not in dispatched_1

        # Second poll must NOT duplicate dispatch
        dispatched_2 = await scheduler.run_due_experiments()
        assert dispatched_2 == []

        # Wait deterministically for background task to complete without timing flakiness
        done_exp = None
        for _ in range(40):
            await asyncio.sleep(0.05)
            done_exp = await chaos_repo.get_experiment(due_exp.id)
            if done_exp.status == "COMPLETED":
                break
        assert done_exp is not None
        assert done_exp.status == "COMPLETED"
        await scheduler.shutdown()

    async def test_predefined_scenarios_builder_and_ssl_probe_detection(
        self, tmp_path: Path
    ) -> None:
        # 1. Verify all 7 predefined scenarios construct cleanly
        for name in (
            "normal_baseline",
            "latency_spike",
            "http_error_burst",
            "gradual_degradation",
            "connection_outage",
            "ssl_expiration",
            "mixed_faults",
        ):
            cfg = build_predefined_scenario(name)
            assert cfg["scenario_name"] == name
            assert len(cfg["faults"]) >= 1

        # 2. Verify Phase 2 check_ssl detects expired self-signed test cert on loopback TLS socket
        certs = TestCertificateManager(cert_dir=tmp_path / "ssl_certs")
        certs.issue_certificate(mode="expired")

        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(
            certfile=str(certs.leaf_cert_path), keyfile=str(certs.leaf_key_path)
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]

        def accept_once() -> None:
            conn, _ = sock.accept()
            try:
                with srv_ctx.wrap_socket(conn, server_side=True):
                    pass
            except Exception:
                pass
            finally:
                conn.close()

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()
        try:
            ssl_res = await check_ssl(
                hostname="chaos-target", ip_address="127.0.0.1", port=port, timeout=2.0
            )
            assert ssl_res.is_valid is False
            assert ssl_res.error_type in (
                "SSLCertVerificationError",
                "SSLCertificateExpiredError",
                "TLSError",
            )
        finally:
            thread.join(timeout=1.0)
            sock.close()
