"""Deployment-path tests for the SQLAlchemy website and monitoring pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from database.repository import MonitoringRepository
from monitoring.probe_engine import ProbeResult
from scheduler.monitor_scheduler import MonitoringScheduler
from services.website_service import WebsiteService


def _successful_probe(url: str) -> ProbeResult:
    return ProbeResult(
        url=url,
        timestamp=datetime.now(timezone.utc).isoformat(),
        is_success=True,
        status="UP",
        http_status=200,
        dns_lookup_ms=2.0,
        tcp_connect_ms=3.0,
        tls_handshake_ms=4.0,
        ttfb_ms=5.0,
        download_ms=1.0,
        total_time_ms=15.0,
        response_size_bytes=128,
        redirect_count=0,
        ssl_valid=True,
        ssl_expiry_date=None,
        ssl_expiry_days=30,
        dns_success=True,
        resolved_ip="93.184.216.34",
        error_type=None,
        error_message=None,
    )


@pytest.mark.asyncio
async def test_postgresql_backend_shares_website_and_scheduler_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, family=0, type=0: [(2, 1, 6, "", ("93.184.216.34", 80))],
    )
    monkeypatch.setattr("config.DATABASE_URL", "postgresql://test:test@localhost/test")
    database = MonitoringRepository(tmp_path / "pipeline.sqlite3")
    service = WebsiteService(repository=database)
    scheduler = MonitoringScheduler(repository=database)

    async def probe(url: str) -> ProbeResult:
        return _successful_probe(url)

    try:
        website = await service.register_website(
            "https://example.com", perform_initial_check=False
        )
        website_id = website["id"]

        with patch(
            "scheduler.monitor_scheduler.check_website_async",
            new_callable=AsyncMock,
            side_effect=probe,
        ):
            assert await scheduler.run_due_checks() == [website_id]
            assert await scheduler.run_due_checks() == []

        metrics = service.get_metrics_history(website_id)
        assert len(metrics) == 1
        assert metrics[0]["ttfb_ms"] == 5.0
        assert service.get_aggregate_stats(website_id)["total_checks"] == 1
        assert service.get_website(website_id)["latest_check"]["http_status"] == 200
    finally:
        database.engine.dispose()
