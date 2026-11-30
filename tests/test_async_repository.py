"""Unit and integration tests for AsyncMonitoringRepository and historical metrics."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from sqlalchemy.pool import AsyncAdaptedQueuePool

from database.connection import create_async_db_engine
from database.repository import (
    AsyncMonitoringRepository,
    WebsiteAlreadyExistsError,
)
from monitoring.probe_engine import ProbeResult


@pytest.mark.asyncio
async def test_postgresql_async_engine_uses_async_compatible_pool() -> None:
    engine = create_async_db_engine(
        "postgresql+asyncpg://user:password@localhost/test"
    )
    try:
        assert isinstance(engine.sync_engine.pool, AsyncAdaptedQueuePool)
    finally:
        await engine.dispose()


@pytest.fixture
async def async_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Fixture providing an isolated AsyncMonitoringRepository backed by SQLite async."""
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, family=0, type=0: [(2, 1, 6, "", ("93.184.216.34", 80))],
    )
    db_file = tmp_path / "test_async_repo.db"
    engine = create_async_db_engine(db_file)
    repo = AsyncMonitoringRepository(engine=engine)
    await repo.init_tables()
    yield repo
    await engine.dispose()


@pytest.mark.asyncio
class TestAsyncMonitoringRepository:
    """Validate asynchronous website management, probe persistence, and historical queries."""

    async def test_website_creation_and_retrieval(
        self, async_repo: AsyncMonitoringRepository
    ):
        """Verify async website registration and retrieval by ID."""
        site = await async_repo.create_website(
            url="https://async-test.com",
            name="Async Test",
            check_interval=60,
        )
        assert site.id is not None
        assert site.url == "https://async-test.com/"
        assert site.name == "Async Test"
        assert site.check_interval == 60
        assert site.is_active is True

        fetched = await async_repo.get_website_by_id(site.id)
        assert fetched is not None
        assert fetched.id == site.id
        assert fetched.url == "https://async-test.com/"

    async def test_duplicate_registration_rejected(
        self, async_repo: AsyncMonitoringRepository
    ):
        """Verify registering existing URL raises WebsiteAlreadyExistsError."""
        await async_repo.create_website("https://duplicate-async.com")
        with pytest.raises(WebsiteAlreadyExistsError):
            await async_repo.create_website("https://duplicate-async.com")

    async def test_get_all_websites_pagination(
        self, async_repo: AsyncMonitoringRepository
    ):
        """Verify list_all_websites returns paginated results."""
        for i in range(1, 6):
            await async_repo.create_website(f"https://site{i}.com", name=f"Site {i}")

        all_sites = await async_repo.get_all_websites(limit=3, offset=0)
        assert len(all_sites) == 3

        next_sites = await async_repo.get_all_websites(limit=3, offset=3)
        assert len(next_sites) == 2

    async def test_update_and_delete_website_with_cascade(
        self, async_repo: AsyncMonitoringRepository
    ):
        """Verify website update and cascading deletion of associated results."""
        site = await async_repo.create_website("https://update-delete.com")

        updated = await async_repo.update_website(
            site.id, name="Updated Name", is_active=False
        )
        assert updated.name == "Updated Name"
        assert updated.is_active is False

        # Add a probe result
        probe = ProbeResult(
            url=site.url,
            timestamp=datetime.now(timezone.utc).isoformat(),
            is_success=True,
            status="UP",
            http_status=200,
            dns_lookup_ms=10.0,
            tcp_connect_ms=15.0,
            tls_handshake_ms=25.0,
            ttfb_ms=20.0,
            download_ms=5.0,
            total_time_ms=75.0,
            response_size_bytes=500,
            redirect_count=0,
            ssl_valid=True,
            ssl_expiry_date="2027-01-01",
            ssl_expiry_days=300,
            dns_success=True,
            resolved_ip="93.184.216.34",
            error_type=None,
            error_message=None,
        )
        await async_repo.save_monitoring_result(site.id, probe)

        history = await async_repo.get_monitoring_history(site.id)
        assert len(history) == 1

        # Delete website
        await async_repo.delete_website(site.id)

        # Website should no longer exist
        fetched = await async_repo.get_website_by_id(site.id)
        assert fetched is None

        # History should be empty
        history_after = await async_repo.get_monitoring_history(site.id)
        assert len(history_after) == 0

    async def test_save_monitoring_result_with_null_metrics(
        self, async_repo: AsyncMonitoringRepository
    ):
        """Verify probe with unperformed/failed phases safely preserves NULL values."""
        site = await async_repo.create_website("https://null-metrics.com")

        failed_probe = ProbeResult(
            url=site.url,
            timestamp=datetime.now(timezone.utc).isoformat(),
            is_success=False,
            status="DOWN",
            http_status=None,
            dns_lookup_ms=12.5,
            tcp_connect_ms=None,  # Unavailable
            tls_handshake_ms=None,  # Unavailable
            ttfb_ms=None,  # Unavailable
            download_ms=None,  # Unavailable
            total_time_ms=12.5,
            response_size_bytes=0,
            redirect_count=0,
            ssl_valid=None,
            ssl_expiry_date=None,
            ssl_expiry_days=None,
            dns_success=False,
            resolved_ip=None,
            error_type="DNSResolutionError",
            error_message="Host unreachable",
        )

        record = await async_repo.save_monitoring_result(site.id, failed_probe)
        assert record.id is not None
        assert record.is_success is False
        assert record.dns_lookup_ms == 12.5
        assert record.tcp_connect_ms is None
        assert record.tls_handshake_ms is None
        assert record.ttfb_ms is None
        assert record.download_ms is None
        assert record.http_status is None
        assert record.error_type == "DNSResolutionError"

    async def test_duplicate_write_prevention_idempotency(
        self, async_repo: AsyncMonitoringRepository
    ):
        """Verify writing a result with identical (website_id, timestamp) avoids duplication."""
        site = await async_repo.create_website("https://idempotent.com")
        fixed_ts = "2026-03-01T12:00:00+00:00"

        probe1 = {
            "timestamp": fixed_ts,
            "is_success": True,
            "status": "UP",
            "http_status": 200,
            "total_time_ms": 50.0,
        }
        res1 = await async_repo.save_monitoring_result(site.id, probe1)

        # Retry with identical timestamp
        res2 = await async_repo.save_monitoring_result(site.id, probe1)

        assert res1.id == res2.id
        history = await async_repo.get_monitoring_history(site.id)
        assert len(history) == 1

    async def test_time_range_query(self, async_repo: AsyncMonitoringRepository):
        """Verify time-range filtering returns records within boundaries."""
        site = await async_repo.create_website("https://time-range.com")
        base = datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc)

        for i in range(5):
            ts = (base + timedelta(minutes=i * 10)).isoformat()
            await async_repo.save_monitoring_result(
                site.id,
                {
                    "timestamp": ts,
                    "is_success": True,
                    "status": "UP",
                    "http_status": 200,
                    "total_time_ms": 40.0 + i,
                },
            )

        start = datetime(2026, 3, 1, 10, 15, 0, tzinfo=timezone.utc)
        end = datetime(2026, 3, 1, 10, 35, 0, tzinfo=timezone.utc)

        range_results = await async_repo.get_results_by_time_range(site.id, start, end)
        assert len(range_results) == 2  # 10:20 and 10:30

    async def test_failed_probes_query(self, async_repo: AsyncMonitoringRepository):
        """Verify get_failed_probes returns only unsuccessful probe attempts."""
        site = await async_repo.create_website("https://failures.com")

        # Success probe
        await async_repo.save_monitoring_result(
            site.id,
            {
                "timestamp": "2026-03-01T10:00:00+00:00",
                "is_success": True,
                "status": "UP",
                "http_status": 200,
                "total_time_ms": 30.0,
            },
        )
        # 500 error probe
        await async_repo.save_monitoring_result(
            site.id,
            {
                "timestamp": "2026-03-01T10:05:00+00:00",
                "is_success": False,
                "status": "DOWN",
                "http_status": 500,
                "error_type": "HttpServerError",
                "total_time_ms": 120.0,
            },
        )

        failures = await async_repo.get_failed_probes(site.id)
        assert len(failures) == 1
        assert failures[0].http_status == 500

    async def test_percentiles_and_statistics_calculation(
        self, async_repo: AsyncMonitoringRepository
    ):
        """Verify P50, P95, and P99 calculations exclude NULL and compute accurately."""
        site = await async_repo.create_website("https://percentiles.com")

        # Insert 10 records with known latencies: 10, 20, 30, 40, 50, 60, 70, 80, 90, 100
        # and 2 records with NULL latency (should be excluded)
        for i in range(1, 11):
            await async_repo.save_monitoring_result(
                site.id,
                {
                    "timestamp": f"2026-03-01T11:{i:02d}:00+00:00",
                    "is_success": True,
                    "status": "UP",
                    "http_status": 200,
                    "total_time_ms": float(i * 10),
                    "ttfb_ms": float(i * 5),
                },
            )

        # Null latency record (DNS timeout)
        await async_repo.save_monitoring_result(
            site.id,
            {
                "timestamp": "2026-03-01T11:15:00+00:00",
                "is_success": False,
                "status": "DOWN",
                "http_status": None,
                "total_time_ms": None,
                "dns_success": False,
            },
        )

        stats = await async_repo.get_website_statistics(site.id)
        assert stats["total_probes"] == 11
        assert stats["successful_probes"] == 10
        assert stats["failed_probes"] == 1
        assert stats["dns_failures"] == 1
        assert stats["availability_percentage"] == round((10 / 11) * 100.0, 2)

        # Percentiles of [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]:
        # P50 (median) = 55.0
        # P95 = 95.5
        # P99 = 99.1
        assert stats["p50_latency_ms"] is not None
        assert abs(stats["p50_latency_ms"] - 55.0) < 1.0
        assert stats["p95_latency_ms"] is not None
        assert stats["p95_latency_ms"] > 90.0
        assert stats["p99_latency_ms"] is not None
        assert stats["p99_latency_ms"] > 95.0

    async def test_http_status_and_ssl_history(
        self, async_repo: AsyncMonitoringRepository
    ):
        """Verify HTTP status distribution and SSL expiration history."""
        site = await async_repo.create_website("https://history-stats.com")

        await async_repo.save_monitoring_result(
            site.id,
            {
                "timestamp": "2026-03-01T12:00:00+00:00",
                "http_status": 200,
                "ssl_expiry_days": 180,
            },
        )
        await async_repo.save_monitoring_result(
            site.id,
            {
                "timestamp": "2026-03-01T12:05:00+00:00",
                "http_status": 200,
                "ssl_expiry_days": 180,
            },
        )
        await async_repo.save_monitoring_result(
            site.id,
            {
                "timestamp": "2026-03-01T12:10:00+00:00",
                "http_status": 503,
                "ssl_expiry_days": None,
            },
        )

        dist = await async_repo.get_http_status_distribution(site.id)
        assert dist[200] == 2
        assert dist[503] == 1

        ssl_hist = await async_repo.get_ssl_expiry_history(site.id)
        assert len(ssl_hist) == 2
        assert ssl_hist[0]["ssl_expiry_days"] == 180
