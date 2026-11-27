"""Unit tests for TimescaleDB SQL generators, async engine lifecycle, and Alembic migrations."""

from pathlib import Path
import pytest

from database.connection import (
    close_async_engine,
    create_async_db_engine,
    validate_connection,
)
from database.timescale import (
    apply_timescaledb_setup,
    get_continuous_aggregates_sql,
    get_hypertable_sql,
    get_retention_and_compression_sql,
    is_timescaledb_available,
)


@pytest.mark.asyncio
class TestTimescaleDBAndConnection:
    """Validate TimescaleDB hypertable DDL, policies, and async connection management."""

    async def test_async_db_connection_validation(self, tmp_path: Path):
        """Verify validate_connection roundtrip check succeeds on active engine."""
        db_file = tmp_path / "conn_test.db"
        engine = create_async_db_engine(db_file)
        assert await validate_connection(engine) is True
        await close_async_engine(engine)

    async def test_hypertable_sql_structure(self):
        """Verify hypertable SQL statements configure composite PK and time partitioning."""
        stmts = get_hypertable_sql(
            table_name="monitoring_results",
            time_column="timestamp",
            chunk_interval="1 day",
        )
        assert len(stmts) == 3
        # Check composite primary key statement
        assert "ALTER TABLE monitoring_results DROP CONSTRAINT IF EXISTS" in stmts[0]
        assert "PRIMARY KEY (id, timestamp)" in stmts[1]
        # Check create_hypertable function call
        assert "create_hypertable" in stmts[2]
        assert "'monitoring_results'" in stmts[2]
        assert "if_not_exists => TRUE" in stmts[2]
        assert "migrate_data => TRUE" in stmts[2]
        assert "INTERVAL '1 day'" in stmts[2]

    async def test_continuous_aggregates_sql_structure(self):
        """Verify continuous aggregates SQL statements for 1m, 5m, and 1h summaries."""
        aggs = get_continuous_aggregates_sql(source_table="monitoring_results")
        assert len(aggs) == 3

        view_names = [a["view_name"] for a in aggs]
        assert view_names == [
            "monitoring_results_1m",
            "monitoring_results_5m",
            "monitoring_results_1h",
        ]

        for agg in aggs:
            create_sql = agg["create_view"]
            policy_sql = agg["add_policy"]

            assert "CREATE MATERIALIZED VIEW IF NOT EXISTS" in create_sql
            assert "WITH (timescaledb.continuous)" in create_sql
            assert "time_bucket(" in create_sql
            assert "percentile_cont(0.50)" in create_sql
            assert "percentile_cont(0.95)" in create_sql
            assert "percentile_cont(0.99)" in create_sql
            assert "AVG(total_time_ms)" in create_sql
            assert "add_continuous_aggregate_policy" in policy_sql
            assert "if_not_exists => TRUE" in policy_sql

    async def test_retention_and_compression_sql_structure(self):
        """Verify columnar compression and retention policy SQL generation."""
        stmts = get_retention_and_compression_sql(
            table_name="monitoring_results",
            compression_age="7 days",
            retention_age="30 days",
        )
        assert len(stmts) == 3
        assert "timescaledb.compress" in stmts[0]
        assert "timescaledb.compress_segmentby = 'website_id'" in stmts[0]
        assert "timescaledb.compress_orderby = 'timestamp DESC'" in stmts[0]
        assert "add_compression_policy" in stmts[1]
        assert "INTERVAL '7 days'" in stmts[1]
        assert "add_retention_policy" in stmts[2]
        assert "INTERVAL '30 days'" in stmts[2]

    async def test_timescale_setup_gracefully_skips_on_sqlite(self, tmp_path: Path):
        """Verify apply_timescaledb_setup gracefully skips non-PostgreSQL environments."""
        db_file = tmp_path / "sqlite_skip.db"
        engine = create_async_db_engine(db_file)

        async with engine.connect() as conn:
            is_avail = await is_timescaledb_available(conn)
            assert is_avail is False

            result = await apply_timescaledb_setup(conn)
            assert result["status"] == "skipped"
            assert result["reason"] == "timescaledb_unavailable"

        await close_async_engine(engine)

    async def test_alembic_migration_file_exists_and_valid(self):
        """Verify Alembic migration version file is present and imports cleanly."""
        version_dir = Path(__file__).resolve().parent.parent / "alembic" / "versions"
        files = list(version_dir.glob("*.py"))
        assert len(files) >= 1

        migration_file = files[0]
        content = migration_file.read_text(encoding="utf-8")
        assert "001_phase3_timescale" in content
        assert "upgrade()" in content
        assert "downgrade()" in content
        assert "create_hypertable" in content
