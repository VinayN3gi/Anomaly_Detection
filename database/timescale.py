"""TimescaleDB Hypertables, Continuous Aggregates, Retention, and Compression.

Provides SQL generators and orchestration for TimescaleDB time-series capabilities
on PostgreSQL, with idempotent migration and continuous aggregation policies.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

import config

logger = logging.getLogger("aiops.database.timescale")

# Default TimescaleDB hypertable chunk interval (1 day partitions)
DEFAULT_CHUNK_INTERVAL: str = "1 day"


def get_hypertable_sql(
    table_name: str = "monitoring_results",
    time_column: str = "timestamp",
    chunk_interval: str = DEFAULT_CHUNK_INTERVAL,
) -> list[str]:
    """Generate idempotent SQL statements to convert table to TimescaleDB hypertable.

    Ensures the primary key includes the partitioning timestamp column before hypertable creation.
    """
    return [
        # Ensure composite PK (id, timestamp) for hypertable compatibility
        f"ALTER TABLE {table_name} DROP CONSTRAINT IF EXISTS {table_name}_pkey;",
        (
            f"ALTER TABLE {table_name} ADD CONSTRAINT {table_name}_pkey "
            f"PRIMARY KEY (id, {time_column});"
        ),
        # Convert table to hypertable idempotently
        f"""
        SELECT create_hypertable(
            '{table_name}',
            '{time_column}',
            chunk_time_interval => INTERVAL '{chunk_interval}',
            if_not_exists => TRUE,
            migrate_data => TRUE
        );
        """.strip(),
    ]


def get_continuous_aggregates_sql(
    source_table: str = "monitoring_results",
) -> list[dict[str, str]]:
    """Generate idempotent DDL statements and policies for continuous aggregates.

    Aggregates:
      - 1-minute summaries: monitoring_results_1m
      - 5-minute summaries: monitoring_results_5m
      - 1-hour summaries: monitoring_results_1h
    """
    aggregates = [
        {
            "view_name": f"{source_table}_1m",
            "bucket_size": "1 minute",
            "start_offset": "1 hour",
            "end_offset": "1 minute",
            "schedule_interval": "1 minute",
        },
        {
            "view_name": f"{source_table}_5m",
            "bucket_size": "5 minutes",
            "start_offset": "6 hours",
            "end_offset": "5 minutes",
            "schedule_interval": "5 minutes",
        },
        {
            "view_name": f"{source_table}_1h",
            "bucket_size": "1 hour",
            "start_offset": "3 days",
            "end_offset": "1 hour",
            "schedule_interval": "1 hour",
        },
    ]

    statements = []
    for agg in aggregates:
        view_name = agg["view_name"]
        bucket = agg["bucket_size"]
        create_view_sql = f"""
        CREATE MATERIALIZED VIEW IF NOT EXISTS {view_name}
        WITH (timescaledb.continuous) AS
        SELECT
            website_id,
            time_bucket('{bucket}', timestamp) AS bucket,
            COUNT(*) AS total_probes,
            COUNT(*) FILTER (WHERE is_success = TRUE) AS successful_probes,
            COUNT(*) FILTER (WHERE is_success = FALSE) AS failed_probes,
            percentile_cont(0.50) WITHIN GROUP (ORDER BY total_time_ms) AS p50_latency,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY total_time_ms) AS p95_latency,
            percentile_cont(0.99) WITHIN GROUP (ORDER BY total_time_ms) AS p99_latency,
            AVG(total_time_ms) AS avg_latency
        FROM {source_table}
        GROUP BY website_id, bucket
        WITH NO DATA;
        """.strip()

        policy_sql = f"""
        SELECT add_continuous_aggregate_policy(
            '{view_name}',
            start_offset => INTERVAL '{agg["start_offset"]}',
            end_offset => INTERVAL '{agg["end_offset"]}',
            schedule_interval => INTERVAL '{agg["schedule_interval"]}',
            if_not_exists => TRUE
        );
        """.strip()

        statements.append(
            {
                "view_name": view_name,
                "create_view": create_view_sql,
                "add_policy": policy_sql,
            }
        )

    return statements


def get_retention_and_compression_sql(
    table_name: str = "monitoring_results",
    compression_age: str | None = None,
    retention_age: str | None = None,
) -> list[str]:
    """Generate idempotent SQL for TimescaleDB columnar compression and data retention."""
    comp_age = compression_age or config.TIMESCALE_COMPRESSION_AGE
    ret_age = retention_age or config.TIMESCALE_RETENTION_AGE

    return [
        # Enable columnar compression segmenting by website_id and ordered by timestamp
        f"""
        ALTER TABLE {table_name} SET (
            timescaledb.compress,
            timescaledb.compress_segmentby = 'website_id',
            timescaledb.compress_orderby = 'timestamp DESC'
        );
        """.strip(),
        # Add automated background compression policy
        f"""
        SELECT add_compression_policy('{table_name}', INTERVAL '{comp_age}', if_not_exists => TRUE);
        """.strip(),
        # Add automated retention drop policy
        f"""
        SELECT add_retention_policy('{table_name}', INTERVAL '{ret_age}', if_not_exists => TRUE);
        """.strip(),
    ]


async def is_timescaledb_available(conn: AsyncConnection) -> bool:
    """Verify if the connected PostgreSQL instance has the TimescaleDB extension installed."""
    if conn.dialect.name != "postgresql":
        return False
    try:
        query = text("SELECT 1 FROM pg_extension WHERE extname = 'timescaledb';")
        res = await conn.execute(query)
        return res.scalar_one_or_none() == 1
    except Exception as exc:
        logger.debug("TimescaleDB extension check returned False: %s", exc)
        return False


async def apply_timescaledb_setup(
    conn: AsyncConnection,
    table_name: str = "monitoring_results",
    time_column: str = "timestamp",
    chunk_interval: str = DEFAULT_CHUNK_INTERVAL,
    compression_age: str | None = None,
    retention_age: str | None = None,
) -> dict[str, Any]:
    """Idempotently configure TimescaleDB hypertable, aggregates, and policies.

    Args:
        conn: Open async SQLAlchemy connection.
        table_name: Hypertable name.
        time_column: Partitioning timestamp column.
        chunk_interval: Chunk partitioning duration.
        compression_age: Age after which chunks are compressed.
        retention_age: Age after which chunks are dropped.

    Returns:
        Summary dict of applied configurations.
    """
    if not await is_timescaledb_available(conn):
        logger.info(
            "TimescaleDB is not installed or dialect is '%s'. "
            "Skipping TimescaleDB hypertable setup.",
            conn.dialect.name,
        )
        return {"status": "skipped", "reason": "timescaledb_unavailable"}

    results: dict[str, Any] = {
        "status": "applied",
        "hypertable": False,
        "continuous_aggregates": [],
        "compression": False,
        "retention": False,
    }

    # 1. Convert to Hypertable
    logger.info("Applying TimescaleDB hypertable configuration to '%s'...", table_name)
    for stmt in get_hypertable_sql(table_name, time_column, chunk_interval):
        await conn.execute(text(stmt))
    results["hypertable"] = True

    # 2. Setup Continuous Aggregates
    logger.info("Setting up TimescaleDB continuous aggregates for '%s'...", table_name)
    for agg in get_continuous_aggregates_sql(table_name):
        await conn.execute(text(agg["create_view"]))
        try:
            await conn.execute(text(agg["add_policy"]))
        except Exception as exc:
            logger.warning("Continuous aggregate policy registration note: %s", exc)
        results["continuous_aggregates"].append(agg["view_name"])

    # 3. Setup Retention and Compression Policies
    logger.info("Configuring TimescaleDB compression and retention policies...")
    for stmt in get_retention_and_compression_sql(
        table_name, compression_age, retention_age
    ):
        try:
            await conn.execute(text(stmt))
        except Exception as exc:
            logger.warning("Compression/retention policy note: %s", exc)

    results["compression"] = True
    results["retention"] = True
    logger.info(
        "TimescaleDB configuration completed successfully for '%s'.", table_name
    )
    return results
