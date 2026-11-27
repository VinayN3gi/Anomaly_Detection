"""Initial Phase 3 schema with TimescaleDB hypertable, aggregates, and retention.

Revision ID: 001_phase3_timescale
Revises: None
Create Date: 2026-11-15
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.engine import Connection

# revision identifiers, used by Alembic.
revision: str = "001_phase3_timescale"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def is_timescale_supported(bind: Connection) -> bool:
    """Check if the target engine is PostgreSQL and has the TimescaleDB extension."""
    if bind.dialect.name != "postgresql":
        return False
    try:
        res = bind.execute(
            sa.text("SELECT 1 FROM pg_extension WHERE extname = 'timescaledb';")
        )
        return res.scalar_one_or_none() == 1
    except Exception:
        return False


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    # 1. Create websites table
    op.create_table(
        "websites",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=True),
        sa.Column("check_interval", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("url", name="uq_websites_url"),
    )
    op.create_index("ix_websites_url", "websites", ["url"])

    # 2. Create monitoring_results table
    if is_pg:
        # PostgreSQL with composite PK on (id, timestamp) for TimescaleDB hypertable compatibility
        op.create_table(
            "monitoring_results",
            sa.Column(
                "id", sa.BigInteger(), sa.Identity(start=1, cycle=False), nullable=False
            ),
            sa.Column("website_id", sa.Integer(), nullable=False),
            sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
            sa.Column("dns_lookup_ms", sa.Float(), nullable=True),
            sa.Column("tcp_connect_ms", sa.Float(), nullable=True),
            sa.Column("tls_handshake_ms", sa.Float(), nullable=True),
            sa.Column("ttfb_ms", sa.Float(), nullable=True),
            sa.Column("download_ms", sa.Float(), nullable=True),
            sa.Column("total_time_ms", sa.Float(), nullable=True),
            sa.Column("http_status", sa.Integer(), nullable=True),
            sa.Column(
                "response_size_bytes", sa.Integer(), nullable=True, server_default="0"
            ),
            sa.Column(
                "redirect_count", sa.Integer(), nullable=False, server_default="0"
            ),
            sa.Column("ssl_expiry_days", sa.Integer(), nullable=True),
            sa.Column("ssl_valid", sa.Integer(), nullable=True),
            sa.Column("ssl_expiry_date", sa.String(length=50), nullable=True),
            sa.Column(
                "dns_success", sa.Boolean(), nullable=False, server_default=sa.false()
            ),
            sa.Column(
                "is_success", sa.Boolean(), nullable=False, server_default=sa.false()
            ),
            sa.Column("error_type", sa.String(length=100), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("resolved_ip", sa.String(length=100), nullable=True),
            # Compatibility columns
            sa.Column("is_up", sa.Integer(), nullable=False, server_default="1"),
            sa.Column(
                "status", sa.String(length=20), nullable=False, server_default="UP"
            ),
            sa.Column("http_status_code", sa.Integer(), nullable=True),
            sa.Column(
                "response_time_ms", sa.Float(), nullable=False, server_default="0.0"
            ),
            sa.Column("dns_time_ms", sa.Float(), nullable=False, server_default="0.0"),
            sa.Column("ssl_days_remaining", sa.Integer(), nullable=True),
            sa.ForeignKeyConstraint(
                ["website_id"], ["websites.id"], ondelete="CASCADE"
            ),
            sa.PrimaryKeyConstraint("id", "timestamp", name="monitoring_results_pkey"),
        )
    else:
        # SQLite compatibility
        op.create_table(
            "monitoring_results",
            sa.Column(
                "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
            ),
            sa.Column("website_id", sa.Integer(), nullable=False),
            sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
            sa.Column("dns_lookup_ms", sa.Float(), nullable=True),
            sa.Column("tcp_connect_ms", sa.Float(), nullable=True),
            sa.Column("tls_handshake_ms", sa.Float(), nullable=True),
            sa.Column("ttfb_ms", sa.Float(), nullable=True),
            sa.Column("download_ms", sa.Float(), nullable=True),
            sa.Column("total_time_ms", sa.Float(), nullable=True),
            sa.Column("http_status", sa.Integer(), nullable=True),
            sa.Column(
                "response_size_bytes", sa.Integer(), nullable=True, server_default="0"
            ),
            sa.Column(
                "redirect_count", sa.Integer(), nullable=False, server_default="0"
            ),
            sa.Column("ssl_expiry_days", sa.Integer(), nullable=True),
            sa.Column("ssl_valid", sa.Integer(), nullable=True),
            sa.Column("ssl_expiry_date", sa.String(length=50), nullable=True),
            sa.Column(
                "dns_success", sa.Boolean(), nullable=False, server_default=sa.false()
            ),
            sa.Column(
                "is_success", sa.Boolean(), nullable=False, server_default=sa.false()
            ),
            sa.Column("error_type", sa.String(length=100), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("resolved_ip", sa.String(length=100), nullable=True),
            sa.Column("is_up", sa.Integer(), nullable=False, server_default="1"),
            sa.Column(
                "status", sa.String(length=20), nullable=False, server_default="UP"
            ),
            sa.Column("http_status_code", sa.Integer(), nullable=True),
            sa.Column(
                "response_time_ms", sa.Float(), nullable=False, server_default="0.0"
            ),
            sa.Column("dns_time_ms", sa.Float(), nullable=False, server_default="0.0"),
            sa.Column("ssl_days_remaining", sa.Integer(), nullable=True),
            sa.ForeignKeyConstraint(
                ["website_id"], ["websites.id"], ondelete="CASCADE"
            ),
        )

    op.create_index(
        "idx_monitoring_results_website_timestamp",
        "monitoring_results",
        ["website_id", "timestamp"],
    )

    # 3. TimescaleDB Features (when available on PostgreSQL)
    if is_timescale_supported(bind):
        # Hypertable conversion
        bind.execute(
            sa.text(
                "SELECT create_hypertable('monitoring_results', 'timestamp', "
                "if_not_exists => TRUE, chunk_time_interval => INTERVAL '1 day', "
                "migrate_data => TRUE);"
            )
        )

        # Continuous Aggregates: 1m, 5m, 1h
        aggregates = [
            ("monitoring_results_1m", "1 minute", "1 hour", "1 minute", "1 minute"),
            ("monitoring_results_5m", "5 minutes", "6 hours", "5 minutes", "5 minutes"),
            ("monitoring_results_1h", "1 hour", "3 days", "1 hour", "1 hour"),
        ]
        for view_name, bucket, start_off, end_off, sched in aggregates:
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
            FROM monitoring_results
            GROUP BY website_id, bucket
            WITH NO DATA;
            """
            bind.execute(sa.text(create_view_sql))
            bind.execute(
                sa.text(
                    f"SELECT add_continuous_aggregate_policy('{view_name}', "
                    f"start_offset => INTERVAL '{start_off}', "
                    f"end_offset => INTERVAL '{end_off}', "
                    f"schedule_interval => INTERVAL '{sched}', "
                    f"if_not_exists => TRUE);"
                )
            )

        # Retention and Compression Policies
        bind.execute(
            sa.text(
                "ALTER TABLE monitoring_results SET ("
                "timescaledb.compress, "
                "timescaledb.compress_segmentby = 'website_id', "
                "timescaledb.compress_orderby = 'timestamp DESC');"
            )
        )
        bind.execute(
            sa.text(
                "SELECT add_compression_policy('monitoring_results', "
                "INTERVAL '7 days', if_not_exists => TRUE);"
            )
        )
        bind.execute(
            sa.text(
                "SELECT add_retention_policy('monitoring_results', "
                "INTERVAL '30 days', if_not_exists => TRUE);"
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    if is_timescale_supported(bind):
        for view_name in (
            "monitoring_results_1h",
            "monitoring_results_5m",
            "monitoring_results_1m",
        ):
            bind.execute(
                sa.text(f"DROP MATERIALIZED VIEW IF EXISTS {view_name} CASCADE;")
            )

    op.drop_table("monitoring_results")
    op.drop_table("websites")
