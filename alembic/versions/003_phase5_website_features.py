"""Add Phase 5 website_features table for ML feature engineering storage.

Revision ID: 003_phase5_features
Revises: 002_phase4_chaos
Create Date: 2026-11-27
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "003_phase5_features"
down_revision: Union[str, None] = "002_phase4_chaos"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "website_features",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("website_id", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_duration", sa.Integer(), nullable=False),
        sa.Column("feature_version", sa.String(length=32), nullable=False),
        sa.Column("probe_count", sa.Integer(), nullable=False, server_default="0"),
        # Latency features
        sa.Column("mean_dns_lookup_ms", sa.Float(), nullable=True),
        sa.Column("mean_tcp_connect_ms", sa.Float(), nullable=True),
        sa.Column("mean_tls_handshake_ms", sa.Float(), nullable=True),
        sa.Column("mean_ttfb_ms", sa.Float(), nullable=True),
        sa.Column("mean_download_ms", sa.Float(), nullable=True),
        sa.Column("mean_total_time_ms", sa.Float(), nullable=True),
        sa.Column("p50_total_time_ms", sa.Float(), nullable=True),
        sa.Column("p95_total_time_ms", sa.Float(), nullable=True),
        sa.Column("p99_total_time_ms", sa.Float(), nullable=True),
        sa.Column("min_total_time_ms", sa.Float(), nullable=True),
        sa.Column("max_total_time_ms", sa.Float(), nullable=True),
        sa.Column("std_total_time_ms", sa.Float(), nullable=True),
        # Availability features
        sa.Column(
            "successful_probe_count", sa.Integer(), nullable=False, server_default="0"
        ),
        sa.Column(
            "failed_probe_count", sa.Integer(), nullable=False, server_default="0"
        ),
        sa.Column("success_rate", sa.Float(), nullable=True),
        sa.Column("failure_rate", sa.Float(), nullable=True),
        sa.Column("http_4xx_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("http_5xx_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("http_error_rate", sa.Float(), nullable=True),
        sa.Column("timeout_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "connection_failure_count", sa.Integer(), nullable=False, server_default="0"
        ),
        # SSL & DNS features
        sa.Column("min_ssl_expiry_days", sa.Integer(), nullable=True),
        sa.Column("avg_ssl_expiry_days", sa.Float(), nullable=True),
        sa.Column(
            "ssl_anomaly_count", sa.Integer(), nullable=False, server_default="0"
        ),
        sa.Column(
            "dns_failure_count", sa.Integer(), nullable=False, server_default="0"
        ),
        # Rolling statistics
        sa.Column("rolling_stats", sa.JSON(), nullable=False),
        sa.Column("rolling_mean_latency_ms", sa.Float(), nullable=True),
        sa.Column("rolling_std_latency_ms", sa.Float(), nullable=True),
        sa.Column("rolling_median_latency_ms", sa.Float(), nullable=True),
        sa.Column("rolling_p95_latency_ms", sa.Float(), nullable=True),
        sa.Column("rolling_min_latency_ms", sa.Float(), nullable=True),
        sa.Column("rolling_max_latency_ms", sa.Float(), nullable=True),
        # Deviations
        sa.Column("latency_diff_from_rolling_mean_ms", sa.Float(), nullable=True),
        sa.Column("latency_pct_change", sa.Float(), nullable=True),
        sa.Column("latency_diff_from_rolling_median_ms", sa.Float(), nullable=True),
        sa.Column("latency_rolling_zscore", sa.Float(), nullable=True),
        # EWMA
        sa.Column("ewma_ttfb_ms", sa.Float(), nullable=True),
        sa.Column("ewma_total_time_ms", sa.Float(), nullable=True),
        sa.Column("ewma_failure_rate", sa.Float(), nullable=True),
        # Log transforms
        sa.Column("log_mean_ttfb_ms", sa.Float(), nullable=True),
        sa.Column("log_mean_total_time_ms", sa.Float(), nullable=True),
        sa.Column("log_p95_total_time_ms", sa.Float(), nullable=True),
        sa.Column("log_max_total_time_ms", sa.Float(), nullable=True),
        # Degradation
        sa.Column(
            "consecutive_latency_increases",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
        sa.Column("rolling_latency_increase_pct", sa.Float(), nullable=True),
        sa.Column(
            "consecutive_failed_probes",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
        sa.Column("failure_rate_trend", sa.Float(), nullable=True),
        # Ground-truth labels metadata
        sa.Column("ground_truth_labels", sa.JSON(), nullable=False),
        sa.Column("primary_ground_truth_label", sa.String(length=64), nullable=True),
        sa.Column("is_anomalous", sa.Boolean(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], ondelete="CASCADE"),
        sa.UniqueConstraint(
            "website_id",
            "window_start",
            "window_duration",
            "feature_version",
            name="uq_website_features_key",
        ),
    )
    op.create_index(
        "ix_website_features_website_id", "website_features", ["website_id"]
    )
    op.create_index(
        "ix_website_features_window_start", "website_features", ["window_start"]
    )
    op.create_index(
        "ix_website_features_window_duration", "website_features", ["window_duration"]
    )
    op.create_index(
        "ix_website_features_feature_version", "website_features", ["feature_version"]
    )
    op.create_index(
        "ix_website_features_primary_ground_truth_label",
        "website_features",
        ["primary_ground_truth_label"],
    )
    op.create_index(
        "ix_website_features_is_anomalous", "website_features", ["is_anomalous"]
    )
    op.create_index(
        "idx_website_features_lookup",
        "website_features",
        ["website_id", "window_duration", "window_start"],
    )


def downgrade() -> None:
    op.drop_table("website_features")
