"""Add Phase 6 anomaly_detections and anomaly_models tables.

Revision ID: 004_phase6_anomaly
Revises: 003_phase5_features
Create Date: 2026-11-28
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "004_phase6_anomaly"
down_revision: Union[str, None] = "003_phase5_features"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "anomaly_detections",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("website_id", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "window_duration", sa.Integer(), nullable=False, server_default="60"
        ),
        sa.Column(
            "is_anomaly",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "severity", sa.String(length=16), nullable=False, server_default="NONE"
        ),
        sa.Column("detection_method", sa.String(length=64), nullable=False),
        sa.Column("anomaly_score", sa.Float(), nullable=True),
        sa.Column(
            "detected_metrics",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
        sa.Column("explanation", sa.Text(), nullable=True),
        sa.Column(
            "model_version",
            sa.String(length=64),
            nullable=False,
            server_default="rule-v1",
        ),
        sa.Column(
            "detector_metadata",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], ondelete="CASCADE"),
        sa.UniqueConstraint(
            "website_id",
            "window_start",
            "window_duration",
            "detection_method",
            "model_version",
            name="uq_anomaly_site_win_method_ver",
        ),
    )
    op.create_index(
        "idx_anomaly_detections_lookup",
        "anomaly_detections",
        ["website_id", "window_duration", "window_start"],
    )
    op.create_index(
        "idx_anomaly_detections_flag",
        "anomaly_detections",
        ["is_anomaly", "severity", "detected_at"],
    )

    op.create_table(
        "anomaly_models",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("model_id", sa.String(length=64), nullable=False),
        sa.Column(
            "model_type",
            sa.String(length=64),
            nullable=False,
            server_default="isolation_forest",
        ),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column("website_id", sa.Integer(), nullable=True),
        sa.Column("feature_version", sa.String(length=32), nullable=False),
        sa.Column(
            "feature_columns",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
        sa.Column(
            "preprocessing_config",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column(
            "hyperparameters",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column(
            "training_sample_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
        sa.Column("training_start_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("training_end_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("artifact_path", sa.String(length=512), nullable=False),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default="READY"
        ),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("trained_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("model_id", name="uq_anomaly_models_model_id"),
    )
    op.create_index(
        "idx_anomaly_models_active",
        "anomaly_models",
        ["model_type", "website_id", "is_active"],
    )


def downgrade() -> None:
    op.drop_index("idx_anomaly_models_active", table_name="anomaly_models")
    op.drop_table("anomaly_models")
    op.drop_index("idx_anomaly_detections_flag", table_name="anomaly_detections")
    op.drop_index("idx_anomaly_detections_lookup", table_name="anomaly_detections")
    op.drop_table("anomaly_detections")
