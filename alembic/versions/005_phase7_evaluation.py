"""Add Phase 7 evaluation_runs and evaluation_metrics tables.

Revision ID: 005_phase7_evaluation
Revises: 004_phase6_anomaly
Create Date: 2026-11-28
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "005_phase7_evaluation"
down_revision: Union[str, None] = "004_phase6_anomaly"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "evaluation_runs",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("run_uuid", sa.String(length=64), nullable=False),
        sa.Column("experiment_name", sa.String(length=128), nullable=False),
        sa.Column("mlflow_run_id", sa.String(length=64), nullable=True),
        sa.Column("detection_method", sa.String(length=64), nullable=False),
        sa.Column(
            "model_version",
            sa.String(length=64),
            nullable=False,
            server_default="v1",
        ),
        sa.Column(
            "feature_version",
            sa.String(length=32),
            nullable=False,
            server_default="1.0.0",
        ),
        sa.Column("dataset_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("dataset_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "training_period",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column(
            "evaluation_period",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column(
            "parameters",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column(
            "evaluation_config",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column("git_commit_hash", sa.String(length=64), nullable=True),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default="RUNNING"
        ),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("run_uuid", name="uq_evaluation_runs_run_uuid"),
    )
    op.create_index(
        "idx_evaluation_runs_method_started",
        "evaluation_runs",
        ["detection_method", "started_at"],
    )
    op.create_index(
        "idx_evaluation_runs_mlflow_run_id",
        "evaluation_runs",
        ["mlflow_run_id"],
    )

    op.create_table(
        "evaluation_metrics",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("evaluation_run_id", sa.Integer(), nullable=False),
        sa.Column("metric_name", sa.String(length=128), nullable=False),
        sa.Column("metric_value", sa.Float(), nullable=True),
        sa.Column(
            "metric_category",
            sa.String(length=32),
            nullable=False,
            server_default="classification",
        ),
        sa.Column(
            "fault_category",
            sa.String(length=64),
            nullable=False,
            server_default="ALL",
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evaluation_run_id"], ["evaluation_runs.id"], ondelete="CASCADE"
        ),
        sa.UniqueConstraint(
            "evaluation_run_id",
            "metric_name",
            "metric_category",
            "fault_category",
            name="uq_eval_metric_run_name_cat_fault",
        ),
    )
    op.create_index(
        "idx_evaluation_metrics_run",
        "evaluation_metrics",
        ["evaluation_run_id", "fault_category"],
    )


def downgrade() -> None:
    op.drop_index("idx_evaluation_metrics_run", table_name="evaluation_metrics")
    op.drop_table("evaluation_metrics")
    op.drop_index("idx_evaluation_runs_mlflow_run_id", table_name="evaluation_runs")
    op.drop_index("idx_evaluation_runs_method_started", table_name="evaluation_runs")
    op.drop_table("evaluation_runs")
