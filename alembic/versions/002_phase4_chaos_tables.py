"""Add Phase 4 chaos experiments and ground-truth events tables.

Revision ID: 002_phase4_chaos
Revises: 001_phase3_timescale
Create Date: 2026-11-27
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "002_phase4_chaos"
down_revision: Union[str, None] = "001_phase3_timescale"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "chaos_experiments",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("website_id", sa.Integer(), nullable=False),
        sa.Column("target_url", sa.String(length=2048), nullable=False),
        sa.Column("scenario_name", sa.String(length=100), nullable=True),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default="PENDING"
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("planned_start_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("planned_end_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actual_start_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("actual_end_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], ondelete="CASCADE"),
    )
    op.create_index(
        "ix_chaos_experiments_website_id", "chaos_experiments", ["website_id"]
    )
    op.create_index("ix_chaos_experiments_status", "chaos_experiments", ["status"])
    op.create_index(
        "ix_chaos_experiments_planned_start_time",
        "chaos_experiments",
        ["planned_start_time"],
    )
    op.create_index(
        "ix_chaos_experiments_planned_end_time",
        "chaos_experiments",
        ["planned_end_time"],
    )
    op.create_index(
        "ix_chaos_experiments_scenario_name", "chaos_experiments", ["scenario_name"]
    )

    op.create_table(
        "chaos_events",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("fault_uuid", sa.String(length=36), nullable=False),
        sa.Column("experiment_id", sa.Integer(), nullable=False),
        sa.Column("website_id", sa.Integer(), nullable=False),
        sa.Column("target_url", sa.String(length=2048), nullable=False),
        sa.Column("fault_type", sa.String(length=64), nullable=False),
        sa.Column("fault_parameters", sa.JSON(), nullable=False),
        sa.Column(
            "sequence_order", sa.Integer(), nullable=False, server_default="0"
        ),
        sa.Column("scheduled_start_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scheduled_end_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actual_start_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("actual_end_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default="PENDING"
        ),
        sa.Column("ground_truth_label", sa.String(length=64), nullable=False),
        sa.Column(
            "severity", sa.String(length=32), nullable=False, server_default="MEDIUM"
        ),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["experiment_id"], ["chaos_experiments.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("fault_uuid", name="uq_chaos_events_fault_uuid"),
    )
    op.create_index("ix_chaos_events_fault_uuid", "chaos_events", ["fault_uuid"])
    op.create_index("ix_chaos_events_experiment_id", "chaos_events", ["experiment_id"])
    op.create_index("ix_chaos_events_website_id", "chaos_events", ["website_id"])
    op.create_index("ix_chaos_events_fault_type", "chaos_events", ["fault_type"])
    op.create_index("ix_chaos_events_status", "chaos_events", ["status"])
    op.create_index(
        "ix_chaos_events_ground_truth_label", "chaos_events", ["ground_truth_label"]
    )
    op.create_index(
        "idx_chaos_events_website_actual_window",
        "chaos_events",
        ["website_id", "actual_start_time", "actual_end_time"],
    )
    op.create_index(
        "idx_chaos_events_experiment_seq",
        "chaos_events",
        ["experiment_id", "sequence_order"],
    )


def downgrade() -> None:
    op.drop_table("chaos_events")
    op.drop_table("chaos_experiments")
