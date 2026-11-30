"""Add Phase 9 users, revoked_tokens, audit_logs, and website owner_id.

Revision ID: 007_phase9_auth
Revises: 006_phase8_alerting
Create Date: 2026-11-29
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "007_phase9_auth"
down_revision: Union[str, None] = "006_phase8_alerting"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("hashed_password", sa.String(length=512), nullable=False),
        sa.Column(
            "role", sa.String(length=16), nullable=False, server_default="USER"
        ),
        sa.Column(
            "is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("username", name="uq_users_username"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_index("idx_users_role", "users", ["role"])

    op.add_column("websites", sa.Column("owner_id", sa.Integer(), nullable=True))
    op.create_index("idx_websites_owner_id", "websites", ["owner_id"])

    op.create_table(
        "revoked_tokens",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("jti", sa.String(length=64), nullable=False),
        sa.Column(
            "token_type", sa.String(length=16), nullable=False, server_default="access"
        ),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("jti", name="uq_revoked_tokens_jti"),
    )

    op.create_table(
        "audit_logs",
        sa.Column(
            "id", sa.Integer(), primary_key=True, autoincrement=True, nullable=False
        ),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=64), nullable=True),
        sa.Column(
            "status_code", sa.Integer(), nullable=False, server_default="200"
        ),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column(
            "details", sa.JSON(), nullable=False, server_default=sa.text("'{}'")
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
    )
    op.create_index("idx_audit_logs_request_id", "audit_logs", ["request_id"])


def downgrade() -> None:
    op.drop_index("idx_audit_logs_request_id", table_name="audit_logs")
    op.drop_table("audit_logs")
    op.drop_table("revoked_tokens")
    op.drop_index("idx_websites_owner_id", table_name="websites")
    op.drop_column("websites", "owner_id")
    op.drop_index("idx_users_role", table_name="users")
    op.drop_table("users")
