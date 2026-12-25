"""Phase 2 — project-level permissions and user auth columns.

Revision ID: 002
Revises: 001
Create Date: 2026-03-16
"""

from alembic import op
import sqlalchemy as sa

revision = "002"
down_revision = "001"
branch_labels = None
depends_on = None


def upgrade():
    # New columns on users
    op.add_column("users", sa.Column("password_hash", sa.String(128)))
    op.add_column("users", sa.Column("is_active", sa.Boolean, server_default="1"))

    # Project members (RBAC)
    op.create_table(
        "project_members",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("role", sa.String(20), server_default="viewer"),
        sa.Column("created_at", sa.DateTime),
    )

    # Project API keys (hash-based)
    op.create_table(
        "project_api_keys",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False, index=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("is_active", sa.Boolean, server_default="1"),
        sa.Column("created_at", sa.DateTime),
    )


def downgrade():
    op.drop_table("project_api_keys")
    op.drop_table("project_members")
    op.drop_column("users", "is_active")
    op.drop_column("users", "password_hash")
