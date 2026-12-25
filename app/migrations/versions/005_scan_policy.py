"""Phase 4C — Scan policies.

Revision ID: 005
Revises: 004
Create Date: 2026-03-16
"""

from alembic import op
import sqlalchemy as sa

revision = "005"
down_revision = "004"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "scan_policies",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), unique=True, nullable=False),
        sa.Column("enabled_tools", sa.Text, nullable=True),
        sa.Column("enable_ai_scan", sa.Boolean, server_default="1"),
        sa.Column("enable_sca_denoise", sa.Boolean, server_default="0"),
        sa.Column("severity_threshold", sa.String(20), nullable=True),
        sa.Column("auto_comment", sa.Boolean, server_default="1"),
        sa.Column("skill_override", sa.String(200), nullable=True),
        sa.Column("max_findings_before_block", sa.Integer, nullable=True),
        sa.Column("created_at", sa.DateTime),
        sa.Column("updated_at", sa.DateTime),
    )


def downgrade():
    op.drop_table("scan_policies")
