"""Phase B — SBOM tables.

Revision ID: 009
Revises: 008
Create Date: 2026-03-18
"""

from alembic import op
import sqlalchemy as sa

revision = "009"
down_revision = "008"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "project_sboms",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("scan_task_id", sa.Integer, sa.ForeignKey("scan_tasks.id"), nullable=True),
        sa.Column("format", sa.String(20), server_default="cyclonedx"),
        sa.Column("spec_version", sa.String(10), server_default="1.5"),
        sa.Column("raw_sbom", sa.Text),
        sa.Column("total_components", sa.Integer, server_default="0"),
        sa.Column("total_vulnerabilities", sa.Integer, server_default="0"),
        sa.Column("generated_at", sa.DateTime),
        sa.Column("created_at", sa.DateTime),
    )

    op.create_table(
        "sbom_components",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("sbom_id", sa.Integer, sa.ForeignKey("project_sboms.id"), nullable=False),
        sa.Column("name", sa.String(300), nullable=False),
        sa.Column("version", sa.String(100)),
        sa.Column("type", sa.String(50)),
        sa.Column("purl", sa.String(500), nullable=True),
        sa.Column("license", sa.String(200), nullable=True),
        sa.Column("is_direct", sa.Boolean, server_default="1"),
        sa.Column("created_at", sa.DateTime),
    )


def downgrade():
    op.drop_table("sbom_components")
    op.drop_table("project_sboms")
