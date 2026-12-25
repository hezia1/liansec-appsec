"""Phase C — Report import tables.

Revision ID: 010
Revises: 009
Create Date: 2026-03-18
"""

from alembic import op
import sqlalchemy as sa

revision = "010"
down_revision = "009"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "imported_reports",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=True),
        sa.Column("source", sa.String(50)),
        sa.Column("filename", sa.String(300)),
        sa.Column("raw_data", sa.Text),
        sa.Column("findings_count", sa.Integer, server_default="0"),
        sa.Column("ai_assessment", sa.Text, nullable=True),
        sa.Column("ai_verdict", sa.String(20), nullable=True),
        sa.Column("uploaded_by", sa.Integer, sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.DateTime),
    )

    op.create_table(
        "imported_findings",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("report_id", sa.Integer, sa.ForeignKey("imported_reports.id"), nullable=False),
        sa.Column("title", sa.String(500)),
        sa.Column("severity", sa.String(20)),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("cve_id", sa.String(50), nullable=True),
        sa.Column("package_name", sa.String(200), nullable=True),
        sa.Column("package_version", sa.String(100), nullable=True),
        sa.Column("fix_version", sa.String(100), nullable=True),
        sa.Column("ai_priority", sa.String(5), nullable=True),
        sa.Column("raw_json", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime),
    )


def downgrade():
    op.drop_table("imported_findings")
    op.drop_table("imported_reports")
