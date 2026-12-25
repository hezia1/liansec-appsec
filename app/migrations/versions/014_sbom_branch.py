"""Add branch column to project_sboms.

Revision ID: 014
Revises: 013
Create Date: 2026-03-20
"""

from alembic import op
import sqlalchemy as sa

revision = "014"
down_revision = "013"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("project_sboms", sa.Column("branch", sa.String(200), server_default="main"))
    op.create_index("ix_sbom_project_branch", "project_sboms", ["project_id", "branch"])


def downgrade():
    op.drop_index("ix_sbom_project_branch", "project_sboms")
    op.drop_column("project_sboms", "branch")
