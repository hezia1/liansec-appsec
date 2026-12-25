"""Add created_by to skill_mappings for ownership tracking.

Revision ID: 011
Revises: 010
Create Date: 2026-03-19
"""

from alembic import op
import sqlalchemy as sa

revision = "011"
down_revision = "010"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("skill_mappings", sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True))


def downgrade():
    op.drop_column("skill_mappings", "created_by")
