"""Add ai_priority and ai_reason columns to sca_vulnerabilities.

Revision ID: 016
Revises: 015
Create Date: 2026-03-20
"""

from alembic import op
import sqlalchemy as sa

revision = "016"
down_revision = "015"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("sca_vulnerabilities", sa.Column("ai_priority", sa.String(5), nullable=True))
    op.add_column("sca_vulnerabilities", sa.Column("ai_reason", sa.Text, nullable=True))


def downgrade():
    op.drop_column("sca_vulnerabilities", "ai_reason")
    op.drop_column("sca_vulnerabilities", "ai_priority")
