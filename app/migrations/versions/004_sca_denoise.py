"""Phase 3B — SCA denoise priority field.

Revision ID: 004
Revises: 003
Create Date: 2026-03-16
"""

from alembic import op
import sqlalchemy as sa

revision = "004"
down_revision = "003"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("scan_findings", sa.Column("priority", sa.String(5), nullable=True))


def downgrade():
    op.drop_column("scan_findings", "priority")
