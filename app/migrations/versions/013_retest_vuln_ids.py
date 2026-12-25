"""Add retest_vuln_ids column to scan_tasks.

Revision ID: 013
"""

from alembic import op
import sqlalchemy as sa

revision = "013"
down_revision = "012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_tasks", sa.Column("retest_vuln_ids", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("scan_tasks", "retest_vuln_ids")
