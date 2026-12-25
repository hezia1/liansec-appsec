"""Phase 4D — Finding lifecycle (status, suppression, fingerprint).

Revision ID: 006
Revises: 005
Create Date: 2026-03-16
"""

from alembic import op
import sqlalchemy as sa

revision = "006"
down_revision = "005"
branch_labels = None
depends_on = None


def upgrade():
    # SQLite requires batch mode for adding columns with FK constraints
    with op.batch_alter_table("scan_findings") as batch_op:
        batch_op.add_column(sa.Column("status", sa.String(20), server_default="open"))
        batch_op.add_column(sa.Column("suppressed_by", sa.Integer, nullable=True))
        batch_op.add_column(sa.Column("suppressed_at", sa.DateTime, nullable=True))
        batch_op.add_column(sa.Column("suppressed_reason", sa.Text, nullable=True))
        batch_op.add_column(sa.Column("fingerprint", sa.String(64), nullable=True))
    op.create_index("ix_scan_findings_fingerprint", "scan_findings", ["fingerprint"])


def downgrade():
    op.drop_index("ix_scan_findings_fingerprint", table_name="scan_findings")
    with op.batch_alter_table("scan_findings") as batch_op:
        batch_op.drop_column("fingerprint")
        batch_op.drop_column("suppressed_reason")
        batch_op.drop_column("suppressed_at")
        batch_op.drop_column("suppressed_by")
        batch_op.drop_column("status")
