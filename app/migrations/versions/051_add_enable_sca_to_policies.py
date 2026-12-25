"""Add enable_sca to scan_policies + data migration from enabled_tools.

Revision ID: 051
Revises: 050a
"""
from alembic import op
import sqlalchemy as sa

revision = "051"
down_revision = "050a"


def upgrade():
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    columns = [c["name"] for c in inspector.get_columns("scan_policies")]
    if "enable_sca" not in columns:
        op.add_column("scan_policies", sa.Column("enable_sca", sa.Boolean(), nullable=True))

    # Data migration: set enable_sca based on old enabled_tools JSON
    from sqlalchemy import text
    conn.execute(text("""
        UPDATE scan_policies
        SET enable_sca = CASE
            WHEN enabled_tools LIKE '%sca%' OR enabled_tools LIKE '%grype%' THEN true
            ELSE false
        END
        WHERE enable_sca IS NULL AND enabled_tools IS NOT NULL
    """))


def downgrade():
    op.drop_column("scan_policies", "enable_sca")
