"""Widen imported_findings.package_name / package_version to Text.

JFrog Xray PDF dedup merges multiple components into a comma-joined
package_name (e.g. `debian:trixie:libc6, debian:trixie:libc-bin, ...`)
which easily exceeds varchar(200). Same for package_version with
multi-version ranges. Use Text to avoid StringDataRightTruncation.

Revision ID: 030
"""
from alembic import op
import sqlalchemy as sa

revision = "030"
down_revision = "029"


def upgrade():
    op.alter_column(
        "imported_findings", "package_name",
        existing_type=sa.String(200),
        type_=sa.Text(),
        existing_nullable=True,
    )
    op.alter_column(
        "imported_findings", "package_version",
        existing_type=sa.String(100),
        type_=sa.Text(),
        existing_nullable=True,
    )
    op.alter_column(
        "imported_findings", "fix_version",
        existing_type=sa.String(100),
        type_=sa.Text(),
        existing_nullable=True,
    )


def downgrade():
    op.alter_column(
        "imported_findings", "fix_version",
        existing_type=sa.Text(),
        type_=sa.String(100),
        existing_nullable=True,
    )
    op.alter_column(
        "imported_findings", "package_version",
        existing_type=sa.Text(),
        type_=sa.String(100),
        existing_nullable=True,
    )
    op.alter_column(
        "imported_findings", "package_name",
        existing_type=sa.Text(),
        type_=sa.String(200),
        existing_nullable=True,
    )
