"""Merge the SCA multi-license and SRC bounty migration branches.

Revision ID: 115_merge_sca_bounty_heads
Revises: 114_sca_multi_license, 114_builtin_bounty_template_sync
Create Date: 2026-09-04
"""

revision = "115_merge_sca_bounty_heads"
down_revision = (
    "114_sca_multi_license",
    "114_builtin_bounty_template_sync",
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Join the two already-applied schema branches without new DDL."""


def downgrade() -> None:
    """Split the revision graph without reverting either parent branch."""
