"""Add VulnMaster one-time SSO code table.

Revision ID: 110_vulnmaster_sso_codes
Revises: 109_universal_platform_feature_heads
"""

from alembic import op
import sqlalchemy as sa


revision = "110_vulnmaster_sso_codes"
down_revision = "109_universal_platform_feature_heads"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "vuln_master_sso_codes",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("username", sa.String(length=200), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=True),
        sa.Column("capabilities_json", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("consumed_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()),
    )
    op.create_index(
        "ix_vuln_master_sso_codes_code_hash",
        "vuln_master_sso_codes",
        ["code_hash"],
        unique=True,
    )
    op.create_index(
        "ix_vuln_master_sso_codes_user_id",
        "vuln_master_sso_codes",
        ["user_id"],
    )
    op.create_index(
        "ix_vuln_master_sso_codes_expires_at",
        "vuln_master_sso_codes",
        ["expires_at"],
    )


def downgrade():
    op.drop_index("ix_vuln_master_sso_codes_expires_at", table_name="vuln_master_sso_codes")
    op.drop_index("ix_vuln_master_sso_codes_user_id", table_name="vuln_master_sso_codes")
    op.drop_index("ix_vuln_master_sso_codes_code_hash", table_name="vuln_master_sso_codes")
    op.drop_table("vuln_master_sso_codes")
