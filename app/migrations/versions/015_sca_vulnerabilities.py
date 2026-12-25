"""SCA vulnerabilities table + sbom_components vuln fields.

Revision ID: 015
Revises: 014
Create Date: 2026-03-20
"""

from alembic import op
import sqlalchemy as sa

revision = "015"
down_revision = "014"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "sca_vulnerabilities",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("sbom_id", sa.Integer, sa.ForeignKey("project_sboms.id"), nullable=False),
        sa.Column("sbom_component_id", sa.Integer, sa.ForeignKey("sbom_components.id"), nullable=False),
        sa.Column("cve_id", sa.String(50), nullable=False),
        sa.Column("severity", sa.String(20)),
        sa.Column("description", sa.Text),
        sa.Column("fix_versions", sa.Text),  # JSON array
        sa.Column("fix_state", sa.String(20)),  # fixed / not-fixed / unknown
        sa.Column("data_source", sa.String(200)),
        sa.Column("raw_match", sa.Text),
        sa.Column("created_at", sa.DateTime),
    )
    op.create_index("ix_sca_vuln_sbom", "sca_vulnerabilities", ["sbom_id"])
    op.create_index("ix_sca_vuln_component", "sca_vulnerabilities", ["sbom_component_id"])
    op.create_index("ix_sca_vuln_cve", "sca_vulnerabilities", ["cve_id"])
    op.create_unique_constraint("uq_sca_vuln", "sca_vulnerabilities", ["sbom_id", "sbom_component_id", "cve_id"])

    op.add_column("sbom_components", sa.Column("vuln_count", sa.Integer, server_default="0"))
    op.add_column("sbom_components", sa.Column("highest_severity", sa.String(20), nullable=True))


def downgrade():
    op.drop_column("sbom_components", "highest_severity")
    op.drop_column("sbom_components", "vuln_count")
    op.drop_table("sca_vulnerabilities")
