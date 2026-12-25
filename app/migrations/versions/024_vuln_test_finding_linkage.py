"""Add DAST ↔ SAST finding linkage fields.

Phase 3: VulnTestFinding links to ProjectVulnerability, and vice versa.
"""

from alembic import op  # noqa: F401 — alembic compat

revision = "024"
down_revision = "023"
branch_labels = None
depends_on = None


import logging
from sqlalchemy import inspect, text
def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)


def upgrade():
    insp = inspect(_get_engine())

    with _get_engine().begin() as conn:
        # VulnTestFinding: link to SAST finding
        vtf_cols = {c["name"] for c in insp.get_columns("vuln_test_findings")}

        if "linked_vuln_id" not in vtf_cols:
            conn.execute(text(
                "ALTER TABLE vuln_test_findings ADD COLUMN linked_vuln_id INTEGER "
                "REFERENCES project_vulnerabilities(id)"
            ))
            logger.info("Added vuln_test_findings.linked_vuln_id column")

        if "verification_status" not in vtf_cols:
            conn.execute(text(
                "ALTER TABLE vuln_test_findings ADD COLUMN verification_status VARCHAR(20)"
            ))
            logger.info("Added vuln_test_findings.verification_status column")

        # ProjectVulnerability: DAST verification tracking
        pv_cols = {c["name"] for c in insp.get_columns("project_vulnerabilities")}

        if "dast_verified_at" not in pv_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN dast_verified_at DATETIME"
            ))
            logger.info("Added project_vulnerabilities.dast_verified_at column")

        if "dast_verified_by_test_id" not in pv_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN dast_verified_by_test_id INTEGER "
                "REFERENCES vuln_tests(id)"
            ))
            logger.info("Added project_vulnerabilities.dast_verified_by_test_id column")
