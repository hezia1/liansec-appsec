"""Add ``project_vulnerabilities.dast_tested_at`` / ``dast_tested_by_test_id`` /
``dast_verdict`` (PR-D1 — DAST tested-state tristate tracking).

Background
----------
Prior to PR-D1 ``ProjectVulnerability`` only had ``dast_verified_at`` /
``dast_verified_by_test_id``, which are written exclusively by
``finding_linker.link_findings()`` when a DAST finding *matches* a SAST row.
This left every SAST row that entered a vuln_test but wasn't matched by DAST
(because Claude judged it inconclusive, or no DAST finding was emitted) in an
ambiguous state: users could not tell "untested" from "tested, unmatched".

PR-D1 ships the tracking half of the fix. It adds 3 columns:

- ``dast_tested_at`` — stamped when ``format_project_findings`` injects the
  row into a vuln_test prompt (vuln_test_task.py write-site 1).
- ``dast_tested_by_test_id`` — FK-shape INT back to the ``vuln_tests`` row
  that tested this PV (not enforced as DB-level FK for migration
  compatibility — matches the existing ``dast_verified_by_test_id`` style).
- ``dast_verdict`` — VARCHAR(20) NULL tristate:
    * ``verified_exploitable``   — DAST matched the row (linker sweep)
    * ``tested_inconclusive``    — row was tested but DAST didn't match
    * ``tested_not_exploitable`` — reserved for PR-D2 (Claude verdict parsing)

No backfill is needed. Existing rows start NULL on all three columns. The
frontend treats NULL verdict as "untested" and continues to honor the
legacy ``dast_verified_at`` column for backwards compat.

Invariant #5 / #22: raw SQL + ``inspect()`` idempotent guard, no
``alembic.op``.

Revision ID: 042
"""
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "042"
down_revision = "041"


def upgrade():
    insp = inspect(_get_engine())

    if not insp.has_table("project_vulnerabilities"):
        logger.info("Migration 042: project_vulnerabilities table missing, skip")
        return

    cols = {c["name"] for c in insp.get_columns("project_vulnerabilities")}
    need_tested_at = "dast_tested_at" not in cols
    need_tested_by = "dast_tested_by_test_id" not in cols
    need_verdict = "dast_verdict" not in cols

    if not (need_tested_at or need_tested_by or need_verdict):
        return

    with _get_engine().begin() as conn:
        if need_tested_at:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN dast_tested_at TIMESTAMP"
            ))
            logger.info("Migration 042: added project_vulnerabilities.dast_tested_at")
        if need_tested_by:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN dast_tested_by_test_id INTEGER"
            ))
            logger.info("Migration 042: added project_vulnerabilities.dast_tested_by_test_id")
        if need_verdict:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN dast_verdict VARCHAR(20)"
            ))
            logger.info("Migration 042: added project_vulnerabilities.dast_verdict")


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        for col in ("dast_tested_at", "dast_tested_by_test_id", "dast_verdict"):
            try:
                conn.execute(text(f"ALTER TABLE project_vulnerabilities DROP COLUMN {col}"))
            except Exception:
                pass
