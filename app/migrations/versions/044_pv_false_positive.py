"""Add false positive marking columns to ``project_vulnerabilities``
(PR-I — Bug #6 PV False Positive Flag).

Background
----------
Prior to PR-I, users could only ``suppress`` or ``accept_risk`` a PV row.
Both of those mean "the vulnerability is real but not important".
There was no way to mark a finding as a *false positive* — "this is not
a real vulnerability". This migration adds the columns needed to track
FP status separately from suppression.

Columns added:
  - ``is_fp``           BOOLEAN DEFAULT FALSE — the FP flag
  - ``status_before_fp`` VARCHAR(20) — original status before FP marking (for restore)
  - ``fp_marked_by``    INTEGER REFERENCES users(id) — who marked it
  - ``fp_marked_at``    TIMESTAMP — when it was marked
  - ``fp_reason``       TEXT — optional reason

Invariant #5 / #22: raw SQL + ``inspect()`` idempotent guard, no ``alembic.op``.

Revision ID: 044
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "044"
down_revision = "043"


def upgrade():
    insp = inspect(_get_engine())

    if not insp.has_table("project_vulnerabilities"):
        logger.info("Migration 044: project_vulnerabilities table missing, skip")
        return

    existing_cols = {c["name"] for c in insp.get_columns("project_vulnerabilities")}

    with _get_engine().begin() as conn:
        if "is_fp" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN is_fp BOOLEAN DEFAULT FALSE"
            ))
            logger.info("Migration 044: added project_vulnerabilities.is_fp")

        if "status_before_fp" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN status_before_fp VARCHAR(20)"
            ))
            logger.info("Migration 044: added project_vulnerabilities.status_before_fp")

        if "fp_marked_by" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN fp_marked_by INTEGER REFERENCES users(id)"
            ))
            logger.info("Migration 044: added project_vulnerabilities.fp_marked_by")

        if "fp_marked_at" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN fp_marked_at TIMESTAMP"
            ))
            logger.info("Migration 044: added project_vulnerabilities.fp_marked_at")

        if "fp_reason" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN fp_reason TEXT"
            ))
            logger.info("Migration 044: added project_vulnerabilities.fp_reason")


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        for col in ("is_fp", "status_before_fp", "fp_marked_by", "fp_marked_at", "fp_reason"):
            try:
                conn.execute(text(
                    f"ALTER TABLE project_vulnerabilities DROP COLUMN {col}"
                ))
            except Exception:
                pass
