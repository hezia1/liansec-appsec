"""Add ``fp_source`` column to ``scan_findings`` and ``project_vulnerabilities``
(PR-J — PV ↔ ScanFinding bidirectional sync).

Background
----------
`is_fp` on both tables conflates two meanings:
  - AI denoise (SCA noise reduction) sets is_fp=True as "low priority"
  - User manual FP marking sets is_fp=True as "not a real vulnerability"

This migration adds ``fp_source`` to distinguish the source:
  - "ai_denoise"  — AI noise reduction
  - "user"        — manual user marking
  - "unknown"     — backfilled from existing is_fp=True rows (source unknown)
  - NULL          — not a false positive (is_fp=False)

Invariant #5 / #22: raw SQL + ``inspect()`` idempotent guard, no ``alembic.op``.

Revision ID: 045_finding_fp_source
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "045_finding_fp_source"
down_revision = "044"


def upgrade():
    insp = inspect(_get_engine())

    # --- scan_findings.fp_source ---
    if insp.has_table("scan_findings"):
        sf_cols = {c["name"] for c in insp.get_columns("scan_findings")}
        with _get_engine().begin() as conn:
            if "fp_source" not in sf_cols:
                conn.execute(text(
                    "ALTER TABLE scan_findings ADD COLUMN fp_source VARCHAR(20)"
                ))
                logger.info("Migration 045: added scan_findings.fp_source")

            # Backfill: existing is_fp=True → fp_source='unknown'
            conn.execute(text(
                "UPDATE scan_findings SET fp_source = 'unknown' "
                "WHERE is_fp = true AND fp_source IS NULL"
            ))

    # --- project_vulnerabilities.fp_source ---
    if insp.has_table("project_vulnerabilities"):
        pv_cols = {c["name"] for c in insp.get_columns("project_vulnerabilities")}
        with _get_engine().begin() as conn:
            if "fp_source" not in pv_cols:
                conn.execute(text(
                    "ALTER TABLE project_vulnerabilities ADD COLUMN fp_source VARCHAR(20)"
                ))
                logger.info("Migration 045: added project_vulnerabilities.fp_source")

            # Backfill: existing is_fp=True → fp_source='unknown'
            conn.execute(text(
                "UPDATE project_vulnerabilities SET fp_source = 'unknown' "
                "WHERE is_fp = true AND fp_source IS NULL"
            ))


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        for table in ("scan_findings", "project_vulnerabilities"):
            try:
                conn.execute(text(
                    f"ALTER TABLE {table} DROP COLUMN fp_source"
                ))
            except Exception:
                pass
