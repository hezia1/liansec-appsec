"""Add 4-tuple scope columns to project_vulnerabilities (line B Phase 6).

Adds ``scan_type`` / ``skill_used`` / ``pr_id`` / ``source_class`` columns to
``project_vulnerabilities``. The reconciler uses a 4-tuple scope key
``(scope_key, scan_type, skill_used, source_class)`` to decide which PV rows
are inside the authoritative mark-fixed sweep. ``scope_key`` = branch for
full scans, (branch, pr_id) for PR scans.

All columns are nullable and have **no server_default** on purpose
(Invariant #16 / F-LB-3): a raw ADD COLUMN + DEFAULT 'sast' in a single step
would silently backfill every row with 'sast' — including SCA, imported,
DAST — and permanently corrupt the scope partition. Instead, 033 adds nullable
columns, ``backend/scripts/backfill_pv_scope.py`` walks the table and derives
``source_class`` from each row's ``source`` column (via
``_compute_source_class`` whitelist), then 034 makes ``source_class`` NOT NULL
once the backfill has landed.

``pr_id`` is ``VARCHAR(100)`` to mirror ``ScanTask.pr_id`` (which aligns with
GitLab ``mr_iid`` and Bitbucket numeric PR ids encoded as strings — F-LB-1).
Do **not** make this an INTEGER.

Composite index ``ix_pv_scope`` covers the reconciler's hot path:
``WHERE project_id=? AND branch=? AND scan_type=? AND skill_used=? AND source_class=?``.

Invariant #5 / #22: raw SQL + ``inspect()`` guard. Do not use ``alembic.op``.

Revision ID: 033
"""
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "033"
down_revision = "032"


def upgrade():
    insp = inspect(_get_engine())
    if not insp.has_table("project_vulnerabilities"):
        # Base schema not created yet — nothing to do.
        return

    existing_cols = {c["name"] for c in insp.get_columns("project_vulnerabilities")}
    # Idempotent guard: if every target column already exists, bail.
    target_cols = {"scan_type", "skill_used", "pr_id", "source_class"}
    if target_cols.issubset(existing_cols):
        # Still ensure the composite index exists (cheap).
        with _get_engine().begin() as conn:
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_pv_scope "
                "ON project_vulnerabilities "
                "(project_id, branch, scan_type, skill_used, source_class)"
            ))
        return

    with _get_engine().begin() as conn:
        if "scan_type" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN scan_type VARCHAR(20)"
            ))
            logger.info("Migration 033: added project_vulnerabilities.scan_type")
        if "skill_used" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN skill_used VARCHAR(200)"
            ))
            logger.info("Migration 033: added project_vulnerabilities.skill_used")
        if "pr_id" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN pr_id VARCHAR(100)"
            ))
            logger.info("Migration 033: added project_vulnerabilities.pr_id")
        if "source_class" not in existing_cols:
            # Nullable, NO DEFAULT — backfill script will populate before 034.
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN source_class VARCHAR(20)"
            ))
            logger.info("Migration 033: added project_vulnerabilities.source_class")

        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_pv_scope "
            "ON project_vulnerabilities "
            "(project_id, branch, scan_type, skill_used, source_class)"
        ))
        logger.info("Migration 033: ensured ix_pv_scope composite index")


def downgrade():
    """Dead code — the migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        conn.execute(text("DROP INDEX IF EXISTS ix_pv_scope"))
        # SQLite < 3.35 cannot DROP COLUMN — best effort on PG only.
        for col in ("source_class", "pr_id", "skill_used", "scan_type"):
            try:
                conn.execute(text(f"ALTER TABLE project_vulnerabilities DROP COLUMN {col}"))
            except Exception:
                pass
