"""Tighten ``project_vulnerabilities.source_class`` after backfill (line B Phase 6).

033 adds ``source_class`` as nullable with no default. After
``backend/scripts/backfill_pv_scope.py --apply`` lands, every row should
have a non-NULL ``source_class``. This migration enforces that invariant
going forward.

Two-branch strategy (Invariant #16):

- **PostgreSQL**: ``ALTER TABLE ... ALTER COLUMN source_class SET NOT NULL``.
  Native, transactional, no data copy.
- **SQLite**: ``ALTER COLUMN`` is not supported and a full table rebuild of
  ``project_vulnerabilities`` would need to preserve every FK (including
  self-FKs from ``scan_tasks`` / ``vuln_test_findings``), which is risky on
  live data. **Simplification (user-approved in task brief)**: skip the
  DDL change on SQLite; ``source_class`` stays nullable at the DB layer,
  but the ORM default (``default='sast'`` in ``backend/db/models.py``) plus
  the reconciler's write path already guarantee every new row has a
  concrete value. The invariant is thus enforced at the application layer
  for SQLite and at the DB layer for PG.

Deploy order (docs/pitfalls/database.md):
    1. Apply migration 033 (auto via startup runner)
    2. Run ``python -m backend.scripts.backfill_pv_scope --apply``
    3. Apply migration 034 (auto via startup runner — needs 2 to have run)

If 034 runs before the backfill, the PG branch's ``SET NOT NULL`` will
fail on any NULL row and abort — intentional: it refuses to silently
corrupt the scope partition.

Invariant #5 / #22: raw SQL + _get_engine().begin().

Revision ID: 034
"""
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "034"
down_revision = "033"


def upgrade():
    insp = inspect(_get_engine())
    if not insp.has_table("project_vulnerabilities"):
        return

    cols = {c["name"]: c for c in insp.get_columns("project_vulnerabilities")}
    if "source_class" not in cols:
        # 033 must run first. If the column is missing, the runner order is
        # broken — bail loudly rather than "fix" it silently.
        logger.warning(
            "Migration 034: project_vulnerabilities.source_class missing — "
            "run migration 033 first"
        )
        return

    # Idempotent guard: if already NOT NULL on PG, skip.
    already_not_null = not cols["source_class"].get("nullable", True)
    dialect = _get_engine().dialect.name

    if dialect == "sqlite":
        # Simplification path: enforce at ORM layer only. This migration is a
        # no-op on SQLite to avoid a full-table rebuild that would need to
        # preserve every PV foreign key. See module docstring.
        logger.info(
            "Migration 034: SQLite dialect — ORM-layer enforcement only, "
            "column stays nullable at DB layer"
        )
        return

    if already_not_null:
        logger.info("Migration 034: source_class already NOT NULL, skipping")
        return

    # PostgreSQL branch: native ALTER.
    with _get_engine().begin() as conn:
        # Preflight: count NULLs. Fail loudly if the backfill hasn't run.
        null_count = conn.execute(text(
            "SELECT COUNT(*) FROM project_vulnerabilities WHERE source_class IS NULL"
        )).scalar() or 0
        if null_count:
            raise RuntimeError(
                f"Migration 034 aborted: {null_count} project_vulnerabilities row(s) "
                "still have NULL source_class. Run "
                "`python -m backend.scripts.backfill_pv_scope --apply` before "
                "applying 034."
            )
        conn.execute(text(
            "ALTER TABLE project_vulnerabilities "
            "ALTER COLUMN source_class SET NOT NULL"
        ))
        logger.info("Migration 034: source_class SET NOT NULL (PostgreSQL)")


def downgrade():
    """Dead code — runner never invokes downgrade. Kept for archival."""
    if _get_engine().dialect.name == "sqlite":
        return
    with _get_engine().begin() as conn:
        try:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities "
                "ALTER COLUMN source_class DROP NOT NULL"
            ))
        except Exception:
            pass
