"""Add ``scan_tasks.ai_scan_succeeded`` (line B Phase 7, F-LB7-8 AI silent failure defense).

Background
----------
``backend/tasks/scan_task.py`` (L519-526) historically treated AI failures as
silent: ``run_ai_scan`` returns ``{"error": ..., "findings": []}`` without
raising. The task continues, ``task_failure`` never fires, Invariant #22's
monitoring layer never sees it. Meanwhile ``_reconcile_scoped_scan`` treats
"zero ai findings" as authoritative truth and mass-orphans every previously
open ``source='ai'`` PV row in scope. User report: a single ``claude CLI``
hiccup would flip dozens of real AI findings to ``fixed`` on the next scan.

Fix
---
Two-layer defense (Invariant #23):
  - Layer 1: ``scan_task.py`` writes ``task.ai_scan_succeeded`` with a strict
    multi-condition success judgment immediately after ``run_ai_scan`` returns.
  - Layer 2: the reconciler inspects ``task.ai_scan_succeeded`` before
    sweeping an empty ``source='ai'`` bucket. If it's not ``True``, the sweep
    is skipped and an ERROR is logged (fail-loud / no mass-orphan).

This migration only adds the column. The column is nullable because the
layer-2 guard treats ``None`` the same as ``False`` (conservative: skip
sweep).

Backfill rationale (R2-2 — evidence-based TRUE)
-----------------------------------------------
We considered three backfill strategies and rejected two:

1. **Rejected: no backfill (everything stays NULL).**
   Every historical ``completed`` task that a future scan "retries" against
   would hit layer 2 with ``ai_scan_succeeded IS NULL`` → reconciler skips
   the sweep forever → legacy ai PV rows become permanent zombies that the
   next clean scan can never mark fixed. This is the worst outcome for
   well-behaved historical tasks.

2. **Rejected: blind ``WHERE status='completed'`` → TRUE.**
   This would label silent-failed historical tasks as successful, defeating
   the entire defense for any task whose AI scan crashed before the fix.
   The whole point of the guard is to distrust ``completed`` as proof of
   AI success.

3. **Accepted: evidence-based TRUE.**
   Only mark ``ai_scan_succeeded = TRUE`` for completed tasks that have
   verifiable evidence of AI output — a ``scan_findings`` row with
   ``source='ai'``. Tasks with no ai finding evidence stay ``NULL`` → layer
   2 treats them conservatively, producing at most a small number of
   "skip sweep" ERROR logs that an operator can clean up manually. This
   bounds the blast radius of historical uncertainty to an auditable
   decision rather than silent mass-orphaning.

Invariant #5 / #22: raw SQL + ``inspect()`` guard. No ``alembic.op``.

Revision ID: 037
"""
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "037"
down_revision = "036"


def upgrade():
    insp = inspect(_get_engine())
    if not insp.has_table("scan_tasks"):
        return

    existing_cols = {c["name"] for c in insp.get_columns("scan_tasks")}
    if "ai_scan_succeeded" in existing_cols:
        return

    with _get_engine().begin() as conn:
        conn.execute(text(
            "ALTER TABLE scan_tasks ADD COLUMN ai_scan_succeeded BOOLEAN"
        ))
        logger.info("Migration 037: added scan_tasks.ai_scan_succeeded")

        # R2-2 precise backfill: only tasks with verifiable AI finding evidence.
        # Uses a correlated EXISTS subquery so PG/SQLite both accept it. The
        # WHERE ai_scan_succeeded IS NULL guard makes the UPDATE idempotent
        # across re-runs (rare — migration runner is idempotent via has-column
        # check above — but defence in depth).
        conn.execute(text(
            "UPDATE scan_tasks SET ai_scan_succeeded = :truthy "
            "WHERE status = 'completed' "
            "  AND ai_scan_succeeded IS NULL "
            "  AND EXISTS ( "
            "    SELECT 1 FROM scan_findings sf "
            "    WHERE sf.scan_task_id = scan_tasks.id AND sf.source = 'ai' "
            "  )"
        ), {"truthy": True})
        logger.info("Migration 037: backfilled ai_scan_succeeded for completed tasks with ai finding evidence")


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        try:
            conn.execute(text("ALTER TABLE scan_tasks DROP COLUMN ai_scan_succeeded"))
        except Exception:
            pass
