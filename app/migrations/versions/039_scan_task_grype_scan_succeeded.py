"""Add ``scan_tasks.grype_scan_succeeded`` (PR2 SCA denoise silent-failure defense).

Background
----------
Mirrors the layered defense pattern established by migration 037 for AI
silent failures, applied to the SCA / Grype branch of the Quick SCA scan
pipeline (``backend/tasks/scan_task.py`` ``scan_mode='sca'``).

``run_grype_on_sbom`` can return an empty / error result without raising.
If the reconciler then treats "zero grype findings" as authoritative truth,
it will mass-orphan every previously open ``source='sca'`` PV row in scope
— the exact failure mode that motivated migration 037 on the AI side.

Fix
---
Two-layer defense (mirrors Invariant #23 / migration 037):
  - Layer 1 (``scan_task.py``): writes ``task.grype_scan_succeeded = True``
    only when ``run_grype_on_sbom`` returned a non-error result. ``False`` on
    error (and on the syft-failed branch before grype even ran). ``NULL``
    stays for legacy rows whose backfill predicate doesn't match.
  - Layer 2 (``vuln_reconciler.py``): ``reconcile_sca_vulnerabilities`` sets
    ``skip_sweep = True`` when ``grype_scan_succeeded`` is NOT ``True``,
    preventing empty grype results from wiping open SCA vulns. Upserts still
    run; the VulnSnapshot still gets written (fail-loud, no trend-chart gap).

The column is nullable because the layer-2 guard treats ``None`` the same
as ``False`` (conservative: skip sweep).

Backfill rationale (Rev 2.1 C2 — evidence-based TRUE)
-----------------------------------------------------
We considered multiple backfill strategies and settled on an evidence-based
predicate keyed on ``project_sboms`` presence rather than on
``sca_vulnerabilities`` presence.

1. **Rejected: no backfill (everything stays NULL).**
   Every historical ``completed`` sca task would trip layer 2 forever — the
   reconciler would skip the sweep on every subsequent scan, and legacy
   open SCA PV rows become permanent zombies that a clean scan can never
   mark fixed.

2. **Rejected: blind ``WHERE status='completed' AND scan_mode='sca'`` → TRUE.**
   Labels silent-failed historical tasks as successful, defeating the
   entire defense.

3. **Rejected: ``WHERE EXISTS sca_vulnerabilities``.**
   Superficially tempting but wrong: it excludes the perfectly legitimate
   "clean project, grype ran successfully, zero CVEs" row — the cleanest
   possible outcome becomes a permanent NULL zombie whose future sweep is
   always skipped. Exactly the opposite of what we want.

4. **Accepted: ``status='completed' AND scan_mode='sca' AND EXISTS project_sboms``.**
   A completed Quick SCA task with a ``project_sboms`` row is strong
   evidence that the pipeline made it past syft and that grype ran against
   a real SBOM. ``scan_task.py`` historically sets ``status='failed'`` on
   grype error, so "completed + has ProjectSBOM" is a sound proxy for grype
   success on the Quick SCA path — including the clean-zero-CVE case.

   Manual retry tasks (``scan_mode='sca_denoise'``, D17) are intentionally
   excluded by the ``scan_mode='sca'`` filter: they own no ``project_sboms``
   row and they never call ``reconcile_sca_vulnerabilities``, so leaving
   them ``NULL`` is harmless and matches invariant D17.

   ``full``/``both``/``pr``/``diff``/``file`` path tasks are also excluded.
   Today ``reconcile_sca_vulnerabilities`` is only called from the
   ``scan_mode='sca'`` branch (``scan_task.py:431``), so ``NULL`` on those
   modes is harmless. If a follow-up extends reconcile_sca to full/both,
   a second backfill migration will be needed — explicit decision, not
   implicit coupling.

Invariant #5 / #22: raw SQL + ``inspect()`` guard. No ``alembic.op``.

Revision ID: 039
"""
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "039"
down_revision = "038"


def upgrade():
    insp = inspect(_get_engine())
    if not insp.has_table("scan_tasks"):
        return

    existing_cols = {c["name"] for c in insp.get_columns("scan_tasks")}
    if "grype_scan_succeeded" in existing_cols:
        return

    with _get_engine().begin() as conn:
        conn.execute(text(
            "ALTER TABLE scan_tasks ADD COLUMN grype_scan_succeeded BOOLEAN"
        ))
        logger.info("Migration 039: added scan_tasks.grype_scan_succeeded")

        # C2: evidence = completed sca task WITH a project_sboms row.
        # Not "EXISTS sca_vulnerabilities" — that wrongly excludes clean
        # scans (grype ran, zero CVEs) and turns them into permanent NULL
        # zombies whose future sweep is always skipped.
        conn.execute(text(
            "UPDATE scan_tasks SET grype_scan_succeeded = :truthy "
            "WHERE status = 'completed' "
            "  AND scan_mode = 'sca' "
            "  AND grype_scan_succeeded IS NULL "
            "  AND EXISTS ( "
            "    SELECT 1 FROM project_sboms ps "
            "    WHERE ps.scan_task_id = scan_tasks.id "
            "  )"
        ), {"truthy": True})
        logger.info(
            "Migration 039: backfilled grype_scan_succeeded for completed "
            "Quick SCA tasks with project_sboms evidence"
        )


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        try:
            conn.execute(text("ALTER TABLE scan_tasks DROP COLUMN grype_scan_succeeded"))
        except Exception:
            pass
