"""Backfill ``project_vulnerabilities`` 4-tuple scope columns.

Run after migration 033 and **before** migration 034. 033 adds nullable
columns ``scan_type`` / ``skill_used`` / ``pr_id`` / ``source_class``; this
script walks the table and populates them from the row's linked ScanTask
(via ``latest_finding_id → ScanFinding → scan_task_id``) plus the row's
``source`` column (mapped through the reconciler's whitelist).

Behavior rules (R2 APPROVED — do not simplify):

- **``source_class`` is always overwritten** (F-LB-3): 033 leaves the column
  NULL for every row; the whitelist mapping is the single source of truth.
- **``scan_type`` / ``skill_used`` are written only when currently NULL** —
  if some other code path populated them in the past, preserve it.
- **``pr_id`` is written only when ``task.scan_mode == 'pr'``** (F-LB2-5):
  legacy PVs may have ``latest_finding_id`` pointing at a historical PR
  scan's ScanFinding; writing its ``pr_id`` onto the PV would permanently
  bind the row to that PR scope and cause same-branch full reconcilers to
  mass-orphan every legacy PV. For non-PR modes (full/diff/file/retest),
  leave ``pr_id`` as NULL.
- When ``latest_finding_id`` is NULL or the upstream ScanTask was deleted,
  only ``source_class`` is filled; the three task-derived columns stay NULL.

Batch size: ``yield_per(500)`` + progress log every 2000 rows. Designed to
handle million-scale PV tables without OOM (F-LB-16).

Defaults to ``--dry-run``. Pass ``--apply`` to commit.

Run::

    python -m backend.scripts.backfill_pv_scope --dry-run
    python -m backend.scripts.backfill_pv_scope --apply
"""

from __future__ import annotations

import argparse
import logging
import sys

from sqlalchemy.orm import Session

from backend.core.database import SessionLocal
from backend.db.models import ProjectVulnerability, ScanFinding, ScanTask
from backend.services.vuln_reconciler import compute_source_class as _compute_source_class

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("backfill_pv_scope")


def backfill(db: Session, apply: bool) -> dict:
    stats = {
        "total": 0,
        "source_class_set": 0,
        "scan_type_set": 0,
        "skill_used_set": 0,
        "pr_id_set": 0,
        "pr_id_skipped_non_pr_mode": 0,
        "no_task_linkage": 0,
    }

    # Cache (finding_id -> task_id) + (task_id -> ScanTask) to minimise queries.
    task_cache: dict[int, ScanTask] = {}
    finding_to_task: dict[int, int | None] = {}

    def _lookup_task(finding_id: int | None) -> ScanTask | None:
        if finding_id is None:
            return None
        if finding_id in finding_to_task:
            tid = finding_to_task[finding_id]
        else:
            sf = db.query(ScanFinding.scan_task_id).filter_by(id=finding_id).first()
            tid = sf[0] if sf else None
            finding_to_task[finding_id] = tid
        if tid is None:
            return None
        if tid not in task_cache:
            task_cache[tid] = db.query(ScanTask).filter_by(id=tid).first()
        return task_cache.get(tid)

    query = db.query(ProjectVulnerability).yield_per(500)
    for pv in query:
        stats["total"] += 1

        # source_class — always rewrite from whitelist map.
        new_source_class = _compute_source_class(pv.source)
        if pv.source_class != new_source_class:
            if apply:
                pv.source_class = new_source_class
            stats["source_class_set"] += 1

        task = _lookup_task(pv.latest_finding_id)
        if task is None:
            stats["no_task_linkage"] += 1
        else:
            # scan_type: fill only if currently NULL.
            if pv.scan_type is None and task.scan_type:
                if apply:
                    pv.scan_type = task.scan_type
                stats["scan_type_set"] += 1

            # skill_used: fill only if currently NULL.
            if pv.skill_used is None and task.skill_used:
                if apply:
                    pv.skill_used = task.skill_used
                stats["skill_used_set"] += 1

            # pr_id: ONLY when task.scan_mode == 'pr' (F-LB2-5 mode guard).
            if pv.pr_id is None:
                if (task.scan_mode or "") == "pr" and task.pr_id:
                    if apply:
                        pv.pr_id = task.pr_id
                    stats["pr_id_set"] += 1
                elif task.pr_id:
                    # Finding's task has a pr_id but the task itself is not
                    # a PR-mode scan (e.g., historical full scan that
                    # happened to carry a pr_id from a different context).
                    # Intentionally do not bind the PV to that PR scope.
                    stats["pr_id_skipped_non_pr_mode"] += 1

        if stats["total"] % 2000 == 0:
            logger.info("progress total=%d %s", stats["total"], stats)
            if apply:
                db.flush()

    if apply:
        db.commit()
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Backfill PV 4-tuple scope columns.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would change without writing (default).",
    )
    group.add_argument(
        "--apply",
        action="store_true",
        help="Commit changes to the database.",
    )
    args = parser.parse_args(argv)

    apply = bool(args.apply)
    if not apply:
        logger.info("=== DRY RUN — no changes will be committed (use --apply to commit) ===")

    db = SessionLocal()
    try:
        stats = backfill(db, apply)
        logger.info("DONE %s", stats)
        return 0
    except Exception:
        logger.exception("Backfill failed — rolling back")
        db.rollback()
        return 1
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
