"""Re-backfill ``cve_id`` for grype rows whose migration-040 backfill wrote
an advisory id instead of a CVE (PR-AB-fix).

Background
----------
Migration 040 added ``advisory_id`` to ``project_vulnerabilities`` and
``sca_vulnerabilities`` and backfilled both columns from the stored grype
raw JSON. The backfill helper passed the **vulnerability sub-dict** to
``extract_grype_ids``, but real grype output places ``relatedVulnerabilities``
at the **match level**, sibling to ``vulnerability``. As a result the
backfill found zero CVE aliases and every ``cve_id`` stayed at its
pre-PR-AB value (which was the primary GHSA).

Observed post-migration-040 state on phemex-skill-agent::

    id | cve_id              | advisory_id         | source
    ---+---------------------+---------------------+-------
    ...| GHSA-vrm6-8vpv-qv8q  | GHSA-vrm6-8vpv-qv8q  | grype

Expected::

    id | cve_id              | advisory_id         | source
    ---+---------------------+---------------------+-------
    ...| CVE-2026-1526       | GHSA-vrm6-8vpv-qv8q  | grype

Fix
---
``extract_grype_ids`` was updated to accept a full match dict. This
migration re-parses ``scan_findings.raw_json`` (for PV rows via
``latest_finding_id`` join) and ``sca_vulnerabilities.raw_match`` and
UPDATES ``cve_id`` where a CVE alias is now found.

Scope guard: only touches ``source='grype'`` rows where
``cve_id NOT LIKE 'CVE-%'`` — rows that already have a CVE are left alone.
Idempotent via the same guard.

Invariant #5 / #22: raw SQL + ``inspect()`` guard. No alembic.op.

Revision ID: 041
"""
import json
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine

def _extract_grype_ids(raw):
    from backend.services.vuln_id_extraction import extract_grype_ids
    return extract_grype_ids(raw)


logger = logging.getLogger(__name__)

revision = "041"
down_revision = "040"

BATCH_SIZE = 500


def _rebackfill_pv(conn):
    """Re-backfill PV ``cve_id`` for grype rows where migration 040 failed."""
    offset = 0
    total_updated = 0
    while True:
        rows = conn.execute(text(
            "SELECT pv.id, sf.raw_json "
            "FROM project_vulnerabilities pv "
            "JOIN scan_findings sf ON pv.latest_finding_id = sf.id "
            "WHERE pv.source = 'grype' "
            "  AND (pv.cve_id IS NULL OR pv.cve_id NOT LIKE 'CVE-%') "
            "  AND sf.raw_json IS NOT NULL "
            "LIMIT :limit OFFSET :offset"
        ), {"limit": BATCH_SIZE, "offset": offset}).fetchall()
        if not rows:
            break
        for row in rows:
            try:
                raw = json.loads(row.raw_json)
                cve_id, advisory_id = _extract_grype_ids(raw if isinstance(raw, dict) else {})
                if cve_id:
                    # Only update when we found a real CVE; leave advisory_id alone
                    # unless it's still NULL (migration 040 already populated most)
                    conn.execute(text(
                        "UPDATE project_vulnerabilities "
                        "SET cve_id = :cve, "
                        "    advisory_id = COALESCE(advisory_id, :adv) "
                        "WHERE id = :id"
                    ), {"cve": cve_id, "adv": advisory_id, "id": row.id})
                    total_updated += 1
            except Exception as e:
                logger.warning(f"Migration 041 PV rebackfill skipped row {row.id}: {e}")
                continue
        offset += BATCH_SIZE
    logger.info(f"Migration 041: PV cve_id rebackfill updated {total_updated} rows")


def _rebackfill_sca(conn):
    """Re-backfill SCA ``cve_id`` for rows where migration 040 failed."""
    offset = 0
    total_updated = 0
    while True:
        rows = conn.execute(text(
            "SELECT id, raw_match FROM sca_vulnerabilities "
            "WHERE (cve_id IS NULL OR cve_id NOT LIKE 'CVE-%') "
            "  AND raw_match IS NOT NULL "
            "LIMIT :limit OFFSET :offset"
        ), {"limit": BATCH_SIZE, "offset": offset}).fetchall()
        if not rows:
            break
        for row in rows:
            try:
                raw = json.loads(row.raw_match)
                cve_id, advisory_id = _extract_grype_ids(raw if isinstance(raw, dict) else {})
                if cve_id:
                    conn.execute(text(
                        "UPDATE sca_vulnerabilities "
                        "SET cve_id = :cve, "
                        "    advisory_id = COALESCE(advisory_id, :adv) "
                        "WHERE id = :id"
                    ), {"cve": cve_id, "adv": advisory_id, "id": row.id})
                    total_updated += 1
            except Exception as e:
                logger.warning(f"Migration 041 SCA rebackfill skipped row {row.id}: {e}")
                continue
        offset += BATCH_SIZE
    logger.info(f"Migration 041: SCA cve_id rebackfill updated {total_updated} rows")


def upgrade():
    insp = inspect(_get_engine())
    # Pre-req: columns must exist (migration 040 added them). Guard for
    # fresh test DBs where 040 ran before 041.
    if not insp.has_table("project_vulnerabilities"):
        return
    pv_cols = {c["name"] for c in insp.get_columns("project_vulnerabilities")}
    if "advisory_id" not in pv_cols:
        logger.warning("Migration 041: advisory_id column missing — run migration 040 first")
        return

    with _get_engine().begin() as conn:
        _rebackfill_pv(conn)
        _rebackfill_sca(conn)


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    pass
