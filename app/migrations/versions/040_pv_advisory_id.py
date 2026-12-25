"""Add ``project_vulnerabilities.advisory_id`` + ``sca_vulnerabilities.advisory_id``
+ ``scan_findings.advisory_id`` (PR-AB — grype CVE/GHSA separation + fingerprint
collision fix).

Background
----------
Grype's primary vulnerability id for npm/pypi/ruby ecosystems is a GitHub
Security Advisory (``GHSA-*``), not a CVE. The CVE alias is in the grype JSON
at ``vulnerability.relatedVulnerabilities[].id`` but ``grype_plugin.py`` and
``sbom_service.py`` historically stored the primary id directly into
``cve_id``. Users saw ``GHSA-r5fr-rjxr-66jc`` on the main vulnerability list
instead of ``CVE-2020-8203``.

Additionally, the fingerprint caller at ``vuln_reconciler.py:280`` passed
grype findings (with ``file_path=''``, ``cwe_id=None``, ``line_number=None``)
through ``compute_fingerprint`` which collapsed all CVEs in a lockfile to one
fingerprint — N real CVEs → 1 PV row. PR-AB fixes both at the caller by
switching to ``compute_sca_fingerprint(cve_id, package_name)`` for grype
findings. The cleanup DELETE at the end of this migration removes legacy
collapsed rows so the next scan creates N distinct rows.

Schema change
-------------
- ``project_vulnerabilities.advisory_id VARCHAR(50) NULL``
- ``sca_vulnerabilities.advisory_id VARCHAR(50) NULL``
- ``scan_findings.advisory_id VARCHAR(50) NULL`` — thread from plugin into
  reconciler via direct attribute access (no raw_json re-parse at read time).

Backfill
--------
For PV rows, join through ``latest_finding_id → scan_findings.raw_json`` and
extract CVE / advisory from ``relatedVulnerabilities``. Python-side batching
(500/page) because JSON parse needs Python. Malformed rows are skipped.

For SCA rows, parse ``raw_match`` directly (SCAVulnerability stores grype
JSON in ``raw_match``, not ``raw_json``).

``scan_findings.advisory_id`` is not backfilled — historical ScanFinding
rows do not need it (reconciler already ran against them via the buggy
path; PV backfill covers that data). Going forward the plugin writes it
directly on insert.

Legacy row cleanup
------------------
After the backfill, DELETE all ``project_vulnerabilities`` rows with
``source='grype' AND (file_path='' OR NULL) AND cwe_id IS NULL AND
line_number IS NULL AND fixed_at IS NULL`` — these are the
fingerprint-collapsed rows. Next scan recreates them correctly via the new
``compute_sca_fingerprint`` caller path. The ``fixed_at IS NULL`` guard
prevents touching already-fixed historical rows that serve as audit trail.

Invariant #5 / #22: raw SQL + ``inspect()`` guard. No ``alembic.op``.

Revision ID: 040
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

revision = "040"
down_revision = "039"

BATCH_SIZE = 500


def _backfill_pv(conn):
    """Backfill ``project_vulnerabilities.advisory_id`` from ``ScanFinding.raw_json``."""
    offset = 0
    total_updated = 0
    while True:
        rows = conn.execute(text(
            "SELECT pv.id, sf.raw_json "
            "FROM project_vulnerabilities pv "
            "JOIN scan_findings sf ON pv.latest_finding_id = sf.id "
            "WHERE pv.source = 'grype' AND pv.advisory_id IS NULL "
            "  AND sf.raw_json IS NOT NULL "
            "LIMIT :limit OFFSET :offset"
        ), {"limit": BATCH_SIZE, "offset": offset}).fetchall()
        if not rows:
            break
        for row in rows:
            try:
                raw = json.loads(row.raw_json)
                # PR-AB-fix: pass full match dict (has relatedVulnerabilities
                # at top level, sibling of vulnerability)
                cve_id, advisory_id = _extract_grype_ids(raw if isinstance(raw, dict) else {})
                if cve_id or advisory_id:
                    conn.execute(text(
                        "UPDATE project_vulnerabilities SET advisory_id = :adv, "
                        "cve_id = COALESCE(:cve, cve_id) WHERE id = :id"
                    ), {"adv": advisory_id, "cve": cve_id, "id": row.id})
                    total_updated += 1
            except Exception as e:
                logger.warning(f"Migration 040 PV backfill skipped row {row.id}: {e}")
                continue
        offset += BATCH_SIZE
    logger.info(f"Migration 040: PV backfill updated {total_updated} rows")


def _backfill_sca(conn):
    """Backfill ``sca_vulnerabilities.advisory_id`` from ``raw_match``."""
    offset = 0
    total_updated = 0
    while True:
        rows = conn.execute(text(
            "SELECT id, raw_match FROM sca_vulnerabilities "
            "WHERE advisory_id IS NULL AND raw_match IS NOT NULL "
            "LIMIT :limit OFFSET :offset"
        ), {"limit": BATCH_SIZE, "offset": offset}).fetchall()
        if not rows:
            break
        for row in rows:
            try:
                raw = json.loads(row.raw_match)
                # PR-AB-fix: pass full match dict
                cve_id, advisory_id = _extract_grype_ids(raw if isinstance(raw, dict) else {})
                if cve_id or advisory_id:
                    conn.execute(text(
                        "UPDATE sca_vulnerabilities SET advisory_id = :adv, "
                        "cve_id = COALESCE(NULLIF(:cve, ''), cve_id) WHERE id = :id"
                    ), {"adv": advisory_id, "cve": cve_id or "", "id": row.id})
                    total_updated += 1
            except Exception as e:
                logger.warning(f"Migration 040 SCA backfill skipped row {row.id}: {e}")
                continue
        offset += BATCH_SIZE
    logger.info(f"Migration 040: SCA backfill updated {total_updated} rows")


def _cleanup_collapsed_pv_rows(conn):
    """Delete legacy fingerprint-collapsed grype PV rows (PR-AB C4 fix).

    These rows exist because ``compute_fingerprint`` was called with
    ``(file_path='', cwe_id=None, line_number=None)`` for every grype
    finding before PR-AB fixed the caller. Next scan recreates them
    correctly via the new ``compute_sca_fingerprint`` caller path. Safety
    guard: ``fixed_at IS NULL`` prevents touching historical fixed rows
    that serve as audit trail.
    """
    # ProjectVulnerability does NOT have a line_number column (only
    # ScanFinding does). (file_path='', cwe_id IS NULL) is specific enough
    # to match the collapsed-row signature without false positives.
    result = conn.execute(text(
        "DELETE FROM project_vulnerabilities "
        "WHERE source = 'grype' "
        "  AND (file_path = '' OR file_path IS NULL) "
        "  AND cwe_id IS NULL "
        "  AND fixed_at IS NULL"
    ))
    logger.info(f"Migration 040: cleanup deleted {result.rowcount} collapsed grype PV rows")


def upgrade():
    insp = inspect(_get_engine())

    pv_cols = (
        {c["name"] for c in insp.get_columns("project_vulnerabilities")}
        if insp.has_table("project_vulnerabilities") else set()
    )
    sca_cols = (
        {c["name"] for c in insp.get_columns("sca_vulnerabilities")}
        if insp.has_table("sca_vulnerabilities") else set()
    )
    sf_cols = (
        {c["name"] for c in insp.get_columns("scan_findings")}
        if insp.has_table("scan_findings") else set()
    )

    need_pv = "advisory_id" not in pv_cols
    need_sca = "advisory_id" not in sca_cols
    need_sf = "advisory_id" not in sf_cols

    if not need_pv and not need_sca and not need_sf:
        return

    with _get_engine().begin() as conn:
        if need_pv:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN advisory_id VARCHAR(50)"
            ))
            logger.info("Migration 040: added project_vulnerabilities.advisory_id")
        if need_sca:
            conn.execute(text(
                "ALTER TABLE sca_vulnerabilities ADD COLUMN advisory_id VARCHAR(50)"
            ))
            logger.info("Migration 040: added sca_vulnerabilities.advisory_id")
        if need_sf:
            conn.execute(text(
                "ALTER TABLE scan_findings ADD COLUMN advisory_id VARCHAR(50)"
            ))
            logger.info("Migration 040: added scan_findings.advisory_id")

        # Backfill historical rows so the UI shows CVEs retroactively.
        if need_pv:
            _backfill_pv(conn)
        if need_sca:
            _backfill_sca(conn)

        # Cleanup legacy collapsed grype rows (only runs on first upgrade).
        if need_pv:
            _cleanup_collapsed_pv_rows(conn)


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        for table in ("project_vulnerabilities", "sca_vulnerabilities", "scan_findings"):
            try:
                conn.execute(text(f"ALTER TABLE {table} DROP COLUMN advisory_id"))
            except Exception:
                pass
