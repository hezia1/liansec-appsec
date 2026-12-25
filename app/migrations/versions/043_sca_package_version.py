"""Add ``package_version`` to ``scan_findings`` and ``project_vulnerabilities``
(PR-H — Bug #2 PV Version Dimension).

Background
----------
Prior to PR-H, ``compute_sca_fingerprint(cve_id, package_name)`` did not include
``package_version``. This caused same-CVE different-version vulnerabilities to
collapse into one PV row (14 observed instead of 19). The fix:

1. Add ``package_version`` column to both ScanFinding and PV tables.
2. Backfill from grype raw_json (ScanFinding) and SBOMComponent (PV).
3. Split merged PV rows — one PV per unique version — restoring lost data.
4. Rehash ALL grype/SCA PV and ScanFinding fingerprints to include version.

The new fingerprint format is ``SHA256(cve_id|package_name|package_version)``.
Even with ``package_version=""``, the trailing pipe makes the hash different
from the old format ``SHA256(cve_id|package_name)``. Hence ALL grype/SCA rows
must be rehashed (including those without a version).

Fingerprint rehashing uses ``cve_id or advisory_id`` to match the reconciler's
``_id_for_fp`` logic (some grype findings only have advisory_id, e.g. GHSA-xxx).

Invariant #5 / #22: raw SQL + ``inspect()`` idempotent guard, no ``alembic.op``.
Python row-level processing for data backfill (SQLite + PG compatible).

Revision ID: 043
"""
import hashlib
import json
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


def _session_local():
    from backend.core.database import SessionLocal
    return SessionLocal


logger = logging.getLogger(__name__)

revision = "043"
down_revision = "042"

BATCH_SIZE = 500


def _compute_sca_fingerprint(cve_id: str, package_name: str, package_version: str = "") -> str:
    """Standalone copy of compute_sca_fingerprint for migration use.

    Must mirror backend.services.vuln_reconciler.compute_sca_fingerprint exactly.
    """
    raw = f"{cve_id or ''}|{package_name or ''}|{package_version or ''}"
    return hashlib.sha256(raw.encode()).hexdigest()


def upgrade():
    insp = inspect(_get_engine())

    # ── Phase 1: Add columns (idempotent) ────────────────────────────
    for table in ("scan_findings", "project_vulnerabilities"):
        if not insp.has_table(table):
            logger.info(f"Migration 043: {table} table missing, skip")
            return

    sf_cols = {c["name"] for c in insp.get_columns("scan_findings")}
    pv_cols = {c["name"] for c in insp.get_columns("project_vulnerabilities")}

    with _get_engine().begin() as conn:
        if "package_version" not in sf_cols:
            conn.execute(text(
                "ALTER TABLE scan_findings ADD COLUMN package_version VARCHAR(100)"
            ))
            logger.info("Migration 043: added scan_findings.package_version")
        if "package_version" not in pv_cols:
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities ADD COLUMN package_version VARCHAR(100)"
            ))
            logger.info("Migration 043: added project_vulnerabilities.package_version")

    # ── Phase 2: Backfill ScanFinding.package_version from raw_json ──
    db = _session_local()()
    try:
        count = 0
        rows = (
            db.execute(text(
                "SELECT id, raw_json FROM scan_findings "
                "WHERE source = 'grype' AND package_version IS NULL"
            ))
            .mappings()
            .all()
        )
        for row in rows:
            try:
                raw = json.loads(row["raw_json"]) if row["raw_json"] else {}
                version = raw.get("artifact", {}).get("version", "") or ""
            except (json.JSONDecodeError, TypeError):
                version = ""
            db.execute(text(
                "UPDATE scan_findings SET package_version = :ver WHERE id = :id"
            ), {"ver": version, "id": row["id"]})
            count += 1
            if count % BATCH_SIZE == 0:
                db.commit()
                logger.info(f"Migration 043 Phase 2: backfilled {count} ScanFinding rows")
        db.commit()
        logger.info(f"Migration 043 Phase 2: backfilled {count} ScanFinding rows total")

        # ── Phase 3: Backfill PV.package_version from ScanFinding ────
        # Preliminary backfill — Phase 4 will override for split rows.
        count = 0
        rows = (
            db.execute(text(
                "SELECT pv.id AS pv_id, first_sf.ver AS ver "
                "FROM project_vulnerabilities pv "
                "JOIN LATERAL ("
                "  SELECT sf.package_version AS ver "
                "  FROM scan_findings sf "
                "  WHERE sf.fingerprint = pv.fingerprint "
                "  AND sf.source = 'grype' "
                "  AND sf.package_version IS NOT NULL "
                "  AND sf.package_version != '' "
                "  ORDER BY sf.id LIMIT 1"
                ") first_sf ON true "
                "WHERE pv.source IN ('grype') "
                "AND pv.package_version IS NULL"
            ))
            .mappings()
            .all()
        )
        for row in rows:
            db.execute(text(
                "UPDATE project_vulnerabilities SET package_version = :ver WHERE id = :id"
            ), {"ver": row["ver"], "id": row["pv_id"]})
            count += 1
            if count % BATCH_SIZE == 0:
                db.commit()
        db.commit()
        logger.info(f"Migration 043 Phase 3: backfilled {count} PV rows")

        # ── Phase 4+5: Split merged PV rows + rehash fingerprints ───
        # Find merged PVs: same old fingerprint, multiple different versions.
        # Must compute new fingerprint BEFORE insert to avoid UNIQUE constraint
        # collision on (project_id, branch, fingerprint).
        merged = (
            db.execute(text(
                "SELECT pv.id, pv.fingerprint AS old_fp, pv.project_id, pv.branch, "
                "  pv.status, pv.severity, pv.title, pv.file_path, pv.cwe_id, "
                "  pv.cve_id, pv.advisory_id, pv.package_name, pv.source, "
                "  pv.scan_type, pv.skill_used, pv.pr_id, pv.source_class, "
                "  pv.suppressed_by, pv.suppressed_at, pv.suppressed_reason, "
                "  pv.adjusted_severity, pv.adjust_reason, pv.adjusted_by, pv.adjusted_at, "
                "  pv.first_seen_scan_id, pv.first_seen_at, "
                "  pv.last_seen_scan_id, pv.last_seen_at, "
                "  pv.fixed_by_scan_id, pv.fixed_at, pv.latest_finding_id, "
                "  pv.created_at, pv.updated_at "
                "FROM project_vulnerabilities pv "
                "WHERE pv.source IN ('grype', 'sca') "
                "AND pv.package_version IS NOT NULL "
                "AND pv.package_version != '' "
                "AND pv.id IN ("
                "  SELECT pv2.id FROM project_vulnerabilities pv2 "
                "  JOIN scan_findings sf ON pv2.fingerprint = sf.fingerprint "
                "  WHERE pv2.source IN ('grype', 'sca') "
                "  AND sf.source = 'grype' "
                "  GROUP BY pv2.id "
                "  HAVING COUNT(DISTINCT sf.package_version) > 1"
                ")"
            ))
            .mappings()
            .all()
        )

        split_count = 0
        for pv_row in merged:
            # Get distinct versions for this merged PV
            versions = [
                r["ver"]
                for r in db.execute(text(
                    "SELECT DISTINCT sf.package_version AS ver "
                    "FROM scan_findings sf "
                    "WHERE sf.fingerprint = :fp AND sf.source = 'grype' "
                    "AND sf.package_version IS NOT NULL "
                    "ORDER BY sf.package_version"
                ), {"fp": pv_row["old_fp"]}).mappings().all()
                if r["ver"]
            ]
            if len(versions) <= 1:
                continue

            _id = pv_row["cve_id"] or pv_row["advisory_id"] or ""
            _pkg = pv_row["package_name"] or ""

            # Update original PV with first version + new fingerprint
            first_ver = versions[0]
            new_fp = _compute_sca_fingerprint(_id, _pkg, first_ver)
            db.execute(text(
                "UPDATE project_vulnerabilities SET "
                "  package_version = :ver, fingerprint = :new_fp "
                "WHERE id = :id"
            ), {"ver": first_ver, "new_fp": new_fp, "id": pv_row["id"]})

            # Clone for each additional version
            for ver in versions[1:]:
                clone_fp = _compute_sca_fingerprint(_id, _pkg, ver)
                suppressed_reason = pv_row["suppressed_reason"]
                if suppressed_reason:
                    suppressed_reason = f"[Auto-split from PV#{pv_row['id']}] {suppressed_reason}"

                db.execute(text(
                    "INSERT INTO project_vulnerabilities ("
                    "  project_id, branch, fingerprint, status, severity, title, "
                    "  file_path, cwe_id, cve_id, advisory_id, package_name, "
                    "  package_version, source, scan_type, skill_used, pr_id, "
                    "  source_class, suppressed_by, suppressed_at, suppressed_reason, "
                    "  adjusted_severity, adjust_reason, adjusted_by, adjusted_at, "
                    "  first_seen_scan_id, first_seen_at, "
                    "  last_seen_scan_id, last_seen_at, "
                    "  fixed_by_scan_id, fixed_at, latest_finding_id, "
                    "  created_at, updated_at"
                    ") VALUES ("
                    "  :project_id, :branch, :fingerprint, :status, :severity, "
                    "  :title, :file_path, :cwe_id, :cve_id, :advisory_id, "
                    "  :package_name, :package_version, :source, :scan_type, "
                    "  :skill_used, :pr_id, :source_class, :suppressed_by, "
                    "  :suppressed_at, :suppressed_reason, "
                    "  :adjusted_severity, :adjust_reason, :adjusted_by, :adjusted_at, "
                    "  :first_seen_scan_id, :first_seen_at, "
                    "  :last_seen_scan_id, :last_seen_at, :fixed_by_scan_id, "
                    "  :fixed_at, :latest_finding_id, :created_at, :updated_at"
                    ")"
                ), {
                    "project_id": pv_row["project_id"],
                    "branch": pv_row["branch"],
                    "fingerprint": clone_fp,
                    "status": pv_row["status"],
                    "severity": pv_row["severity"],
                    "title": pv_row["title"],
                    "file_path": pv_row["file_path"],
                    "cwe_id": pv_row["cwe_id"],
                    "cve_id": pv_row["cve_id"],
                    "advisory_id": pv_row["advisory_id"],
                    "package_name": pv_row["package_name"],
                    "package_version": ver,
                    "source": pv_row["source"],
                    "scan_type": pv_row["scan_type"],
                    "skill_used": pv_row["skill_used"],
                    "pr_id": pv_row["pr_id"],
                    "source_class": pv_row["source_class"],
                    "suppressed_by": pv_row["suppressed_by"],
                    "suppressed_at": pv_row["suppressed_at"],
                    "suppressed_reason": suppressed_reason,
                    "adjusted_severity": pv_row["adjusted_severity"],
                    "adjust_reason": pv_row["adjust_reason"],
                    "adjusted_by": pv_row["adjusted_by"],
                    "adjusted_at": pv_row["adjusted_at"],
                    "first_seen_scan_id": pv_row["first_seen_scan_id"],
                    "first_seen_at": pv_row["first_seen_at"],
                    "last_seen_scan_id": pv_row["last_seen_scan_id"],
                    "last_seen_at": pv_row["last_seen_at"],
                    "fixed_by_scan_id": pv_row["fixed_by_scan_id"],
                    "fixed_at": pv_row["fixed_at"],
                    "latest_finding_id": pv_row["latest_finding_id"],
                    "created_at": pv_row["created_at"],
                    "updated_at": pv_row["updated_at"],
                })
                split_count += 1

            if split_count % BATCH_SIZE == 0:
                db.commit()
                logger.info(f"Migration 043 Phase 4+5: split {split_count} PV rows")

        db.commit()
        logger.info(f"Migration 043 Phase 4+5: split {split_count} PV rows total")

        # Rehash ALL non-split grype/SCA PVs (including those without version)
        rehash_count = 0
        rows = (
            db.execute(text(
                "SELECT id, cve_id, advisory_id, package_name, package_version "
                "FROM project_vulnerabilities "
                "WHERE source IN ('grype', 'sca')"
            ))
            .mappings()
            .all()
        )
        for row in rows:
            _id = row["cve_id"] or row["advisory_id"] or ""
            _pkg = row["package_name"] or ""
            _ver = row["package_version"] or ""
            new_fp = _compute_sca_fingerprint(_id, _pkg, _ver)
            db.execute(text(
                "UPDATE project_vulnerabilities SET fingerprint = :fp WHERE id = :id"
            ), {"fp": new_fp, "id": row["id"]})
            rehash_count += 1
            if rehash_count % BATCH_SIZE == 0:
                db.commit()
        db.commit()
        logger.info(f"Migration 043 Phase 5: rehashed {rehash_count} PV rows")

        # ── Phase 5b: Rehash all grype ScanFinding fingerprints ─────
        sf_rehash = 0
        rows = (
            db.execute(text(
                "SELECT id, cve_id, advisory_id, package_name, package_version "
                "FROM scan_findings "
                "WHERE source = 'grype'"
            ))
            .mappings()
            .all()
        )
        for row in rows:
            _id = row["cve_id"] or row["advisory_id"] or ""
            _pkg = row["package_name"] or ""
            _ver = row["package_version"] or ""
            new_fp = _compute_sca_fingerprint(_id, _pkg, _ver)
            db.execute(text(
                "UPDATE scan_findings SET fingerprint = :fp WHERE id = :id"
            ), {"fp": new_fp, "id": row["id"]})
            sf_rehash += 1
            if sf_rehash % BATCH_SIZE == 0:
                db.commit()
        db.commit()
        logger.info(f"Migration 043 Phase 5b: rehashed {sf_rehash} ScanFinding rows")

        # ── Phase 6: Backfill source='sca' PV version from SBOM ──────
        sca_count = 0
        try:
            rows = (
                db.execute(text(
                    "SELECT pv.id AS pv_id, sbc.version AS ver "
                    "FROM project_vulnerabilities pv "
                    "JOIN sca_vulnerabilities sv ON pv.cve_id = sv.cve_id "
                    "JOIN sbom_components sbc ON sv.sbom_component_id = sbc.id "
                    "WHERE pv.source = 'sca' "
                    "AND (pv.package_version IS NULL OR pv.package_version = '') "
                    "AND sbc.version IS NOT NULL AND sbc.version != ''"
                ))
                .mappings()
                .all()
            )
            for row in rows:
                # Also rehash with version
                pv = db.execute(text(
                    "SELECT cve_id, advisory_id, package_name FROM project_vulnerabilities WHERE id = :id"
                ), {"id": row["pv_id"]}).mappings().first()
                if pv:
                    _id = pv["cve_id"] or pv.get("advisory_id") or ""
                    _pkg = pv["package_name"] or ""
                    new_fp = _compute_sca_fingerprint(_id, _pkg, row["ver"])
                    db.execute(text(
                        "UPDATE project_vulnerabilities SET "
                        "  package_version = :ver, fingerprint = :fp WHERE id = :id"
                    ), {"ver": row["ver"], "fp": new_fp, "id": row["pv_id"]})
                    sca_count += 1
            db.commit()
            logger.info(f"Migration 043 Phase 6: backfilled {sca_count} SCA PV rows")
        except Exception as e:
            logger.warning(f"Migration 043 Phase 6: SCA backfill skipped ({e})")
            db.rollback()

    finally:
        db.close()


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        for table, col in [
            ("project_vulnerabilities", "package_version"),
            ("scan_findings", "package_version"),
        ]:
            try:
                conn.execute(text(f"ALTER TABLE {table} DROP COLUMN {col}"))
            except Exception:
                pass
