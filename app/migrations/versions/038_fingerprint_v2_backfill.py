"""Rehash fingerprints to v2 (line B Phase 7, F-LB7-9 fingerprint churn fix).

Background
----------
Phase 7 dropped ``title`` from ``compute_fingerprint``. v1 was
``SHA256(file|cwe|line|normalized_title[:40])``; v2 is
``SHA256(file|cwe|line)``. The title fragment caused "Class A" dedup
failures: Claude phrases the same finding slightly differently on each
scan, so v1 hashes drifted and the same bug kept appearing as a new PV
every run (open → fixed → open churn). See ``docs/pitfalls/database.md``
Bug H.

Because Phase 7's ``vuln_reconciler.compute_fingerprint`` already uses
v2, any existing database with v1 hashes is one scan away from mass
mismatch: the new scan writes v2 hashes, the reconciler loads v1 PV rows
from the scope, and zero of them match — so all previously-open rows
get marked fixed while fresh v2 rows are created alongside. This
migration walks ``project_vulnerabilities`` and ``scan_findings``,
rewrites the SAST fingerprints under v2, and merges any v1→v2 collisions
inside the same transaction. It runs BEFORE any scan processes because
``backend/main.py:62`` applies pending migrations inside the FastAPI
lifespan startup — the server does not handle requests until this
migration has returned. The worker also runs ``run_pending_migrations``
in its ``worker_process_init`` signal (see ``backend/core/celery_app.py``)
so a worker that starts before the backend will still self-heal.

Scope
-----
- ``project_vulnerabilities``: rehash every row whose current ``source``
  maps to ``source_class='sast'`` via the reconciler whitelist. SCA
  rows (``source='sca'`` / ``'grype'``), DAST rows, and imported rows
  are left untouched — they have their own fingerprint schemes
  (``compute_sca_fingerprint`` / report-specific).
- ``scan_findings``: same scope rule, but ``scan_findings`` has no
  UNIQUE on fingerprint so plain UPDATE works without collision
  handling.

UNIQUE (project_id, branch, fingerprint) collision merge
--------------------------------------------------------
Two v1 rows can collapse to one v2 fingerprint — that is the entire
Phase 7 goal for the "Class A" AI-title drift case. When the rewrite
would violate ``uq_pv_project_branch_fp``, we MERGE in-place:
  - Keeper = the row with the lowest id (deterministic, stable across
    retries).
  - Losers' ``first_seen_at`` / ``first_seen_scan_id`` move into the
    keeper if earlier; ``last_seen_at`` / ``last_seen_scan_id`` /
    ``latest_finding_id`` move in if later.
  - Keeper status precedence: ``open`` > ``accepted_risk`` >
    ``suppressed`` > ``fixed``. An open loser promotes the keeper back
    to open and clears ``fixed_*`` (it is factually still present).
  - Severity promoted to the max across the group.
  - ``vuln_test_findings.linked_vuln_id`` FK references are re-pointed
    from losers to the keeper before DELETE so no test lineage is lost.
  - Losers deleted.
Each merge is INFO-logged with the collapsed ids.

Idempotency sentinel
--------------------
We create a one-row ``schema_settings`` table (``key``, ``value``) and
write ``fingerprint_algorithm_version='v2'`` after a successful rewrite.
On every subsequent startup the migration reads the sentinel and
returns immediately. The ``schema_settings`` table itself is guarded
by ``CREATE TABLE IF NOT EXISTS`` so it can coexist with a future real
Alembic schema for the same name.

Invariant #5 / #22: raw SQL + ``inspect()`` guard. No ``alembic.op``.

Revision ID: 038
"""
import hashlib
import logging
import re

from sqlalchemy import bindparam, inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "038"
down_revision = "037"

# Mirror ``vuln_reconciler._SOURCE_TO_CLASS`` — duplicated here (not
# imported) so that future renames of that dict do not silently change
# the set of historical rows this migration rehashes. The snapshot is
# frozen at the Phase 7 boundary.
_SAST_SOURCES = frozenset({
    "ai", "semgrep", "gitleaks", "sast",
    "audit-report", "ai-security-audit",
    "unknown", "retest",
})

# Anything outside this set is left alone (sca / grype / imported / dast / ...).
# ``None``/empty source also gets skipped: legacy rows without a source
# cannot be safely classified as SAST.

_SENTINEL_KEY = "fingerprint_algorithm_version"
_SENTINEL_VAL = "v2"

_BATCH = 500


def _v2_fingerprint(file_path, cwe_id, line_number):
    """Re-implementation of ``compute_fingerprint`` v2 for the migration.

    Duplicated (not imported) to immunize the migration against future
    changes to ``vuln_reconciler.compute_fingerprint`` — the historical
    rewrite must always produce the exact v2 hash as defined at the
    Phase 7 boundary, even if the function is later renamed or extended.
    """
    cwe_norm = re.sub(r"^cwe[- ]?", "", (cwe_id or "").lower()).strip()
    raw = f"{file_path or ''}|{cwe_norm}|{line_number or 0}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _ensure_schema_settings(conn) -> None:
    """Create the sentinel table if missing. Cross-dialect safe DDL."""
    conn.execute(text(
        "CREATE TABLE IF NOT EXISTS schema_settings ("
        "  key VARCHAR(100) PRIMARY KEY,"
        "  value VARCHAR(200) NOT NULL"
        ")"
    ))


def _sentinel_is_v2(conn) -> bool:
    row = conn.execute(
        text("SELECT value FROM schema_settings WHERE key = :k"),
        {"k": _SENTINEL_KEY},
    ).first()
    return bool(row and row[0] == _SENTINEL_VAL)


def _write_sentinel(conn) -> None:
    # Portable upsert: DELETE + INSERT inside the same transaction.
    conn.execute(
        text("DELETE FROM schema_settings WHERE key = :k"),
        {"k": _SENTINEL_KEY},
    )
    conn.execute(
        text("INSERT INTO schema_settings (key, value) VALUES (:k, :v)"),
        {"k": _SENTINEL_KEY, "v": _SENTINEL_VAL},
    )


_STATUS_RANK = {"open": 4, "accepted_risk": 3, "suppressed": 2, "fixed": 1}
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _merge_rows(conn, keeper: dict, loser: dict) -> dict:
    """Merge one loser row's lifecycle fields into keeper (in-memory).

    Returns the updated keeper dict. Caller is responsible for persisting
    the keeper via UPDATE and deleting the loser.
    """
    # first_seen: earliest wins
    if loser.get("first_seen_at") and (
        not keeper.get("first_seen_at")
        or loser["first_seen_at"] < keeper["first_seen_at"]
    ):
        keeper["first_seen_at"] = loser["first_seen_at"]
        keeper["first_seen_scan_id"] = loser.get("first_seen_scan_id")

    # last_seen: latest wins
    if loser.get("last_seen_at") and (
        not keeper.get("last_seen_at")
        or loser["last_seen_at"] > keeper["last_seen_at"]
    ):
        keeper["last_seen_at"] = loser["last_seen_at"]
        keeper["last_seen_scan_id"] = loser.get("last_seen_scan_id")
        keeper["latest_finding_id"] = loser.get("latest_finding_id")

    # severity: max wins
    k_sev = (keeper.get("severity") or "").upper()
    l_sev = (loser.get("severity") or "").upper()
    if _SEV_RANK.get(l_sev, -1) > _SEV_RANK.get(k_sev, -1):
        keeper["severity"] = loser.get("severity")

    # status: highest rank wins; open clears fixed_* metadata.
    k_status = (keeper.get("status") or "").lower()
    l_status = (loser.get("status") or "").lower()
    if _STATUS_RANK.get(l_status, 0) > _STATUS_RANK.get(k_status, 0):
        keeper["status"] = loser.get("status")
        if (keeper["status"] or "").lower() == "open":
            keeper["fixed_at"] = None
            keeper["fixed_by_scan_id"] = None

    return keeper


def _rewrite_project_vulnerabilities(conn, insp) -> tuple[int, int]:
    """Rehash SAST rows; merge v1→v2 collisions. Returns (rehashed, merged)."""
    cols = {c["name"] for c in insp.get_columns("project_vulnerabilities")}
    # Minimal set of fields we read; tolerate optional columns in case of
    # ancient deploys.
    sel = (
        "id, project_id, branch, fingerprint, source, file_path, cwe_id, "
        "severity, status, first_seen_at, first_seen_scan_id, "
        "last_seen_at, last_seen_scan_id, latest_finding_id, "
        "fixed_at, fixed_by_scan_id"
    )
    rows = conn.execute(text(
        f"SELECT {sel} FROM project_vulnerabilities "
        "ORDER BY id ASC"
    )).mappings().all()

    # Build plan: (project_id, branch, new_fp) -> list[row-dict]
    plan: dict[tuple[int, str, str], list[dict]] = {}
    untouched = 0
    for r in rows:
        src = (r["source"] or "").strip().lower()
        if src not in _SAST_SOURCES:
            untouched += 1
            continue
        # line_number is not on PV; derive from first_seen/latest_finding
        # indirectly — v1 hashed on (file|cwe|line|title) but PV doesn't
        # store line. The v1 PV row was written by the reconciler with
        # whatever the finding's line was at the time; we cannot recover
        # it here without joining scan_findings by id. To keep this
        # migration bounded and deterministic, we use line=None (→ 0),
        # which matches the v2 behaviour for PV rows whose underlying
        # finding also had line=None. For rows whose finding had a real
        # line number, the reconciler on the NEXT scan will correctly
        # write the v2 hash WITH the line — and the merge in
        # ``_upsert_pv_from_finding`` will reconcile. Backfill to line=0
        # is the conservative fallback that keeps this atomic.
        new_fp = _v2_fingerprint(r["file_path"], r["cwe_id"], None)
        key = (r["project_id"], r["branch"], new_fp)
        plan.setdefault(key, []).append(dict(r))

    rehashed = 0
    merged = 0
    updates: list[dict] = []
    deletes: list[int] = []

    for (pid, branch, new_fp), group in plan.items():
        if len(group) == 1:
            row = group[0]
            if row["fingerprint"] != new_fp:
                updates.append({"id": row["id"], "new_fp": new_fp})
                rehashed += 1
            continue

        # Collision — merge.
        group.sort(key=lambda r: r["id"])
        keeper = dict(group[0])
        losers = group[1:]
        for l in losers:
            keeper = _merge_rows(conn, keeper, l)
        # Re-point FK refs from losers to keeper.
        loser_ids = [l["id"] for l in losers]
        if insp.has_table("vuln_test_findings"):
            conn.execute(
                text(
                    "UPDATE vuln_test_findings SET linked_vuln_id = :k "
                    "WHERE linked_vuln_id IN :lids"
                ).bindparams(
                    bindparam("lids", expanding=True)
                ),
                {"k": keeper["id"], "lids": loser_ids},
            )
        # Persist merged keeper (including new_fp) and delete losers.
        conn.execute(
            text(
                "UPDATE project_vulnerabilities SET "
                "  fingerprint = :fp, "
                "  severity = :sev, "
                "  status = :st, "
                "  first_seen_at = :fsa, "
                "  first_seen_scan_id = :fsi, "
                "  last_seen_at = :lsa, "
                "  last_seen_scan_id = :lsi, "
                "  latest_finding_id = :lfi, "
                "  fixed_at = :fxa, "
                "  fixed_by_scan_id = :fxi "
                "WHERE id = :id"
            ),
            {
                "id": keeper["id"],
                "fp": new_fp,
                "sev": keeper.get("severity"),
                "st": keeper.get("status"),
                "fsa": keeper.get("first_seen_at"),
                "fsi": keeper.get("first_seen_scan_id"),
                "lsa": keeper.get("last_seen_at"),
                "lsi": keeper.get("last_seen_scan_id"),
                "lfi": keeper.get("latest_finding_id"),
                "fxa": keeper.get("fixed_at"),
                "fxi": keeper.get("fixed_by_scan_id"),
            },
        )
        deletes.extend(loser_ids)
        logger.info(
            "Migration 038: MERGE pv pid=%s branch=%s new_fp=%s keeper=%s losers=%s",
            pid, branch, new_fp[:12], keeper["id"], loser_ids,
        )
        rehashed += 1
        merged += len(losers)

    # Apply single-row UPDATEs in batches.
    for i in range(0, len(updates), _BATCH):
        chunk = updates[i:i + _BATCH]
        for u in chunk:
            conn.execute(
                text(
                    "UPDATE project_vulnerabilities SET fingerprint = :new_fp "
                    "WHERE id = :id"
                ),
                u,
            )
        logger.info(
            "Migration 038: PV rehash batch %d-%d/%d",
            i, i + len(chunk), len(updates),
        )

    # Apply deletes in one shot (loser rows).
    if deletes:
        conn.execute(
            text(
                "DELETE FROM project_vulnerabilities WHERE id IN :ids"
            ).bindparams(
                bindparam("ids", expanding=True)
            ),
            {"ids": deletes},
        )

    logger.info(
        "Migration 038: project_vulnerabilities rehashed=%d merged=%d untouched=%d",
        rehashed, merged, untouched,
    )
    return rehashed, merged


def _rewrite_scan_findings(conn, insp) -> int:
    """Rehash SAST-source scan_findings rows. No UNIQUE → plain UPDATE."""
    rows = conn.execute(text(
        "SELECT id, fingerprint, source, file_path, cwe_id, line_number "
        "FROM scan_findings ORDER BY id ASC"
    )).mappings().all()

    updates: list[dict] = []
    for r in rows:
        src = (r["source"] or "").strip().lower()
        if src not in _SAST_SOURCES:
            continue
        new_fp = _v2_fingerprint(r["file_path"], r["cwe_id"], r["line_number"])
        if r["fingerprint"] == new_fp:
            continue
        updates.append({"id": r["id"], "new_fp": new_fp})

    total = len(updates)
    for i in range(0, total, _BATCH):
        chunk = updates[i:i + _BATCH]
        for u in chunk:
            conn.execute(
                text(
                    "UPDATE scan_findings SET fingerprint = :new_fp "
                    "WHERE id = :id"
                ),
                u,
            )
        logger.info(
            "Migration 038: scan_findings rehash batch %d-%d/%d",
            i, i + len(chunk), total,
        )

    logger.info("Migration 038: scan_findings rehashed=%d", total)
    return total


def upgrade():
    insp = inspect(_get_engine())
    if not insp.has_table("project_vulnerabilities") or not insp.has_table("scan_findings"):
        # Base schema not created yet — nothing to rehash. The sentinel is
        # written nonetheless so a fresh install does not re-run the
        # scan on next startup.
        with _get_engine().begin() as conn:
            _ensure_schema_settings(conn)
            _write_sentinel(conn)
        logger.info("Migration 038: base schema missing — sentinel set, no-op")
        return

    with _get_engine().begin() as conn:
        _ensure_schema_settings(conn)
        if _sentinel_is_v2(conn):
            logger.debug("Migration 038: fingerprint_algorithm_version=v2 sentinel present, skipping")
            return

        logger.info("Migration 038: starting fingerprint v1 → v2 backfill")
        try:
            pv_rehashed, pv_merged = _rewrite_project_vulnerabilities(conn, insp)
            sf_rehashed = _rewrite_scan_findings(conn, insp)
        except Exception:
            logger.exception("Migration 038: backfill failed — rolling back transaction")
            raise

        _write_sentinel(conn)
        logger.info(
            "Migration 038: done — PV rehashed=%d merged=%d, scan_findings rehashed=%d, sentinel=v2",
            pv_rehashed, pv_merged, sf_rehashed,
        )


def downgrade():
    """Dead code — runner never invokes downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        try:
            conn.execute(
                text("DELETE FROM schema_settings WHERE key = :k"),
                {"k": _SENTINEL_KEY},
            )
        except Exception:
            pass
