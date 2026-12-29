"""Vulnerability lifecycle reconciliation engine.

After each scan completes, reconcile findings against the project's
known vulnerabilities for the target branch.

**6-tuple authoritative scope** (line B Phase 7 — Invariant #23):

Full and PR scans can only mark-as-fixed PV rows that share the same
``(project_id, branch, skill_used, source_class, pr_id, source)`` as the
current scan. ``pr_id`` is ``NULL`` for full mode and a concrete pull
request id for PR mode. This prevents cross-scope mass-orphan bugs:

- An AI scan on ``main`` will not kill SCA rows.
- A ``sca`` scan will not kill ``ai`` rows (or vice versa).
- Two different skills on the same branch each own an independent scope.
- Two PRs on the same branch do not interfere with each other.
- A full scan on ``main`` will not touch PR-scoped rows.
- Each detector (``ai`` / ``semgrep`` / ``gitleaks`` / ``grype``) owns an
  independent sweep scope — a ``both`` scan no longer forces AI and
  Semgrep findings of the same bug into one PV.

Phase 7 rationale for ``source`` (identity noun) instead of ``scan_type``
(action noun): ``scan_type`` describes "what this scan ran" (sast/sca/both);
``source`` describes "who found this finding" (ai/semgrep/grype/...). Using
the action name in the identity scope was a category error — two scans
with different ``scan_type`` could detect the same AI finding yet never
merge because the 4-tuple mismatched. The 6-tuple fixes that. ``PV.scan_type``
is kept as a stale audit column but is no longer in the identity scope.

Additionally, **legacy rows with NULL scope fields are dedup-only** — they
are never marked fixed by any reconciler sweep (because their scope is
unknown and assuming them into the current sweep would sweep them out on
the first scan after migration 033). Backfill (running before 034)
populates their columns so they rejoin regular lifecycle.

Full/PR scans partition ``scan_fps`` by ``source`` and run one mark-fixed
sweep per source bucket (F-LB2-4 / Phase 7). A single cross-source sweep
would mass-orphan every source that was absent from *this* scan's output.

Incremental modes (diff/file/supplementary/retest) can still create or
update PVs but may **never** change the 6-tuple scope of a row they hit
(F-LB-11): mutating scope on a hit would make the full reconciler lose
track of that row the next time it runs.

**AI silent failure defense** (Phase 7 / F-LB7-8): ``run_ai_scan`` returns
``{"error": ..., "findings": []}`` on failure without raising, so the
reconciler cannot assume "empty ai bucket" means "no AI bugs". Layer 1 in
``backend/tasks/scan_task.py`` writes ``ScanTask.ai_scan_succeeded`` with a
strict success judgment. Layer 2 in ``_reconcile_scoped_scan`` reads that
flag directly (no ``getattr`` fallback — fail-loud on schema regression)
before sweeping an empty ``source='ai'`` bucket.
"""

import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Query, Session

from backend.services.result_integrity import import_gaps, package_identity, severity_order

from backend.db.models import (
    ProjectVulnerability, SCAVulnerability, SBOMComponent, ProjectSBOM,
    ScanFinding, ScanTask, VulnSnapshot,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReconcileResult:
    new_count: int
    fixed_count: int
    open_total: int
    active_vulnerability_ids: tuple[int, ...]


# ---------------------------------------------------------------------------
# 6-tuple scope helpers (Invariant #23 — Phase 7)
# ---------------------------------------------------------------------------

#: Whitelist mapping from finding ``source`` to reconciler ``source_class``.
#: Unknown values default to ``'sast'`` with a warning (see
#: ``compute_source_class``). Keep this list in sync with any new tool
#: plugin that emits a new ``source`` value. Declaration order matters:
#: ``_SWEEP_SOURCES_BY_TASK_ACTION`` (below) references this map at import
#: time via the round-trip guard.
_SOURCE_TO_CLASS: dict[str, str] = {
    # SAST / AI family
    "ai": "sast",
    "semgrep": "sast",
    "gitleaks": "sast",
    "sast": "sast",
    "audit-report": "sast",
    "ai-security-audit": "sast",
    "unknown": "sast",
    "retest": "sast",
    # SCA family
    "grype": "sca",
    "sca": "sca",
    # Imported external reports
    "imported": "imported",
    # DAST / Pentest family
    "dast": "dast",
    "dast-zap": "dast",
    "pentest": "dast",
}


#: Map a ``ScanTask.scan_type`` action value (``sast`` / ``sca`` / ``both``)
#: to the tuple of finding ``source`` values that the scan is authoritative
#: for, even when the scan emits zero findings for that source. Used by
#: ``_reconcile_scoped_scan`` to iterate empty buckets so that an empty
#: ``both`` scan still sweeps absent ``source='grype'`` rows fixed.
#:
#: Q1 decision (Phase 7): ``syft`` and ``trivy`` are **not** in any bucket
#: because ``syft_plugin.py:scan`` returns ``[]`` (only emits SBOM, not
#: findings) and no ``trivy_plugin`` exists. Adding a new source later
#: requires updating this constant + ``_SOURCE_TO_CLASS`` + tests.
#:
#: Note on naming: the key is ``ScanTask.scan_type`` — an action noun
#: describing *what the scan ran*. It is deliberately NOT named
#: ``_SCAN_TYPE_IMPLIED_CLASSES`` / ``_INTENDED_SOURCES_BY_SCAN_TYPE`` to
#: avoid being misread as "uses the DEPRECATED ``ProjectVulnerability.scan_type``
#: column", which Phase 7 removed from the identity scope.
_SWEEP_SOURCES_BY_TASK_ACTION: dict[str, tuple[str, ...]] = {
    "sast": ("ai",),
    "sca":  ("grype",),
    "ai":   ("ai",),
    "tool": ("semgrep", "gitleaks", "grype"),
    "both": ("ai", "semgrep", "gitleaks", "grype"),
}


# Round-trip guard (F-LB7-5 / R2-4): every source in the sweep whitelist
# must also be in ``_SOURCE_TO_CLASS`` so that ``compute_source_class``
# cannot warn-default-to-sast on a source this module itself expects. We
# raise ``RuntimeError`` instead of ``assert`` because ``python -O`` strips
# assertions — the guard must still trip under optimized runs.
_missing_sweep_sources = [
    s
    for bucket in _SWEEP_SOURCES_BY_TASK_ACTION.values()
    for s in bucket
    if s not in _SOURCE_TO_CLASS
]
if _missing_sweep_sources:
    raise RuntimeError(
        "_SWEEP_SOURCES_BY_TASK_ACTION contains sources not in "
        f"_SOURCE_TO_CLASS: {_missing_sweep_sources}"
    )
del _missing_sweep_sources


def compute_source_class(source: str | None) -> str:
    """Map a finding/PV ``source`` string to its reconciler ``source_class``.

    Unknown values default to ``'sast'`` and emit a warning so that new
    tool plugins can be noticed quickly without breaking the pipeline.
    """
    key = (source or "").strip().lower()
    if not key:
        return "sast"
    cls = _SOURCE_TO_CLASS.get(key)
    if cls is None:
        logger.warning(f"unknown source: {source} — defaulting to source_class=sast")
        return "sast"
    return cls


def _pv_scope_filter(
    query: "Query[ProjectVulnerability]",
    *,
    project_id: int,
    branch: str,
    skill_used: str | None,
    source_class: str,
    pr_id: str | None = None,
    source: str,
    exclude_null: bool = True,
) -> "Query[ProjectVulnerability]":
    """Apply the 6-tuple scope filter to a ``ProjectVulnerability`` query.

    Scope fields (Phase 7 — Invariant #23):
      ``(project_id, branch, skill_used, source_class, pr_id, source)``

    ``pr_id`` is only included when non-None (PR mode). When ``pr_id`` is
    None, the query matches rows whose ``pr_id IS NULL`` (full-mode scope).
    ``source`` is a required string equal to the finding ``source`` value
    (``ai``/``semgrep``/``gitleaks``/``grype``/...).

    When ``exclude_null=True`` (the default for mark-fixed sweeps), rows
    with a NULL ``skill_used`` or ``source_class`` are excluded — legacy
    rows must not be swept until backfill has populated their scope. When
    ``exclude_null=False``, this is a best-effort dedup lookup.

    ``PV.scan_type`` is DEPRECATED from the identity scope (Phase 7) and
    intentionally not filtered here, even though the column still exists
    and is still written on create for backward-compat audit metadata.
    """
    q = (
        query
        .filter(ProjectVulnerability.project_id == project_id)
        .filter(ProjectVulnerability.branch == branch)
        .filter(ProjectVulnerability.source_class == source_class)
        .filter(ProjectVulnerability.source == source)
    )
    if skill_used is None:
        q = q.filter(ProjectVulnerability.skill_used.is_(None))
    else:
        q = q.filter(ProjectVulnerability.skill_used == skill_used)
    if pr_id is None:
        q = q.filter(ProjectVulnerability.pr_id.is_(None))
    else:
        q = q.filter(ProjectVulnerability.pr_id == pr_id)

    if exclude_null:
        # Legacy NULL rows must not be swept by mark-fixed (they would all
        # get orphaned because they share NULL skill_used / source_class
        # with other legacy rows but not with the current scan).
        q = q.filter(ProjectVulnerability.source_class.isnot(None))
    return q


def compute_fingerprint(
    file_path: str | None,
    cwe_id: str | None,
    line_number: int | None = None,
    title: str | None = None,
    *,
    source_class: str = "sast",
) -> str:
    """SHA256(file|cwe_norm|line) — stable cross-scan dedup key (Phase 7 v2).

    The four positional parameters are preserved for backward compatibility
    with existing callers (``backend/services/vuln_reconciler.py`` itself and
    ``backend/api/findings.py::carry_forward_suppressions``) — Phase 7 drops
    ``title`` from the hash but keeps it in the signature so callers do not
    break. ``source_class`` is keyword-only and must be ``'sast'``; SCA
    fingerprints go through ``compute_sca_fingerprint`` (CVE-based) and
    DAST/imported reports have their own schemes.

    Bug H history: v1 was ``SHA256(file|cwe|title)``; the free-form title
    made the same vulnerability appear brand-new on every scan because
    Claude phrases the same issue slightly differently each run, causing
    open → fixed → open churn. v1.5 added ``line`` + normalized title; v2
    (this function) drops ``title`` entirely because the same (file, cwe,
    line) is a strong enough identity on its own, and any remaining
    ambiguity (multiple distinct findings at line 1 of a Dockerfile) is
    rare enough to accept. See ``docs/pitfalls/database.md`` Bug H.

    CWE normalization: ``CWE-79`` / ``cwe-79`` / ``79`` all hash to the
    same value.
    """
    if source_class != "sast":
        raise ValueError(
            f"compute_fingerprint only supports SAST; got source_class={source_class!r}"
        )
    import re
    cwe_norm = re.sub(r"^cwe[- ]?", "", (cwe_id or "").lower()).strip()
    raw = f"{file_path or ''}|{cwe_norm}|{line_number or 0}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _touch_pv_for_fp_finding(db: Session, project_id: int, branch: str, finding: ScanFinding, now: datetime, scan_task_id: int):
    """Touch PV last_seen fields for a false-positive finding.

    Ensures that PV rows persist their last_seen timestamp even when the
    current scan marks the finding as false-positive.
    """
    pv = db.query(ProjectVulnerability).filter_by(
        project_id=project_id, branch=branch, fingerprint=finding.fingerprint,
    ).first()
    if pv:
        pv.last_seen_at = now
        pv.last_seen_scan_id = scan_task_id
        pv.latest_finding_id = finding.id


def reconcile_vulnerabilities(
    db: Session,
    scan_task_id: int,
    project_id: int,
    *,
    commit: bool = True,
    sca_handled: bool = False,
) -> ReconcileResult | None:
    """Main entry point: reconcile after a scan completes."""
    task = db.query(ScanTask).filter_by(id=scan_task_id).first()
    if not task:
        logger.warning(f"ScanTask {scan_task_id} not found for reconciliation")
        return

    branch = task.branch or "unknown"
    scan_mode = task.scan_mode or "full"
    now = datetime.utcnow()

    # Supplementary (child) scans use incremental reconciliation only:
    # they can add new vulns but should NOT mark parent scan's vulns as fixed.
    is_supplementary = task.parent_task_id is not None

    # Parent scans with child tasks also shouldn't mark child findings as fixed.
    # Collect fingerprints from sibling/child scans to exclude from "mark as fixed".
    sibling_fps = set()
    if not is_supplementary and scan_mode in ("full", "pr"):
        child_tasks = db.query(ScanTask).filter_by(parent_task_id=scan_task_id).all()
        for ct in child_tasks:
            for cf in db.query(ScanFinding).filter_by(scan_task_id=ct.id).all():
                if cf.fingerprint and not cf.is_fp and (cf.severity or "").upper() != "INFO":
                    sibling_fps.add(cf.fingerprint)

    # 1. Ensure all findings have fingerprints
    findings = db.query(ScanFinding).filter_by(scan_task_id=scan_task_id).all()
    if sca_handled:
        # Already reconciled against the SBOM, including any denoise failure.
        findings = [f for f in findings if f.source != "grype"]
    for f in findings:
        if not f.fingerprint:
            # PR-AB C1 fix: grype findings have
            # (file_path='', cwe_id=None, line_number=None), so the SAST
            # fingerprint would collapse every CVE in a lockfile into one
            # PV row. Use the CVE-based SCA fingerprint helper for grype
            # instead. ``compute_fingerprint`` is SAST-only by design and
            # raises on any non-sast source_class — don't try to teach it
            # about SCA, branch here.
            if (f.source or "").lower() == "grype":
                _id_for_fp = f.cve_id or f.advisory_id or ""
                _pkg_for_fp = f.package_name or ""
                _ver_for_fp = f.package_version or ""
                f.fingerprint = compute_sca_fingerprint(_id_for_fp, _pkg_for_fp, _ver_for_fp)
            else:
                f.fingerprint = compute_fingerprint(f.file_path, f.cwe_id, f.line_number, f.title)
    db.flush()

    # 2. Collect this scan's valid fingerprints (exclude FP and INFO)
    scan_fps = set()
    fp_to_finding = {}
    for f in findings:
        if f.is_fp or (f.severity or "").upper() == "INFO":
            if f.is_fp and f.fingerprint:
                _touch_pv_for_fp_finding(db, project_id, branch, f, now, scan_task_id)
            continue
        scan_fps.add(f.fingerprint)
        previous = fp_to_finding.get(f.fingerprint)
        if previous is None or (severity_order(f.severity), f.title or "") < (
            severity_order(previous.severity), previous.title or ""
        ):
            fp_to_finding[f.fingerprint] = f

    if scan_mode == "retest":
        new_count, fixed_count = _reconcile_retest(
            db, project_id, branch, scan_task_id, task, now,
        )
    elif scan_mode == "full" and not is_supplementary:
        # Full scan is authoritative for its 6-tuple scope
        # ``(project, branch, skill_used, source_class, pr_id=NULL, source)``
        # partitioned by ``source`` — one sweep per source bucket.
        new_count, fixed_count = _reconcile_full_scan(
            db, project_id, branch, scan_task_id, scan_fps, fp_to_finding, now,
            task=task, exclude_fps=sibling_fps,
        )
    elif scan_mode == "pr" and not is_supplementary:
        # PR scan is authoritative for the PR-bound 6-tuple scope (same as
        # full but with a concrete ``pr_id``), partitioned by ``source``.
        new_count, fixed_count = _reconcile_pr_scan(
            db, project_id, branch, scan_task_id, scan_fps, fp_to_finding, now,
            task=task, exclude_fps=sibling_fps,
        )
    else:
        # diff/file/supplementary: incremental only — can add new, never mark fixed
        new_count, fixed_count = _reconcile_incremental_scan(
            db, project_id, branch, scan_task_id, scan_fps, fp_to_finding, now,
            task=task,
        )

    # 3. Record snapshot
    open_vulns = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, branch=branch, status="open")
        .all()
    )
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in open_vulns:
        key = (v.severity or "").lower()
        if key in sev_counts:
            sev_counts[key] += 1

    snapshot = VulnSnapshot(
        project_id=project_id,
        branch=branch,
        scan_task_id=scan_task_id,
        scan_mode=scan_mode,
        open_total=len(open_vulns),
        new_count=new_count,
        fixed_count=fixed_count,
        critical_count=sev_counts["critical"],
        high_count=sev_counts["high"],
        medium_count=sev_counts["medium"],
        low_count=sev_counts["low"],
        created_at=now,
    )
    db.add(snapshot)
    if commit:
        db.commit()
    else:
        db.flush()

    logger.info(
        f"Reconciled scan #{scan_task_id} ({scan_mode}) on {branch}: "
        f"new={new_count}, fixed={fixed_count}, open_total={len(open_vulns)}"
    )
    return ReconcileResult(
        new_count=new_count,
        fixed_count=fixed_count,
        open_total=len(open_vulns),
        active_vulnerability_ids=tuple(
            sorted(
                v.id
                for v in open_vulns
                if isinstance(v.id, int)
                and getattr(v, "source_class", None) == "sast"
                and not getattr(v, "is_fp", False)
            )
        ),
    )


# NOTE: ``_SAST_NON_AUTHORITATIVE_SOURCES`` constant was removed in line B
# Phase 6; ``_SCAN_TYPE_IMPLIED_CLASSES`` was removed in Phase 7 (replaced
# by ``_SWEEP_SOURCES_BY_TASK_ACTION`` above). Scope filtering is now
# 6-tuple ``(project, branch, skill_used, source_class, pr_id, source)``
# via ``_pv_scope_filter``. See module docstring + Invariant #23.


def _partition_fps_by_source(
    scan_fps: set[str], fp_to_finding: dict[str, ScanFinding],
) -> dict[str, set[str]]:
    """Split ``scan_fps`` into buckets keyed by literal ``source``.

    Full/PR reconcilers must run one mark-fixed sweep per source bucket
    — a single cross-source sweep would mass-orphan every source that was
    absent from this particular scan output (F-LB2-4 extended to Phase 7).
    For example: a ``both`` full scan that emits AI + Semgrep findings
    must sweep AI rows using only its AI findings as the survivor set,
    and Semgrep rows using only its Semgrep findings; even though both
    are ``source_class='sast'``, they are independent identity buckets.
    """
    buckets: dict[str, set[str]] = {}
    for fp in scan_fps:
        finding = fp_to_finding.get(fp)
        if finding is None:
            continue
        src = (finding.source or "").strip().lower()
        if not src:
            continue
        buckets.setdefault(src, set()).add(fp)
    return buckets


def _upsert_pv_from_finding(
    db: Session, *,
    project_id: int, branch: str, fp: str, finding: ScanFinding,
    scan_task_id: int, now: datetime, task: ScanTask | None,
    source_class: str,
    pr_id: str | None,
) -> tuple[int, bool]:
    """Shared upsert: return (new_count_delta, was_regression).

    Writes a new PV with the full 6-tuple scope on creation, reopens a
    previously-fixed row if its fingerprint reappears, or updates last_seen
    on an existing open row. Hitting an existing row **never mutates** its
    scope (F-LB-11 extended to Phase 7): doing so would make the full
    reconciler lose track of the row the next time it sweeps.
    """
    # Scope key used for fingerprint uniqueness lookup — the UNIQUE
    # constraint is (project_id, branch, fingerprint), so scope fields are
    # not part of the key. We need to find existing regardless of scope.
    existing = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, branch=branch, fingerprint=fp)
        .filter(ProjectVulnerability.status.in_(["open", "suppressed", "accepted_risk"]))
        .first()
    )
    if existing:
        existing.last_seen_scan_id = scan_task_id
        existing.last_seen_at = now
        existing.latest_finding_id = finding.id
        # PR-C: honor ScanFinding.priority (inline SCA denoise output)
        # when writing PV.severity for grype-source findings. The general
        # reconciler used to overwrite with raw finding.severity, dropping
        # the denoised P0-P3 mapping that scan_task.py persisted into
        # ScanFinding.priority. Truthiness check covers both None and
        # empty string '' (R3-L3). ``_PRIORITY_TO_SEVERITY`` is defined
        # at module bottom and shared with the SCA path.
        if finding.source == "grype" and finding.priority:
            existing.severity = _PRIORITY_TO_SEVERITY.get(
                finding.priority, (finding.severity or "MEDIUM").upper()
            )
        else:
            existing.severity = (finding.severity or "MEDIUM").upper()
        existing.title = finding.title
        existing.file_path = finding.file_path
        existing.cwe_id = finding.cwe_id
        existing.cve_id = finding.cve_id
        # PR-AB: copy advisory_id (GHSA/OSV/RUSTSEC primary) from finding.
        # Direct attribute access — models.py + migration 040 must ship
        # together; missing column should fail loud.
        existing.advisory_id = finding.advisory_id or existing.advisory_id
        existing.package_name = finding.package_name
        # PR-H: update package_version for SCA-class findings
        if source_class == "sca" and finding.package_version:
            existing.package_version = finding.package_version
        # INTENTIONALLY do not touch source / skill_used / pr_id /
        # source_class (Invariant #23 item 6 / F-LB-11 — Phase 7 6-tuple).
        # ``source`` is part of the identity scope in Phase 7, so mutating
        # it on a hit would silently re-brand a PV into a different
        # bucket. ``scan_type`` column is DEPRECATED from identity scope
        # but we leave it alone too.
        return (0, False)

    previously_fixed = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, branch=branch, fingerprint=fp, status="fixed")
        .first()
    )
    if previously_fixed:
        previously_fixed.status = "open"
        previously_fixed.last_seen_scan_id = scan_task_id
        previously_fixed.last_seen_at = now
        previously_fixed.latest_finding_id = finding.id
        previously_fixed.fixed_by_scan_id = None
        previously_fixed.fixed_at = None
        # Same rule: do not rewrite the scope of an existing row (Phase 7
        # 6-tuple F-LB-11).
        return (1, True)

    # Brand new row — populate 6-tuple scope from the current task.
    # ``scan_type`` column is DEPRECATED from identity scope but still
    # written as backward-compat audit metadata.
    # PR-C: same denoise-honoring logic as the update branch above —
    # grype findings carry a denoised priority that must overwrite raw
    # severity on insert as well, otherwise brand-new PV rows still
    # display raw grype severity on the main vuln list.
    _sev = (finding.severity or "MEDIUM").upper()
    if finding.source == "grype" and finding.priority:
        _sev = _PRIORITY_TO_SEVERITY.get(finding.priority, _sev)
    vuln = ProjectVulnerability(
        project_id=project_id,
        branch=branch,
        fingerprint=fp,
        status=finding.status or "open",
        is_fp=finding.is_fp or False,
        fp_source=getattr(finding, "fp_source", None),
        severity=_sev,
        title=finding.title,
        file_path=finding.file_path,
        cwe_id=finding.cwe_id,
        cve_id=finding.cve_id,
        advisory_id=finding.advisory_id,  # PR-AB
        package_name=finding.package_name,
        package_version=finding.package_version if source_class == "sca" else None,
        source=finding.source,
        scan_type=task.scan_type if task else None,
        skill_used=task.skill_used if task else None,
        pr_id=pr_id,
        source_class=source_class,
        first_seen_scan_id=scan_task_id,
        first_seen_at=now,
        last_seen_scan_id=scan_task_id,
        last_seen_at=now,
        latest_finding_id=finding.id,
        created_at=now,
        updated_at=now,
    )
    if finding.is_fp:
        vuln.status_before_fp = finding.status or "open"
    db.add(vuln)
    return (1, False)


def _reconcile_full_scan(
    db: Session, project_id: int, branch: str, scan_task_id: int,
    scan_fps: set[str], fp_to_finding: dict[str, ScanFinding], now: datetime,
    *, task: ScanTask, exclude_fps: set[str] | None = None,
) -> tuple[int, int]:
    """Full scan: authoritative for its 6-tuple scope, per source bucket.

    Partition the scan's fingerprints by ``source`` and run one mark-fixed
    sweep per bucket. Sources implied by ``task.scan_type`` but emitting
    zero findings are swept too (empty bucket = "bug went away"). A source
    that is neither emitted nor implied (e.g. ``dast`` on an ``ai`` full
    scan) is untouched.
    """
    return _reconcile_scoped_scan(
        db, project_id, branch, scan_task_id, scan_fps, fp_to_finding, now,
        task=task, pr_id=None, exclude_fps=exclude_fps,
    )


def _reconcile_pr_scan(
    db: Session, project_id: int, branch: str, scan_task_id: int,
    scan_fps: set[str], fp_to_finding: dict[str, ScanFinding], now: datetime,
    *, task: ScanTask, exclude_fps: set[str] | None = None,
) -> tuple[int, int]:
    """PR scan: authoritative for the PR-bound 6-tuple scope, per source.

    Same semantics as full scan, except ``pr_id`` is a concrete string —
    two PRs on the same branch never mark-fixed each other's rows.
    """
    pr_id = task.pr_id
    if not pr_id:
        # PR scan without pr_id is a data quality failure — fall back to
        # incremental so nothing gets mass-orphaned. Log loud.
        logger.warning(
            f"Scan #{scan_task_id} is scan_mode='pr' but has no pr_id — "
            "falling back to incremental reconcile"
        )
        return _reconcile_incremental_scan(
            db, project_id, branch, scan_task_id, scan_fps, fp_to_finding, now,
            task=task,
        )
    return _reconcile_scoped_scan(
        db, project_id, branch, scan_task_id, scan_fps, fp_to_finding, now,
        task=task, pr_id=pr_id, exclude_fps=exclude_fps,
    )


def _reconcile_scoped_scan(
    db: Session, project_id: int, branch: str, scan_task_id: int,
    scan_fps: set[str], fp_to_finding: dict[str, ScanFinding], now: datetime,
    *, task: ScanTask, pr_id: str | None, exclude_fps: set[str] | None,
) -> tuple[int, int]:
    """Shared full/PR reconciler body — partition by ``source`` (Phase 7).

    For each ``source`` bucket the scan is authoritative for:
      1. Upsert every finding in the bucket (existing rows keep their
         6-tuple scope unchanged; new rows inherit the current task's
         6-tuple).
      2. Load all PVs matching the current 6-tuple scope with the bucket's
         ``source``, with ``exclude_null=True`` so legacy rows are immune.
      3. Any scope-matching row whose fingerprint is NOT in the bucket is
         marked fixed. Rows whose fingerprints are carried by
         supplementary child scans are excluded via ``exclude_fps``.

    Buckets come from two places (union):
      - Every ``source`` that this scan actually emitted at least one
        finding for — so an ``ai`` scan that for some reason produced a
        ``dast`` finding will sweep dast too.
      - Every ``source`` implied by the task's ``scan_type`` via
        ``_SWEEP_SOURCES_BY_TASK_ACTION`` — so an empty ``ai`` full scan
        still sweeps its own ``source='ai'`` partition (which is the
        definition of "bug went away").

    A source that is neither emitted nor implied (e.g. ``imported`` on an
    ``ai`` full scan) is untouched.

    **AI silent failure defense (layer 2)** — when the current bucket is
    ``source='ai'`` and empty, we directly read ``task.ai_scan_succeeded``
    (no ``getattr`` fallback: if migration 037 didn't run or the models.py
    column is missing, let the AttributeError crash loudly rather than
    silently mask the bug forever). If the flag is not literally ``True``
    and the scope has open ``source='ai'`` rows, skip the sweep and log
    ERROR — ``run_ai_scan`` can silently return empty findings on CLI
    failure, and we must not mass-orphan real AI PVs in that case.
    """
    _exclude = exclude_fps or set()
    buckets = _partition_fps_by_source(scan_fps, fp_to_finding)
    _intended = _SWEEP_SOURCES_BY_TASK_ACTION.get((task.scan_type or "").lower())
    if _intended is None:
        # Unknown ``task.scan_type`` means no implied sources — an empty
        # scan of this type will be a no-op. Log loud enough for ops to
        # notice; the fix is to add the new scan_type to the constant.
        logger.warning(
            "reconciler: unknown scan_type=%r for task=%s — no implied "
            "source buckets; empty scan will not mark anything fixed",
            task.scan_type, task.id,
        )
        _intended = ()
    for implied in _intended:
        buckets.setdefault(implied, set())

    new_count = 0
    fixed_count = 0

    for source, bucket_fps in buckets.items():
        source_class = compute_source_class(source)

        # 1. Upsert / reopen findings in this bucket.
        for fp in bucket_fps:
            finding = fp_to_finding[fp]
            delta, _ = _upsert_pv_from_finding(
                db,
                project_id=project_id, branch=branch, fp=fp, finding=finding,
                scan_task_id=scan_task_id, now=now, task=task,
                source_class=source_class, pr_id=pr_id,
            )
            new_count += delta

        # 2. Layer-2 defense: unverified/partial AI scan success.
        # Direct attr access — no getattr — so a missing column is a
        # loud AttributeError (fail-loud) rather than permanent silent
        # masking of the defense.
        if source == "ai" and task.ai_scan_succeeded is not True:
            open_ai_count = _pv_scope_filter(
                db.query(ProjectVulnerability),
                project_id=project_id,
                branch=branch,
                skill_used=task.skill_used,
                source_class=source_class,
                pr_id=pr_id,
                source="ai",
                exclude_null=True,
            ).filter(ProjectVulnerability.status == "open").count()
            logger.error(
                f"AI scan did not complete successfully (task {task.id}, "
                f"ai_scan_succeeded={task.ai_scan_succeeded}); "
                f"upserted {len(bucket_fps)} observed ai finding(s) but "
                f"skipping mark-fixed sweep of {open_ai_count} open ai PV rows"
            )
            continue

        # Unverified matching cannot authorize closure even with a nonempty bucket.
        # Mirrors the AI defense above. Without this, a scan_type="sca"/"tool" that
        # only ran semgrep/gitleaks (no grype) would sweep all open grype PV
        # rows to fixed — Bug #8.
        if source == "grype":
            if task.grype_scan_succeeded is not True:
                open_grype_count = _pv_scope_filter(
                    db.query(ProjectVulnerability),
                    project_id=project_id,
                    branch=branch,
                    skill_used=task.skill_used,
                    source_class=source_class,
                    pr_id=pr_id,
                    source="grype",
                    exclude_null=True,
                ).filter(ProjectVulnerability.status == "open").count()
                if open_grype_count > 0:
                    logger.error(
                        f"Grype scan did not complete successfully (task {task.id}, "
                        f"grype_scan_succeeded={task.grype_scan_succeeded}); "
                        f"skipping mass-fix sweep of {open_grype_count} open grype PV rows"
                    )
                    continue

        # 3. Load the 6-tuple scope candidates and sweep unseen ones.
        # Exclude is_fp=True PVs — they should not be swept to fixed.
        scope_rows = _pv_scope_filter(
            db.query(ProjectVulnerability),
            project_id=project_id,
            branch=branch,
            skill_used=task.skill_used,
            source_class=source_class,
            pr_id=pr_id,
            source=source,
            exclude_null=True,
        ).filter(
            ProjectVulnerability.status == "open",
            ProjectVulnerability.is_fp != True,  # noqa: E712 — PR-I: protect FP PVs from sweep
        ).all()

        # An unresolved model observation needs a disposition or a targeted
        # retest. Absence in another full/PR run is not remediation evidence.
        protected = set()
        if source == "ai":
            from backend.services.result_scope import unresolved_ledger_ids
            protected = unresolved_ledger_ids(db, [
                row for row in scope_rows
                if row.fingerprint not in bucket_fps and row.fingerprint not in _exclude
            ])
        for v in scope_rows:
            if v.id in protected:
                continue
            if v.fingerprint in bucket_fps:
                continue
            if v.fingerprint in _exclude:
                continue
            v.status = "fixed"
            v.fixed_by_scan_id = scan_task_id
            v.fixed_at = now
            fixed_count += 1

    db.flush()
    return new_count, fixed_count


def _reconcile_incremental_scan(
    db: Session, project_id: int, branch: str, scan_task_id: int,
    scan_fps: set[str], fp_to_finding: dict[str, ScanFinding], now: datetime,
    *, task: ScanTask | None = None,
) -> tuple[int, int]:
    """Incremental scan: can only add new vulns, never mark fixed.

    New PV rows inherit the current task's 6-tuple scope so that a later
    full scan with the same scope can reconcile them. Hitting an existing
    row **never** mutates its scope (F-LB-11 — Phase 7).
    """
    new_count = 0

    # Incremental scans use the task's own pr_id only when the current
    # task is itself a PR-mode scan; a diff/file/supplementary scan should
    # not brand its new rows with any pr_id.
    pr_id: str | None = None
    if task is not None and (task.scan_mode or "") == "pr":
        pr_id = task.pr_id

    for fp in scan_fps:
        finding = fp_to_finding[fp]
        source_class = compute_source_class(finding.source)
        delta, _ = _upsert_pv_from_finding(
            db,
            project_id=project_id, branch=branch, fp=fp, finding=finding,
            scan_task_id=scan_task_id, now=now, task=task,
            source_class=source_class, pr_id=pr_id,
        )
        new_count += delta

    db.flush()
    return new_count, 0  # incremental never marks fixed


def _reconcile_retest(
    db: Session, project_id: int, branch: str, scan_task_id: int,
    task: ScanTask, now: datetime,
) -> tuple[int, int]:
    """Retest reconciliation: only affects the retested vulnerabilities.

    Unlike full scan (which marks all missing vulns as fixed),
    retest only acts on the specific vulns whose verdicts are known.
    """
    import json as _json

    fixed_count = 0
    still_present_count = 0
    allowed_ids = _retest_allowed_vulnerability_ids(task)

    # Load verdicts from scan findings
    findings = db.query(ScanFinding).filter_by(scan_task_id=scan_task_id).all()

    for f in findings:
        if not f.raw_json:
            continue
        try:
            data = _json.loads(f.raw_json)
        except (ValueError, TypeError):
            continue

        vuln_id = data.get("vuln_id")
        lifecycle_status = (
            data.get("lifecycle_status")
            or data.get("verdict")
            or ""
        )
        lifecycle_status = str(lifecycle_status).lower()
        if lifecycle_status == "fixed":
            verdict = "FIXED"
        elif lifecycle_status in {"still_open", "still_present"}:
            verdict = "STILL_PRESENT"
        else:
            verdict = "NEEDS_REVIEW"
        if not vuln_id:
            continue
        if allowed_ids is not None and vuln_id not in allowed_ids:
            continue

        vuln = (
            db.query(ProjectVulnerability)
            .filter(
                ProjectVulnerability.id == vuln_id,
                ProjectVulnerability.project_id == project_id,
                ProjectVulnerability.branch == branch,
                ProjectVulnerability.source_class == "sast",
                ProjectVulnerability.status == "open",
                ProjectVulnerability.is_fp.is_(False),
            )
            .first()
        )
        if not vuln:
            continue

        if verdict == "FIXED":
            if vuln.status == "open":
                vuln.status = "fixed"
                vuln.fixed_by_scan_id = scan_task_id
                vuln.fixed_at = now
                fixed_count += 1
        elif verdict == "STILL_PRESENT":
            vuln.last_seen_scan_id = scan_task_id
            vuln.last_seen_at = now
            still_present_count += 1
        # NEEDS_REVIEW / UNABLE_TO_VERIFY: leave unchanged

    db.flush()
    return still_present_count, fixed_count


def _retest_allowed_vulnerability_ids(task: ScanTask) -> set[int] | None:
    import json as _json

    try:
        expected = _json.loads(task.retest_vuln_ids or "null")
    except (TypeError, ValueError):
        expected = None
    if not isinstance(expected, list):
        return None
    allowed: set[int] = set()
    for item in expected:
        if isinstance(item, bool) or not isinstance(item, int) or item <= 0:
            continue
        allowed.add(item)
    return allowed


# ====================== SCA Reconciliation ======================

_PRIORITY_TO_SEVERITY = {"P0": "CRITICAL", "P1": "HIGH", "P2": "MEDIUM", "P3": "LOW"}


def _sca_severity(sv) -> str:
    """Use AI-denoised priority as severity if available, otherwise original.

    Bug fix: the previous implementation called _sca_severity(sv) recursively
    in the fallback branch, causing RecursionError whenever sv.ai_priority was
    None or not in the priority map. That exception was swallowed by the
    scan_task.py try/except around reconcile_sca_vulnerabilities, which
    silently left fixed vulns un-reopened on regression — see Bug 1 in
    docs/pitfalls/database.md.
    """
    if sv.ai_priority and sv.ai_priority in _PRIORITY_TO_SEVERITY:
        return _PRIORITY_TO_SEVERITY[sv.ai_priority]
    return (sv.severity or "MEDIUM").upper()


def compute_sca_fingerprint(cve_id: str, package_name: str, package_version: str = "", purl=None) -> str:
    """Use the ecosystem and namespace when known. Keep the old key for missing PURLs."""
    name = package_identity(purl) or package_name or ""
    raw = f"{cve_id or ''}|{name}|{package_version or ''}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _legacy_sca_keys(db, row):
    """Only transfer an earlier disposition with unambiguous historical evidence."""
    from backend.services.sbom_service import _component_display_version
    if not row.last_seen_scan_id:
        return set()
    components = (
        db.query(SBOMComponent)
        .join(ProjectSBOM, ProjectSBOM.id == SBOMComponent.sbom_id)
        .join(SCAVulnerability, SCAVulnerability.sbom_component_id == SBOMComponent.id)
        .filter(ProjectSBOM.scan_task_id == row.last_seen_scan_id,
                ProjectSBOM.project_id == row.project_id, SBOMComponent.name == row.package_name,
                SCAVulnerability.cve_id == row.cve_id).all()
    )
    return {compute_sca_fingerprint(row.cve_id, c.name, _component_display_version(c.version, c.purl), c.purl)
            for c in components if c.purl and (c.version or "") == (row.package_version or "")}


def reconcile_sca_vulnerabilities(
    db: Session, scan_task_id: int, project_id: int, sbom_id: int,
    *, preserve_existing_severity: bool = False,
):
    """Reconcile SCA vulnerabilities into ProjectVulnerability lifecycle.

    **Phase 7** scoped via ``_pv_scope_filter`` with ``source='sca'`` and
    ``source_class='sca'``. Before Phase 6 the existing-query and missing
    sweep filtered only by ``(project_id, branch, source='sca')`` — which
    meant an SCA reconcile triggered by skill A would mark-fix every SCA
    row belonging to skill B, or a ``tool`` scan would mass-orphan SCA rows
    owned by a ``both`` scan. That violated Invariant #15 / #23. We keep
    SCA reconciliation in its own function (rather than folding it into
    the SAST full/PR flow) because it's invoked from the SBOM pipeline path
    with an explicit ``sbom_id`` and reads ``SCAVulnerability`` rows; the
    6-tuple filter is applied here instead.

    Scope semantics:
    - Authoritative over the task's ``(project, branch, skill_used,
      source_class='sca', pr_id-if-PR, source='sca')`` 6-tuple.
    - ``exclude_null=True`` so legacy NULL rows are not swept.
    - ``pr_id`` contributes to the scope only when ``task.scan_mode == 'pr'``.
    - Uses hard-coded ``source='sca'``: ``SCAVulnerability`` rows always
      materialise as ``PV.source='sca'``, never ``'grype'``, regardless of
      which SCA scanner populated the SBOM.
    """
    task = db.query(ScanTask).filter_by(id=scan_task_id).first()
    if not task:
        logger.warning(f"ScanTask {scan_task_id} not found for SCA reconciliation")
        return

    branch = task.branch or "unknown"
    now = datetime.utcnow()
    scope_pr_id = task.pr_id if (task.scan_mode or "") == "pr" else None

    from backend.services.sbom_service import _component_display_version
    sbom = db.get(ProjectSBOM, sbom_id)
    if not sbom or sbom.project_id != project_id or task.project_id != project_id:
        raise ValueError("SCA 任务与组件清单的项目不一致")
    if task.branch and sbom.branch and sbom.branch != task.branch:
        raise ValueError("SCA 任务与组件清单的分支不一致")
    if sbom.scan_task_id not in (None, scan_task_id) and task.scan_mode != "sca_denoise":
        raise ValueError("SCA 任务与组件清单不一致")

    # Load all SCA vulnerabilities for this SBOM
    sca_vulns = (
        db.query(SCAVulnerability)
        .filter_by(sbom_id=sbom_id)
        .all()
    )

    # Build fingerprint set from current scan
    scan_fps: set[str] = set()
    fp_to_sca: dict[str, SCAVulnerability] = {}
    # Cache component lookups
    comp_cache: dict[int, SBOMComponent] = {}

    for sv in sca_vulns:
        if sv.sbom_component_id not in comp_cache:
            comp = db.query(SBOMComponent).filter_by(id=sv.sbom_component_id).first()
            comp_cache[sv.sbom_component_id] = comp
        comp = comp_cache[sv.sbom_component_id]
        pkg_name = comp.name if comp else ""
        if comp is None or comp.sbom_id != sbom.id:
            raise ValueError("SCA 记录缺少对应组件")
        pkg_version = _component_display_version(comp.version, comp.purl)
        fp = compute_sca_fingerprint(sv.cve_id, pkg_name, pkg_version, comp.purl)
        scan_fps.add(fp)
        if fp not in fp_to_sca or severity_order(sv.severity) < severity_order(fp_to_sca[fp].severity):
            fp_to_sca[fp] = sv

    # Migrate legacy source='grype' SCA rows to source='sca' so they
    # participate in scope queries.  The unique constraint is
    # (project_id, branch, fingerprint) — no source column — so this
    # is safe.  Without this migration, _pv_scope_filter(source='sca')
    # misses these rows and the INSERT path hits UniqueViolation.
    _migrated = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, branch=branch, source="grype", source_class="sca")
        .update({"source": "sca"}, synchronize_session="fetch")
    )
    if _migrated:
        logger.info(f"reconcile_sca: migrated {_migrated} legacy source='grype' rows to source='sca'")

    # Get existing ProjectVulnerability in the current scan's 6-tuple scope
    # (Phase 7). Only rows sharing (skill_used, source_class='sca', pr_id,
    # source='sca') participate in the mark-fixed sweep; other-scope SCA
    # rows must stay untouched.
    existing = (
        _pv_scope_filter(
            db.query(ProjectVulnerability),
            project_id=project_id,
            branch=branch,
            skill_used=task.skill_used,
            source_class="sca",
            pr_id=scope_pr_id,
            source="sca",
            exclude_null=True,
        )
        .filter(ProjectVulnerability.status.in_(["open", "suppressed", "accepted_risk"]))
        .all()
    )
    # The unique index is branch-wide. Only sweep the original matching scope.
    branch_rows = db.query(ProjectVulnerability).filter_by(
        project_id=project_id, branch=branch, source="sca"
    ).filter(ProjectVulnerability.status.in_(["open", "suppressed", "accepted_risk", "fixed"])).all()
    known = {v.fingerprint: v for v in branch_rows}
    held = set()
    legacy_candidates = {
        compute_sca_fingerprint(sv.cve_id, comp_cache[sv.sbom_component_id].name,
                                comp_cache[sv.sbom_component_id].version)
        for sv in sca_vulns
    }
    for row in branch_rows:
        legacy = compute_sca_fingerprint(row.cve_id, row.package_name, row.package_version)
        if row.fingerprint != legacy or legacy in scan_fps:
            continue
        if legacy not in legacy_candidates and row.status == "fixed":
            continue
        keys = _legacy_sca_keys(db, row)
        if len(keys) == 1 and keys.intersection(scan_fps) and not keys.intersection(known):
            del known[legacy]
            row.fingerprint = next(iter(keys))
            known[row.fingerprint] = row
        elif len(keys) != 1 or keys.intersection(known):
            held.add(legacy)
    existing_by_fp = {v.fingerprint: v for v in existing}
    new_count = 0
    fixed_count = 0

    for fp in scan_fps:
        sv = fp_to_sca[fp]
        comp = comp_cache.get(sv.sbom_component_id)
        pkg_name = comp.name if comp else ""
        pkg_version = _component_display_version(comp.version, comp.purl)

        if fp in known and known[fp].status != "fixed":
            # Already known — update last_seen
            v = known[fp]
            v.last_seen_scan_id = scan_task_id
            v.last_seen_at = now
            if preserve_existing_severity and v.severity is not None:
                # D16: denoise failed this run — do NOT flap back to raw
                # severity. Keep whatever was written by the last successful
                # denoise run.
                pass
            else:
                v.severity = _sca_severity(sv)
            v.title = f"{sv.cve_id} in {pkg_name}@{pkg_version}"
            v.cve_id = sv.cve_id
            v.package_name = pkg_name
            v.package_version = pkg_version
        else:
            # Check for regression (was fixed, now back).
            # Do NOT filter by source — unique constraint is
            # (project_id, branch, fingerprint) without source, and
            # legacy PVs may have source='grype' instead of 'sca'.
            previously_fixed = (
                db.query(ProjectVulnerability)
                .filter_by(
                    project_id=project_id, branch=branch,
                    fingerprint=fp, status="fixed",
                )
                .first()
            )
            if previously_fixed:
                previously_fixed.status = "open"
                previously_fixed.last_seen_scan_id = scan_task_id
                previously_fixed.last_seen_at = now
                previously_fixed.fixed_by_scan_id = None
                previously_fixed.fixed_at = None
                previously_fixed.severity = _sca_severity(sv)
                previously_fixed.title = f"{sv.cve_id} in {pkg_name}@{pkg_version}"
                previously_fixed.package_version = pkg_version
                # Migrate legacy source='grype' → 'sca' so future
                # _pv_scope_filter(source='sca') picks it up.
                if previously_fixed.source != "sca":
                    previously_fixed.source = "sca"
                    previously_fixed.source_class = "sca"
                new_count += 1
            else:
                # Brand new SCA vuln — fill 6-tuple scope so the SAST
                # reconciler's partitioned sweep (source_class='sast')
                # never touches this row.
                vuln = ProjectVulnerability(
                    project_id=project_id,
                    branch=branch,
                    fingerprint=fp,
                    status="open",
                    severity=_sca_severity(sv),
                    title=f"{sv.cve_id} in {pkg_name}@{pkg_version}",
                    file_path=None,
                    cwe_id=None,
                    cve_id=sv.cve_id,
                    package_name=pkg_name,
                    package_version=pkg_version,
                    source="sca",
                    scan_type=task.scan_type if task else None,
                    skill_used=task.skill_used if task else None,
                    pr_id=task.pr_id if task and (task.scan_mode or "") == "pr" else None,
                    source_class="sca",
                    first_seen_scan_id=scan_task_id,
                    first_seen_at=now,
                    last_seen_scan_id=scan_task_id,
                    last_seen_at=now,
                    latest_finding_id=None,
                    created_at=now,
                    updated_at=now,
                )
                db.add(vuln)
                new_count += 1

    # PR2 Layer 2: skip the mark-fixed sweep if grype did not actually
    # succeed. Mirrors Phase 7 ai_scan_succeeded defense
    # (_reconcile_scoped_scan). Fail-loud: direct attribute access, not
    # getattr — if column missing, AttributeError surfaces immediately
    # (models.py must be deployed alongside migration 039).
    from backend.services.sbom_service import direct_version_gaps
    skip_sweep = (
        task.grype_scan_succeeded is not True or import_gaps(sbom) > 0
        or direct_version_gaps(db, sbom.id) > 0
        or task.scan_mode not in ("sca", "full", "pr")
        or (task.scan_mode == "pr" and not task.pr_id)
        or task.parent_task_id is not None
        or sbom.scan_task_id != scan_task_id
        or not sbom.total_components
        or sbom.total_vulnerabilities != len(sca_vulns)
    )
    if skip_sweep:
        logger.warning(
            f"reconcile_sca: skipping mark-fixed sweep for task {scan_task_id} "
            f"(grype_scan_succeeded={task.grype_scan_succeeded}); "
            f"existing open PV rows whose fingerprints are absent this run "
            f"will be preserved"
        )

    # Mark missing vulns as fixed (package upgraded / CVE removed)
    # PR-I: exclude is_fp=True PVs from sweep — user-marked FP should not be auto-fixed
    if not skip_sweep:
        for fp, v in existing_by_fp.items():
            if fp not in held and fp not in scan_fps and v.status == "open" and not getattr(v, "is_fp", False):
                v.status = "fixed"
                v.fixed_by_scan_id = scan_task_id
                v.fixed_at = now
                fixed_count += 1

    db.flush()

    # Record snapshot (combined with SAST vulns for the same branch)
    open_vulns = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, branch=branch, status="open")
        .all()
    )
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in open_vulns:
        key = (v.severity or "").lower()
        if key in sev_counts:
            sev_counts[key] += 1

    snapshot = VulnSnapshot(
        project_id=project_id,
        branch=branch,
        scan_task_id=scan_task_id,
        scan_mode="sca",
        open_total=len(open_vulns),
        new_count=new_count,
        fixed_count=fixed_count,
        critical_count=sev_counts["critical"],
        high_count=sev_counts["high"],
        medium_count=sev_counts["medium"],
        low_count=sev_counts["low"],
        created_at=now,
    )
    db.add(snapshot)
    db.commit()

    logger.info(
        f"SCA reconciled scan #{scan_task_id} on {branch}: "
        f"new={new_count}, fixed={fixed_count}, open_total={len(open_vulns)}"
    )
