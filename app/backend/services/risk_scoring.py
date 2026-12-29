"""Project risk scoring algorithm for ASPM dashboard.

Multi-dimensional scoring model:
  SAST (open findings by severity, confirmed vulns get boost)
  + SCA (AI-denoised P0-P3 priorities)
  + VulnTest / Pentest (verified > unverified, severity)
  × Age factor (older unresolved vulns = higher risk)
  + Confirmation boost (audit-confirmed / verified vulns escalate score)

Score: 0-100, Grade: A/B/C/D/F

Design principles:
  - A single confirmed CRITICAL should push score to D/F territory
  - Unscanned dimensions don't artificially cap the score
  - Confirmed findings (audit imports, verified vulns) carry extra weight
"""

from collections import defaultdict
import logging
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.db.models import (
    ScanTask, Project, ProjectVulnerability,
    ProjectSBOM, SCAVulnerability,
    VulnTest, VulnTestFinding,
)

logger = logging.getLogger(__name__)

# ---------- Weights ----------

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 5,
    "MEDIUM": 2,
    "LOW": 0.5,
    "INFO": 0,
}

# SCA: AI denoise priority weights (post-denoise is more reliable)
SCA_PRIORITY_WEIGHTS = {
    "P0": 12,   # urgent: RCE, auth bypass, remote+unauthenticated
    "P1": 7,    # high: real risk, needs fix
    "P2": 3,    # medium: exploitable but low impact
    "P3": 0.5,  # noise: DoS, local only, theoretical
}

# Soft caps per dimension (can be exceeded by confirmation boost)
SAST_SOFT_CAP = 45
SCA_SOFT_CAP = 35
VULN_TEST_SOFT_CAP = 25

# Confirmed finding sources get a multiplier on their severity weight
CONFIRMED_SOURCE_MULTIPLIER = 1.2  # audit-report, imported findings
VERIFIED_VULN_MULTIPLIER = 2.0     # VulnTest / human-verified pentest findings

# SAST sources considered valid (including audit imports)
SAST_SOURCES = ["ai", "sast", "imported", "audit-report", "ai-security-audit"]

GRADE_THRESHOLDS = [
    (10, "A"),
    (30, "B"),
    (50, "C"),
    (75, "D"),
    (101, "F"),
]

# Sources that indicate confirmed/audited findings (not auto-scan noise)
CONFIRMED_SOURCES = {"audit-report", "ai-security-audit", "imported"}


def _combine_risk_score(sast: dict, sca: dict, vt: dict, last_completed_at) -> dict:
    raw_score = sast["sub_score"] + sca["sub_score"] + vt["sub_score"]

    # Age factor: oldest unresolved vuln across all sources
    oldest_days = max(sast.get("age_days", 0), sca.get("age_days", 0), vt.get("age_days", 0))
    age_factor = min(1.0 + (oldest_days / 120), 1.3)

    score = min(100, int(raw_score * age_factor))

    # Without VulnTest/Pentest verification, cap the score — unverified risk shouldn't top out
    if vt["sub_score"] == 0:
        score = min(80, score)

    grade = "F"
    for threshold, g in GRADE_THRESHOLDS:
        if score < threshold:
            grade = g
            break

    return {
        "score": score,
        "grade": grade,
        "sast": sast,
        "sca": sca,
        "vuln_test": vt,
        "breakdown": {
            "raw_score": round(raw_score, 1),
            "age_factor": round(age_factor, 2),
            "age_days": oldest_days,
        },
        "finding_counts": sast.get("counts", {}),
        "last_scan_at": last_completed_at.isoformat() if last_completed_at else None,
    }


def _compute_sast_score(open_vulns: list, records: dict, now: datetime) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    oldest_first_seen = None
    has_confirmed = False
    raw = 0.0

    for v in open_vulns:
        if v.status != "open" or records[v.id]["risk_category"] == "已排除":
            continue
        sev = (v.adjusted_severity or v.severity or "").lower()
        if sev in counts:
            counts[sev] += 1
        sev_w = SEVERITY_WEIGHTS.get(sev.upper(), 0)
        if v.source in CONFIRMED_SOURCES:
            has_confirmed = True
            raw += sev_w * CONFIRMED_SOURCE_MULTIPLIER
        else:
            raw += sev_w
        if v.first_seen_at and (oldest_first_seen is None or v.first_seen_at < oldest_first_seen):
            oldest_first_seen = v.first_seen_at

    cap = 60 if has_confirmed else SAST_SOFT_CAP
    sub_score = min(cap, raw)
    age_days = max(0, (now - oldest_first_seen).days) if oldest_first_seen else 0
    return {"sub_score": round(sub_score, 1), "counts": counts, "age_days": age_days, "confirmed": has_confirmed}


def _compute_sca_score(vulns: list, now: datetime) -> dict:
    if not vulns:
        return {"sub_score": 0, "total": 0, "p0": 0, "p1": 0, "p2": 0, "p3": 0, "unscored": 0, "age_days": 0}

    p_counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    unscored = 0
    unscored_sev_score = 0.0
    oldest_created = None

    for v in vulns:
        if v.ai_priority and v.ai_priority in p_counts:
            p_counts[v.ai_priority] += 1
        else:
            unscored += 1
            unscored_sev_score += SEVERITY_WEIGHTS.get((v.severity or "").upper(), 0)

        if v.created_at and (oldest_created is None or v.created_at < oldest_created):
            oldest_created = v.created_at

    ai_score = sum(SCA_PRIORITY_WEIGHTS.get(p, 0) * c for p, c in p_counts.items())
    raw = ai_score + unscored_sev_score
    sub_score = min(SCA_SOFT_CAP, raw)
    age_days = max(0, (now - oldest_created).days) if oldest_created else 0

    return {
        "sub_score": round(sub_score, 1),
        "total": len(vulns),
        "p0": p_counts["P0"],
        "p1": p_counts["P1"],
        "p2": p_counts["P2"],
        "p3": p_counts["P3"],
        "unscored": unscored,
        "age_days": age_days,
    }


def _compute_vuln_test_score(legacy_findings: list, pentest_vulns: list, now: datetime) -> dict:
    if not legacy_findings and not pentest_vulns:
        return {"sub_score": 0, "total": 0, "verified": 0, "unverified": 0, "age_days": 0}

    raw = 0.0
    verified_count = 0
    unverified_count = 0
    oldest_created = None

    for f in legacy_findings:
        sev_w = SEVERITY_WEIGHTS.get((f.severity or "").upper(), 0)
        multiplier = VERIFIED_VULN_MULTIPLIER if f.verified else 1.0
        raw += sev_w * multiplier
        if f.verified:
            verified_count += 1
        else:
            unverified_count += 1
        if f.created_at and (oldest_created is None or f.created_at < oldest_created):
            oldest_created = f.created_at

    for v in pentest_vulns:
        if v.status != "open" or v.is_fp:
            continue
        sev = (v.adjusted_severity or v.severity or "").upper()
        sev_w = SEVERITY_WEIGHTS.get(sev, 0)
        is_verified = getattr(v, "dast_verdict", None) == "verified_exploitable"
        multiplier = VERIFIED_VULN_MULTIPLIER if is_verified else 1.0
        raw += sev_w * multiplier
        if is_verified:
            verified_count += 1
        else:
            unverified_count += 1
        seen_at = v.first_seen_at or v.created_at
        if seen_at and (oldest_created is None or seen_at < oldest_created):
            oldest_created = seen_at

    total = verified_count + unverified_count
    if total == 0:
        return {"sub_score": 0, "total": 0, "verified": 0, "unverified": 0, "age_days": 0}

    sub_score = min(VULN_TEST_SOFT_CAP, raw)
    age_days = max(0, (now - oldest_created).days) if oldest_created else 0

    return {
        "sub_score": round(sub_score, 1),
        "total": total,
        "verified": verified_count,
        "unverified": unverified_count,
        "age_days": age_days,
    }


def calculate_project_risk(db: Session, project_id: int, branch: str = "main") -> dict:
    """Calculate composite risk score for a project.

    Returns: {score, grade, sast, sca, vuln_test, breakdown, finding_counts, last_scan_at}
    """
    now = datetime.utcnow()
    sast = _score_sast(db, project_id, branch, now=now)
    sca = _score_sca(db, project_id, now=now)
    vt = _score_vuln_test(db, project_id, now=now)

    latest_scan = (
        db.query(ScanTask)
        .filter_by(project_id=project_id, status="completed")
        .order_by(ScanTask.completed_at.desc())
        .first()
    )

    return _combine_risk_score(
        sast,
        sca,
        vt,
        latest_scan.completed_at if latest_scan else None,
    )


def _score_sast(db: Session, project_id: int, branch: str, *, now: datetime | None = None) -> dict:
    """SAST sub-score from ProjectVulnerability."""
    from backend.services.risk_rollup import canonical, describe

    open_vulns = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id)
        .filter(ProjectVulnerability.source.in_(SAST_SOURCES))
        .all()
    )
    open_vulns = canonical(open_vulns)
    records = describe(db, open_vulns, details=False)
    return _compute_sast_score(open_vulns, records, now or datetime.utcnow())


def _score_sca(db: Session, project_id: int, *, now: datetime | None = None) -> dict:
    """SCA sub-score from SCAVulnerability (uses AI priority when available)."""
    sbom = (
        db.query(ProjectSBOM)
        .filter_by(project_id=project_id)
        .order_by(ProjectSBOM.created_at.desc())
        .first()
    )
    if not sbom:
        return {"sub_score": 0, "total": 0, "p0": 0, "p1": 0, "p2": 0, "p3": 0, "unscored": 0, "age_days": 0}

    vulns = db.query(SCAVulnerability).filter_by(sbom_id=sbom.id).all()
    return _compute_sca_score(vulns, now or datetime.utcnow())


def _score_vuln_test(db: Session, project_id: int, *, now: datetime | None = None) -> dict:
    """Vuln test & pentest sub-score. Verified findings weight 2x."""
    from backend.services.risk_rollup import canonical

    legacy_findings = (
        db.query(VulnTestFinding)
        .join(VulnTest)
        .filter(VulnTest.project_id == project_id)
        .all()
    )
    pentest_vulns = canonical(
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, source="pentest")
        .all()
    )
    return _compute_vuln_test_score(legacy_findings, pentest_vulns, now or datetime.utcnow())


def get_all_project_risks(db: Session, project_ids: list[int]) -> list[dict]:
    """Calculate risk for multiple projects in bounded bulk queries, sorted by score descending."""
    if not project_ids:
        return []

    from backend.services.risk_rollup import canonical, describe

    now = datetime.utcnow()
    projects = db.query(Project).filter(Project.id.in_(project_ids)).all()
    if not projects:
        return []
    valid_ids = [p.id for p in projects]

    # 1. Bulk load SAST & Pentest ProjectVulnerabilities once.
    all_pvs = canonical(
        db.query(ProjectVulnerability)
        .filter(
            ProjectVulnerability.project_id.in_(valid_ids),
            ProjectVulnerability.source.in_([*SAST_SOURCES, "pentest"]),
        )
        .all()
    )
    sast_by_project: dict[int, list] = defaultdict(list)
    pentest_by_project: dict[int, list] = defaultdict(list)
    sast_rows: list = []
    for v in all_pvs:
        if v.source == "pentest":
            pentest_by_project[v.project_id].append(v)
        else:
            sast_by_project[v.project_id].append(v)
            sast_rows.append(v)
    sast_records = describe(db, sast_rows, details=False) if sast_rows else {}

    # 2. Bulk load latest ProjectSBOM per project and its SCAVulnerabilities.
    sbom_rank = func.row_number().over(
        partition_by=ProjectSBOM.project_id,
        order_by=(ProjectSBOM.created_at.desc(), ProjectSBOM.id.desc()),
    )
    latest_sbom_subq = (
        db.query(ProjectSBOM.id.label("sbom_id"), ProjectSBOM.project_id.label("project_id"), sbom_rank.label("rn"))
        .filter(ProjectSBOM.project_id.in_(valid_ids))
        .subquery()
    )
    sbom_to_project = {
        row.sbom_id: row.project_id
        for row in db.query(latest_sbom_subq.c.sbom_id, latest_sbom_subq.c.project_id)
        .filter(latest_sbom_subq.c.rn == 1)
        .all()
    }
    sca_by_project: dict[int, list] = defaultdict(list)
    if sbom_to_project:
        for sca_v in db.query(SCAVulnerability).filter(SCAVulnerability.sbom_id.in_(list(sbom_to_project))).all():
            pid = sbom_to_project.get(sca_v.sbom_id)
            if pid is not None:
                sca_by_project[pid].append(sca_v)

    # 3. Bulk load legacy VulnTestFindings.
    legacy_vt_by_project: dict[int, list] = defaultdict(list)
    for finding, pid in (
        db.query(VulnTestFinding, VulnTest.project_id)
        .join(VulnTest, VulnTest.id == VulnTestFinding.vuln_test_id)
        .filter(VulnTest.project_id.in_(valid_ids))
        .all()
    ):
        legacy_vt_by_project[pid].append(finding)

    # 4. Bulk load latest completed ScanTask timestamp per project.
    last_completed_by_project = dict(
        db.query(ScanTask.project_id, func.max(ScanTask.completed_at))
        .filter(ScanTask.project_id.in_(valid_ids), ScanTask.status == "completed")
        .group_by(ScanTask.project_id)
        .all()
    )

    results = []
    for project in projects:
        pid = project.id
        sast = _compute_sast_score(sast_by_project.get(pid, []), sast_records, now)
        sca = _compute_sca_score(sca_by_project.get(pid, []), now)
        vt = _compute_vuln_test_score(legacy_vt_by_project.get(pid, []), pentest_by_project.get(pid, []), now)
        risk = _combine_risk_score(sast, sca, vt, last_completed_by_project.get(pid))
        risk["project_id"] = pid
        risk["project_name"] = project.name
        results.append(risk)

    results.sort(key=lambda x: x["score"], reverse=True)
    return results
