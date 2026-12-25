"""Project risk scoring algorithm for ASPM dashboard.

Multi-dimensional scoring model:
  SAST (open findings by severity, confirmed vulns get boost)
  + SCA (AI-denoised P0-P3 priorities)
  + VulnTest (verified > unverified, severity)
  × Age factor (older unresolved vulns = higher risk)
  + Confirmation boost (audit-confirmed / verified vulns escalate score)

Score: 0-100, Grade: A/B/C/D/F

Design principles:
  - A single confirmed CRITICAL should push score to D/F territory
  - Unscanned dimensions don't artificially cap the score
  - Confirmed findings (audit imports, verified vulns) carry extra weight
"""

import json
import logging
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.db.models import (
    ScanTask, ScanFinding, Project, ProjectVulnerability,
    ProjectSBOM, SBOMComponent, SCAVulnerability,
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
VERIFIED_VULN_MULTIPLIER = 2.0     # VulnTest verified findings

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


def calculate_project_risk(db: Session, project_id: int, branch: str = "main") -> dict:
    """Calculate composite risk score for a project.

    Returns: {score, grade, sast, sca, vuln_test, breakdown, finding_counts, last_scan_at}
    """
    sast = _score_sast(db, project_id, branch)
    sca = _score_sca(db, project_id)
    vt = _score_vuln_test(db, project_id)

    raw_score = sast["sub_score"] + sca["sub_score"] + vt["sub_score"]

    # Age factor: oldest unresolved vuln across all sources
    oldest_days = max(sast.get("age_days", 0), sca.get("age_days", 0), vt.get("age_days", 0))
    age_factor = min(1.0 + (oldest_days / 120), 1.3)

    score = min(100, int(raw_score * age_factor))

    # Without VulnTest verification, cap the score — unverified risk shouldn't top out
    if vt["sub_score"] == 0:
        score = min(80, score)

    grade = "F"
    for threshold, g in GRADE_THRESHOLDS:
        if score < threshold:
            grade = g
            break

    # Last scan time
    latest_scan = (
        db.query(ScanTask)
        .filter_by(project_id=project_id, status="completed")
        .order_by(ScanTask.completed_at.desc())
        .first()
    )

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
        "last_scan_at": latest_scan.completed_at.isoformat() if latest_scan and latest_scan.completed_at else None,
    }


def _score_sast(db: Session, project_id: int, branch: str) -> dict:
    """SAST sub-score from ProjectVulnerability or ScanFinding.

    Confirmed findings (audit-report, imported) get a multiplier because
    they represent human-verified vulnerabilities, not auto-scan noise.
    """
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    oldest_first_seen = None
    has_confirmed = False

    # Query open vulns across all branches (projects use main/master/feature branches)
    # Don't filter by branch — risk score should reflect total project exposure
    open_vulns = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id)
        .filter(ProjectVulnerability.source.in_(SAST_SOURCES))
        .all()
    )

    from backend.services.risk_rollup import canonical, describe
    open_vulns = canonical(open_vulns)
    records = describe(db,open_vulns,details=False)
    if open_vulns:
        raw = 0.0
        for v in open_vulns:
            if v.status!="open" or records[v.id]["risk_category"]=="已排除":
                continue
            sev = (v.adjusted_severity or v.severity or "").lower()
            if sev in counts:
                counts[sev] += 1
            sev_w = SEVERITY_WEIGHTS.get(sev.upper(), 0)
            # Confirmed sources (audit imports) get boosted weight
            if v.source in CONFIRMED_SOURCES:
                has_confirmed = True
                raw += sev_w * CONFIRMED_SOURCE_MULTIPLIER
            else:
                raw += sev_w
            if v.first_seen_at and (oldest_first_seen is None or v.first_seen_at < oldest_first_seen):
                oldest_first_seen = v.first_seen_at
    else:
        raw = 0.0

    # Confirmed findings can push past the soft cap (up to 60)
    cap = 60 if has_confirmed else SAST_SOFT_CAP
    sub_score = min(cap, raw)
    age_days = (datetime.utcnow() - oldest_first_seen).days if oldest_first_seen else 0

    return {"sub_score": round(sub_score, 1), "counts": counts, "age_days": age_days, "confirmed": has_confirmed}


def _score_sca(db: Session, project_id: int) -> dict:
    """SCA sub-score from SCAVulnerability (uses AI priority when available)."""
    # Get latest SBOM for this project
    sbom = (
        db.query(ProjectSBOM)
        .filter_by(project_id=project_id)
        .order_by(ProjectSBOM.created_at.desc())
        .first()
    )
    if not sbom:
        return {"sub_score": 0, "total": 0, "p0": 0, "p1": 0, "p2": 0, "p3": 0, "unscored": 0, "age_days": 0}

    # Note: fix_state="fixed" in Grype means a fix version EXISTS, not that
    # the project has applied it. All vulns in the SBOM are still present.
    vulns = (
        db.query(SCAVulnerability)
        .filter_by(sbom_id=sbom.id)
        .all()
    )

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
            # No AI denoise yet: fall back to severity weight
            unscored += 1
            unscored_sev_score += SEVERITY_WEIGHTS.get((v.severity or "").upper(), 0)

        if v.created_at and (oldest_created is None or v.created_at < oldest_created):
            oldest_created = v.created_at

    ai_score = sum(SCA_PRIORITY_WEIGHTS.get(p, 0) * c for p, c in p_counts.items())
    raw = ai_score + unscored_sev_score
    sub_score = min(SCA_SOFT_CAP, raw)
    age_days = (datetime.utcnow() - oldest_created).days if oldest_created else 0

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


def _score_vuln_test(db: Session, project_id: int) -> dict:
    """Vuln test sub-score. Verified findings weight 2x."""
    findings = (
        db.query(VulnTestFinding)
        .join(VulnTest)
        .filter(VulnTest.project_id == project_id)
        .all()
    )

    if not findings:
        return {"sub_score": 0, "total": 0, "verified": 0, "unverified": 0, "age_days": 0}

    raw = 0.0
    verified_count = 0
    unverified_count = 0
    oldest_created = None

    for f in findings:
        sev_w = SEVERITY_WEIGHTS.get((f.severity or "").upper(), 0)
        multiplier = 2.0 if f.verified else 1.0
        raw += sev_w * multiplier
        if f.verified:
            verified_count += 1
        else:
            unverified_count += 1
        if f.created_at and (oldest_created is None or f.created_at < oldest_created):
            oldest_created = f.created_at

    sub_score = min(VULN_TEST_SOFT_CAP, raw)
    age_days = (datetime.utcnow() - oldest_created).days if oldest_created else 0

    return {
        "sub_score": round(sub_score, 1),
        "total": len(findings),
        "verified": verified_count,
        "unverified": unverified_count,
        "age_days": age_days,
    }


def get_all_project_risks(db: Session, project_ids: list[int]) -> list[dict]:
    """Calculate risk for multiple projects, sorted by score descending."""
    results = []
    for pid in project_ids:
        project = db.query(Project).filter_by(id=pid).first()
        if not project:
            continue
        risk = calculate_project_risk(db, pid)
        risk["project_id"] = pid
        risk["project_name"] = project.name
        results.append(risk)

    results.sort(key=lambda x: x["score"], reverse=True)
    return results
