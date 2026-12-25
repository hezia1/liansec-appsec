"""Link VulnTest dynamic findings to SAST static findings (ProjectVulnerability).

After a VulnTest completes, this module matches dynamic findings with existing
SAST/SCA findings by CWE, category, and file path.
"""

import logging
import re
from datetime import datetime
from sqlalchemy.orm import Session

from backend.db.models import VulnTest, VulnTestFinding, ProjectVulnerability

logger = logging.getLogger(__name__)

# Common category → CWE mapping
CATEGORY_CWE_MAP = {
    "sql injection": "89",
    "sqli": "89",
    "xss": "79",
    "cross-site scripting": "79",
    "cross site scripting": "79",
    "ssrf": "918",
    "server-side request forgery": "918",
    "command injection": "78",
    "os command injection": "78",
    "path traversal": "22",
    "directory traversal": "22",
    "open redirect": "601",
    "idor": "639",
    "insecure direct object reference": "639",
    "broken authentication": "287",
    "hardcoded secret": "798",
    "hardcoded password": "798",
    "sensitive data exposure": "200",
    "information disclosure": "200",
    "csrf": "352",
    "cross-site request forgery": "352",
    "xxe": "611",
    "xml external entity": "611",
    "deserialization": "502",
    "insecure deserialization": "502",
}


def _normalize_cwe(cwe_str: str | None) -> str | None:
    """Extract numeric CWE ID."""
    if not cwe_str:
        return None
    match = re.search(r"(\d+)", cwe_str)
    return match.group(1) if match else None


def _category_to_cwe(category: str | None) -> str | None:
    """Map finding category text to CWE number."""
    if not category:
        return None
    key = category.lower().strip()
    return CATEGORY_CWE_MAP.get(key)


def link_findings(db: Session, test: VulnTest):
    """Match VulnTest findings with ProjectVulnerability records.

    Strategy (by priority):
    1. CWE exact match
    2. Category → CWE mapping
    3. File path containment in evidence
    When multiple candidates match, pick the highest severity.
    """
    if not test.project_id:
        return

    # Get open SAST findings for this project
    sast_findings = (
        db.query(ProjectVulnerability)
        .filter(
            ProjectVulnerability.project_id == test.project_id,
            ProjectVulnerability.status == "open",
        )
        .all()
    )

    if not sast_findings:
        logger.info(f"No open SAST findings for project {test.project_id}")
        return

    # Build lookup indices
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    cwe_index: dict[str, list[ProjectVulnerability]] = {}
    for sf in sast_findings:
        cwe = _normalize_cwe(sf.cwe_id)
        if cwe:
            cwe_index.setdefault(cwe, []).append(sf)

    dast_findings = db.query(VulnTestFinding).filter_by(vuln_test_id=test.id).all()
    linked_count = 0

    # Build pv_id lookup for direct matching (SAST verify mode)
    pv_id_index: dict[int, ProjectVulnerability] = {sf.id: sf for sf in sast_findings}

    for df in dast_findings:
        candidates: list[ProjectVulnerability] = []

        # Strategy 0: Direct pv_id match (SAST verify mode — 1:1 mapping)
        pv_id = None
        if df.raw_json:
            try:
                import json as _json
                raw = _json.loads(df.raw_json)
                pv_id = raw.get("pv_id")
            except Exception:
                pass
        if pv_id and int(pv_id) in pv_id_index:
            candidates.append(pv_id_index[int(pv_id)])

        # Strategy 1: CWE match
        dast_cwe = _normalize_cwe(df.cwe_id)
        if dast_cwe and dast_cwe in cwe_index:
            candidates.extend(cwe_index[dast_cwe])

        # Strategy 2: Category → CWE
        if not candidates:
            mapped_cwe = _category_to_cwe(df.category)
            if mapped_cwe and mapped_cwe in cwe_index:
                candidates.extend(cwe_index[mapped_cwe])

        # Strategy 3: File path in evidence
        if not candidates and df.evidence:
            evidence_lower = df.evidence.lower()
            for sf in sast_findings:
                if sf.file_path and sf.file_path.lower() in evidence_lower:
                    candidates.append(sf)

        if not candidates:
            continue

        # Pick highest severity candidate
        candidates.sort(key=lambda c: severity_order.get(c.severity or "", 99))
        best = candidates[0]

        # Link
        df.linked_vuln_id = best.id
        df.verification_status = "confirmed" if df.verified else "inconclusive"

        # Update SAST finding with DAST verification
        best.dast_verified_at = datetime.utcnow()
        best.dast_verified_by_test_id = test.id

        linked_count += 1

    db.commit()
    logger.info(f"Linked {linked_count}/{len(dast_findings)} DAST findings to SAST records "
                f"for VulnTest #{test.id}")

    if (
        getattr(test, "test_type", None) == "web"
        and getattr(test, "test_mode", None) == "sast_verify"
        and getattr(test, "runtime_snapshot", None)
    ):
        logger.info("Skipping legacy unmatched sweep for staged SAST-DAST VulnTest #%s", test.id)
        db.commit()
        return

    # PR-D1: SAST-driven verdict sweep (Bug #4 fix).
    #
    # The DAST-driven match loop above only writes dast_verified_at on rows
    # that DAST matched. Any SAST row that entered the vuln_test prompt (i.e.
    # was stamped with dast_tested_by_test_id by vuln_test_task write-site 1)
    # but did NOT get matched by DAST would stay with verdict=NULL forever.
    #
    # This sweep walks every row tagged with this test's id that still has
    # verdict=NULL and assigns a default verdict based on whether it got a
    # DAST match:
    #   - dast_verified_at set  → verified_exploitable
    #   - dast_verified_at NULL → tested_inconclusive
    #
    # PR-D2 (deferred) will refine tested_inconclusive vs tested_not_exploitable
    # using Claude's per-finding verdict from the prompt output.
    try:
        tested_rows = (
            db.query(ProjectVulnerability)
            .filter(
                ProjectVulnerability.dast_tested_by_test_id == test.id,
                ProjectVulnerability.dast_verdict.is_(None),
            )
            .all()
        )
        verdict_counts = {"verified_exploitable": 0, "tested_inconclusive": 0}
        for pv in tested_rows:
            if pv.dast_verified_at is not None:
                pv.dast_verdict = "verified_exploitable"
                verdict_counts["verified_exploitable"] += 1
            else:
                pv.dast_verdict = "tested_inconclusive"
                verdict_counts["tested_inconclusive"] += 1
        db.commit()
        if tested_rows:
            logger.info(
                f"vuln_test#{test.id} verdict sweep: "
                f"{verdict_counts['verified_exploitable']} verified_exploitable, "
                f"{verdict_counts['tested_inconclusive']} tested_inconclusive "
                f"(total {len(tested_rows)})"
            )
    except Exception as e:
        logger.warning(f"PR-D1 verdict sweep failed for vuln_test#{test.id}: {e}")
