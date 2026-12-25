"""JFrog Xray PDF report parser.

Extracts vulnerability table from JFrog Xray Security Export PDFs.
Table columns: Summary | CVEs | Severity | JFrog Severity | Component Physical Paths | Component | Infected Version | Fix Version | Edited | Applicability
"""

import hashlib
import json
import logging
import re
from io import BytesIO

import pdfplumber

logger = logging.getLogger(__name__)

# Expected column headers (order matters for positional matching)
EXPECTED_HEADERS = [
    "summary", "cves", "severity", "jfrog", "component physical",
    "component", "infected", "fix", "edited", "applicability",
]


def parse_jfrog_xray_pdf(pdf_bytes: bytes) -> dict:
    """Parse JFrog Xray Security Export PDF.

    Returns:
        {
            "metadata": {
                "package_type": "Docker",
                "component_name": "...",
                "sha256": "...",
                "sca_scan": "DONE",
                "contextual_analysis": "NOT_SCANNED",
                "exported_on": "...",
            },
            "findings": [
                {
                    "title": "CVE-XXXX-XXXXX in component",
                    "severity": "HIGH",
                    "jfrog_severity": "MEDIUM",
                    "description": "...",
                    "cve_id": "CVE-XXXX-XXXXX",
                    "package_name": "component",
                    "package_version": "infected version",
                    "fix_version": "...",
                    "component_path": "...",
                    "applicability": "Not Covered",
                    "raw_json": "...",
                }
            ],
            "deduped_findings": [...],  # Deduplicated by CVE
        }
    """
    pdf = pdfplumber.open(BytesIO(pdf_bytes))
    metadata = _extract_metadata(pdf.pages[0])
    raw_findings = []

    for page in pdf.pages:
        tables = page.extract_tables()
        for table in tables:
            if not table:
                continue
            rows = _parse_table(table)
            raw_findings.extend(rows)

    pdf.close()

    # Deduplicate by CVE (same CVE appears for multiple components)
    deduped = _deduplicate_findings(raw_findings)

    return {
        "metadata": metadata,
        "findings": raw_findings,
        "deduped_findings": deduped,
    }


def _extract_metadata(first_page) -> dict:
    """Extract report metadata from the first page header text."""
    text = first_page.extract_text() or ""
    lines = text.split("\n")

    metadata = {}
    for line in lines[:15]:  # Only check header area
        line = line.strip()
        if line.startswith("SCA scan:"):
            metadata["sca_scan"] = line.split(":", 1)[1].split(",")[0].strip()
        elif line.startswith("Contextual Analysis scan:"):
            metadata["contextual_analysis"] = line.split(":", 1)[1].split(",")[0].strip()
        elif line.startswith("Exported on:"):
            metadata["exported_on"] = line.split(":", 1)[1].strip()
        elif line.startswith("Package type:"):
            metadata["package_type"] = line.split(":", 1)[1].strip()
        elif line.startswith("Sha256:"):
            metadata["sha256"] = line.split(":", 1)[1].strip()
        elif line.startswith("Component name:"):
            metadata["component_name"] = line.split(":", 1)[1].strip()

    return metadata


def _is_header_row(row: list) -> bool:
    """Check if a row is the table header."""
    if not row or len(row) < 5:
        return False
    first_cell = (row[0] or "").lower().strip()
    return first_cell == "summary"


def _parse_table(table: list[list]) -> list[dict]:
    """Parse a single table into finding dicts."""
    if not table or len(table) < 2:
        return []

    # Find header row
    header_idx = -1
    for i, row in enumerate(table):
        if _is_header_row(row):
            header_idx = i
            break

    if header_idx < 0:
        # No header found — might be continuation from previous page
        # Try to parse as data rows with positional columns
        return _parse_data_rows(table, start=0)

    return _parse_data_rows(table, start=header_idx + 1)


def _parse_data_rows(table: list[list], start: int) -> list[dict]:
    """Parse data rows from a table, handling variable column counts."""
    findings = []

    for row in table[start:]:
        if not row or all(not cell for cell in row):
            continue

        # Pad row to at least 10 columns
        while len(row) < 10:
            row.append("")

        summary = _clean(row[0])
        cve_id = _clean(row[1])
        severity = _clean(row[2]).upper()
        jfrog_severity = _clean(row[3]).upper()
        component_path = _clean(row[4])
        component = _clean(row[5])
        infected_version = _clean(row[6])
        fix_version = _clean(row[7])
        # row[8] = edited (timestamp, not useful)
        applicability = _clean(row[9]) if len(row) > 9 else ""

        # Skip empty/header-only rows
        if not summary and not cve_id:
            continue
        # Skip if it looks like a continuation of header
        if summary.lower() == "summary":
            continue
        # Skip rows with no CVE and no meaningful content
        if not cve_id and len(summary) < 20:
            continue
        # Skip rows with no CVE at all (PDF artifact or continuation text)
        if not cve_id:
            continue

        # Normalize severity
        severity = _normalize_severity(severity)
        jfrog_severity = _normalize_severity(jfrog_severity)

        # Use JFrog severity as the effective severity (more accurate)
        effective_severity = jfrog_severity if jfrog_severity else severity

        finding = {
            "title": f"{cve_id} in {component}" if cve_id and component else (cve_id or summary[:80]),
            "severity": effective_severity,
            "jfrog_severity": jfrog_severity,
            "original_severity": severity,
            "description": summary,
            "cve_id": cve_id,
            "package_name": component,
            "package_version": infected_version,
            "fix_version": fix_version,
            "component_path": component_path,
            "applicability": applicability,
            "raw_json": json.dumps({
                "summary": summary,
                "cve_id": cve_id,
                "severity": severity,
                "jfrog_severity": jfrog_severity,
                "component": component,
                "component_path": component_path,
                "infected_version": infected_version,
                "fix_version": fix_version,
                "applicability": applicability,
            }),
        }
        findings.append(finding)

    return findings


def _deduplicate_findings(findings: list[dict]) -> list[dict]:
    """Deduplicate by CVE ID, merging affected components.

    Same CVE hitting multiple OS packages (e.g. libc-bin, libc-dev-bin, libc6)
    gets merged into one finding with all affected components listed.
    """
    seen = {}  # cve_id -> finding
    for f in findings:
        cve = f.get("cve_id", "")
        if not cve:
            # No CVE — keep as-is (use hash of description)
            key = hashlib.sha256(f.get("description", "").encode()).hexdigest()[:16]
            seen[key] = f
            continue

        if cve in seen:
            # Merge: append component to existing
            existing = seen[cve]
            existing_comp = existing.get("package_name", "")
            new_comp = f.get("package_name", "")
            if new_comp and new_comp not in existing_comp:
                existing["package_name"] = f"{existing_comp}, {new_comp}"
            # Keep higher severity
            if _severity_rank(f["severity"]) > _severity_rank(existing["severity"]):
                existing["severity"] = f["severity"]
                existing["jfrog_severity"] = f.get("jfrog_severity", "")
        else:
            seen[cve] = dict(f)  # Copy to avoid mutation

    return list(seen.values())


def _severity_rank(s: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get(s.upper(), 0)


def _normalize_severity(s: str) -> str:
    s = s.strip().upper()
    if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        return s
    if s in ("INFORMATION", "INFORMATIONAL"):
        return "INFO"
    return s or ""


def _clean(cell) -> str:
    """Clean a table cell value."""
    if cell is None:
        return ""
    s = str(cell).strip()
    # Replace common PDF artifacts
    s = s.replace("\n", " ").replace("\r", " ")
    # Collapse whitespace
    s = re.sub(r"\s+", " ", s)
    return s
