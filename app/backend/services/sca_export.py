"""SCA export functions: SPDX conversion, CSV exports, upgrade plan Markdown."""
from __future__ import annotations

import csv
import io
import json
import logging
import re

from backend.services.sca_license_semantics import (
    get_license_budgets,
    spdx_export_fields,
)

logger = logging.getLogger(__name__)


def _neutralize_csv_formula(value):
    """Keep untrusted text from being evaluated as a spreadsheet formula."""
    if (
        isinstance(value, str)
        and value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def _write_csv_row(writer, values) -> None:
    writer.writerow([_neutralize_csv_formula(value) for value in values])


# -- SPDX 2.3 Conversion --------------------------------------------------

def export_sbom_spdx(raw_sbom: str) -> dict:
    """Convert CycloneDX JSON (raw string) to SPDX 2.3 JSON dict."""
    cdx = json.loads(raw_sbom)
    meta = cdx.get("metadata", {})
    timestamp = meta.get("timestamp", "")
    tools = meta.get("tools", [])
    if isinstance(tools, dict):
        tools = tools.get("components", [])
    tool_name = tools[0].get("name", "unknown") if tools else "unknown"

    packages = []
    license_budgets = get_license_budgets()
    used_ids = set()
    references = {}
    for comp in cdx.get("components", []):
        declared, comments = spdx_export_fields(
            comp.get("licenses"),
            budgets=license_budgets,
        )
        base_id = "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", comp.get("name", "unknown").replace("@", ""))
        package_id = base_id
        suffix = 1
        while package_id in used_ids:
            suffix += 1
            package_id = f"{base_id}-{suffix}"
        used_ids.add(package_id)
        ref = comp.get("bom-ref")
        if ref:
            references[ref] = package_id if ref not in references else None
        pkg = {
            "SPDXID": package_id,
            "name": comp.get("name", ""),
            "versionInfo": comp.get("version", ""),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseDeclared": declared,
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        if comments:
            pkg["licenseComments"] = comments
        if comp.get("purl"):
            pkg["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": comp["purl"],
            }]
        packages.append(pkg)

    edges = set()
    for node in cdx.get("dependencies") or []:
        parent = references.get(node.get("ref"))
        if parent:
            for ref in node.get("dependsOn") or []:
                child = references.get(ref)
                if child:
                    edges.add((parent, child))
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"SBOM-{cdx.get('serialNumber', 'unknown')}",
        "documentNamespace": f"https://spdx.org/spdxdocs/{cdx.get('serialNumber', 'unknown')}",
        "creationInfo": {
            "created": timestamp,
            "creators": [f"Tool: {tool_name}"],
            "licenseListVersion": "3.19",
        },
        "packages": packages,
        "documentDescribes": [p["SPDXID"] for p in packages],
        "relationships": [{"spdxElementId": parent, "relationshipType": "DEPENDS_ON",
                           "relatedSpdxElement": child} for parent, child in sorted(edges)],
    }


# -- SBOM CSV Export -------------------------------------------------------

def export_sbom_csv(components: list[dict]) -> str:
    """Export SBOM components as CSV string."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    header = [
        "Name", "Version", "PURL", "License", "License Risk",
        "MCD License Category", "MCD License Reason", "MCD License Recommendation",
        "Is Direct", "Dependency Relation", "Dependency Evidence",
        "Vuln Count", "Highest Severity",
    ]
    writer.writerow(header)
    for c in components:
        _write_csv_row(writer, [
            c.get("name", ""),
            c.get("version", ""),
            c.get("purl", ""),
            c.get("license", ""),
            c.get("license_risk", "unknown"),
            c.get("mcd_license_category", ""),
            c.get("mcd_license_reason", ""),
            c.get("mcd_license_recommendation", ""),
            c.get("is_direct", False),
            c.get("dependency_relation", "unknown"),
            c.get("dependency_evidence", "inventory_only"),
            c.get("vuln_count", 0),
            c.get("highest_severity", ""),
        ])
    return buf.getvalue()


# -- CVE Vulnerability CSV Export ------------------------------------------

def export_cve_csv(vulnerabilities: list[dict], *, matching_status: str | None = None) -> str:
    """Export SCA vulnerabilities as CSV string."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    header = [
        "CVE ID", "Advisory", "Package", "Version", "Severity",
        "AI Priority", "Fix Versions", "Fix State", "Description", "依赖用途",
    ]
    if matching_status:
        # Preserve the number of records, even when the result is empty.
        header.append(f"漏洞匹配（{matching_status}）")
    writer.writerow(header)
    for v in vulnerabilities:
        fix_versions = v.get("fix_versions", "")
        if isinstance(fix_versions, str):
            try:
                fix_versions = ", ".join(json.loads(fix_versions))
            except (json.JSONDecodeError, TypeError):
                pass
        elif isinstance(fix_versions, list):
            fix_versions = ", ".join(fix_versions)
        _write_csv_row(writer, [
            v.get("cve_id", ""),
            v.get("advisory_id", ""),
            v.get("package_name", ""),
            v.get("package_version", ""),
            v.get("severity", ""),
            v.get("ai_priority", ""),
            fix_versions,
            v.get("fix_state", ""),
            v.get("description", ""),
            v.get("result_scope", "用途未知"),
            *([matching_status] if matching_status else []),
        ])
    return buf.getvalue()


# -- Upgrade Plan Markdown Export ------------------------------------------

_TIER_LABELS = {
    "tier1_force": "Tier 1 \u00b7 Direct Fix",
    "tier2_proper": "Tier 2 \u00b7 Ancestor Upgrade",
    "tier3_internal": "Tier 3 \u00b7 Internal",
}


def export_upgrade_plan_md(
    plan: dict,
    project_name: str,
    branch: str,
) -> str:
    """Export upgrade plan as Markdown string."""
    lines = []
    levers = plan.get("levers", [])
    graph_mode = plan.get("graph_mode", False)
    timestamp = plan.get("generation_timestamp", "N/A")

    lines.append(f"# Upgrade Plan \u2014 {project_name} ({branch})")
    lines.append("")
    mode_str = "Graph-aware" if graph_mode else "Flat"
    lines.append(f"Generated: {timestamp} | Mode: {mode_str}")
    lines.append("AI generated: " + ("Yes" if plan.get("ai_generated") is True else "No"))
    lines.append("")

    tier_counts: dict[str, int] = {}
    internal_levers = []
    normal_levers = []
    for lev in levers:
        tier = lev.get("fix_tier", "unknown")
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        if lev.get("requires_internal_action"):
            internal_levers.append(lev)
        else:
            normal_levers.append(lev)

    lines.append("## Summary")
    lines.append(f"- Total levers: {len(levers)}")
    for tier_key, label in _TIER_LABELS.items():
        if tier_counts.get(tier_key, 0) > 0:
            lines.append(f"- {label}: {tier_counts[tier_key]}")
    lines.append("")

    if normal_levers:
        lines.append("## Recommendations")
        lines.append("")
        for i, lev in enumerate(normal_levers, 1):
            pkg = lev.get("lever_package", "?")
            cur = lev.get("lever_current_version", "?")
            tgt = lev.get("lever_target_version") or "TBD (version conflict)"
            conf = lev.get("confidence", "?")
            tier = _TIER_LABELS.get(lev.get("fix_tier", ""), "Unknown Tier")
            lines.append(f"### {i}. {pkg} {cur} \u2192 {tgt} [{tier} \u00b7 {conf.title()} Confidence]")
            fixes = lev.get("fixes_vulns", [])
            if fixes:
                fix_str = ", ".join(f'{f["cve_id"]} ({f["component"]})' for f in fixes)
                lines.append(f"**Fixes:** {fix_str}")
            chains = lev.get("impact_chains", [])
            if chains:
                lines.append(f"**Impact:** {len(chains)} transitive dependencies affected")
            reason = lev.get("reason", "")
            if reason:
                lines.append(f"**Note:** {reason}")
            lines.append("")

    if internal_levers:
        lines.append("## Internal Packages (Requires Team Action)")
        lines.append("")
        for lev in internal_levers:
            pkg = lev.get("lever_package", "?")
            cur = lev.get("lever_current_version", "?")
            fixes = lev.get("fixes_vulns", [])
            cve_str = ", ".join(f["cve_id"] for f in fixes) if fixes else "N/A"
            lines.append(f"- **{pkg}** ({cur}) \u2014 CVEs: {cve_str}")
        lines.append("")

    if not levers and plan.get("recommendations"):
        lines.extend(["## Recommendations (Legacy Format)", ""])
        for index, rec in enumerate(plan["recommendations"], 1):
            if not isinstance(rec, dict):
                continue
            lines.append(f"### {index}. {rec.get('package', '?')} {rec.get('current_version', '?')} → {rec.get('target_version', '?')}")
            lines.append(f"Priority: {rec.get('priority', 'unknown')} | Breaking risk: {rec.get('breaking_risk', 'unknown')}")
            lines.extend([str(rec.get("reason") or ""), ""])

    return "\n".join(lines)
