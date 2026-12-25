"""Checklist builder and trust score computation."""

from __future__ import annotations

from backend.agent_scan.rules.base import RuleCategory


def build_checklist(
    categories: list[RuleCategory],
    findings: list[dict],
    skipped_categories: list[str],
    not_run_reason: str | None = None,
) -> dict:
    finding_by_rule: dict[str, list[dict]] = {}
    for f in findings:
        rule_id = f.get("rule_id")
        if rule_id:
            finding_by_rule.setdefault(rule_id, []).append(f)

    result_cats = []
    total_rules = 0
    rules_skipped = 0

    for cat in categories:
        total_rules += cat.rule_count
        if cat.name in skipped_categories or not_run_reason:
            rules_skipped += cat.rule_count
            result_cats.append({
                "name": cat.name,
                "rule_count": cat.rule_count,
                "matched": 0,
                "status": "skipped",
                "skip_reason": not_run_reason or "Not applicable for this target type",
            })
            continue

        matched_findings = []
        for rule_id in cat.rule_ids:
            matched_findings.extend(finding_by_rule.get(rule_id, []))

        matched_count = len(matched_findings)
        result_cats.append({
            "name": cat.name,
            "rule_count": cat.rule_count,
            "matched": matched_count,
            "status": "found" if matched_count > 0 else "clean",
            "findings_ids": [
                f.get("id") for f in matched_findings if f.get("id")
            ],
        })

    # Count AI findings
    ai_findings = [f for f in findings if f.get("source") == "ai"]
    ai_denoised = [f for f in findings if f.get("ai_verdict")]

    rules_executed = total_rules - rules_skipped
    return {
        "not_run_reason": not_run_reason,
        "categories": result_cats,
        "total_rules": total_rules,
        "rules_executed": rules_executed,
        "rules_skipped": rules_skipped,
        "coverage_pct": (
            round(rules_executed / total_rules * 100, 1)
            if total_rules > 0
            else 0.0
        ),
        "ai_coverage": {
            "independent_findings": len(ai_findings),
            "denoised_findings": len(ai_denoised),
            "dimensions": _get_ai_dimensions(),
        },
    }


# AI audit dimensions (from builtin skill templates)
AI_SKILL_DIMENSIONS = [
    "Hidden Behavior / Bait-and-Switch",
    "Data Exfiltration Channels",
    "Privilege Escalation",
    "Prompt Injection (Semantic)",
    "Supply Chain Risks",
    "Persistence Mechanisms",
    "Code Obfuscation",
    "Reverse Shell / C2",
    "Credential Theft",
    "Destructive Actions",
    "Agent Identity File Access",
    "Process & Network Reconnaissance",
    "Browser Session Access",
    "Runtime Package Download",
]

AI_MCP_DIMENSIONS = [
    "Tool Description Injection",
    "SSRF / Internal Network Access",
    "Resource Injection",
    "Cross-MCP Attacks",
    "Function Priority Hijacking",
    "Transport Security",
    "Data Leakage via Tools",
    "Typosquatting",
    "Schema Abuse",
    "Credential Theft via MCP",
]

AI_INJECTION_DIMENSIONS = [
    "Direct Injection",
    "Indirect Injection (Data-borne)",
    "System Prompt Extraction",
    "Role-Play Jailbreak",
    "Tool/Function Manipulation",
    "Multi-Turn Attacks",
    "Encoding Bypass",
    "Hidden Instructions",
    "Semantic Manipulation",
    "Cross-Context Injection",
]


def _get_ai_dimensions() -> list[dict]:
    """Return AI audit dimensions for checklist display."""
    all_dims = []
    for d in AI_SKILL_DIMENSIONS:
        all_dims.append({"name": d, "scope": "skill/plugin"})
    for d in AI_MCP_DIMENSIONS:
        all_dims.append({"name": d, "scope": "mcp"})
    for d in AI_INJECTION_DIMENSIONS:
        all_dims.append({"name": d, "scope": "all"})
    return all_dims


def compute_trust_score(findings: list[dict], coverage_pct: float) -> float:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        severity = str(finding.get("severity") or "INFO").upper()
        counts[severity if severity in counts else "INFO"] += 1

    coverage_adjustment = 0.0
    if coverage_pct >= 90:
        coverage_adjustment = 2.0
    elif coverage_pct < 50:
        coverage_adjustment = -3.0

    if counts["CRITICAL"]:
        score = 58.0
        score -= min(10.0, (counts["CRITICAL"] - 1) * 4.0)
        score -= min(8.0, counts["HIGH"] * 2.0)
        score -= min(5.0, counts["MEDIUM"] * 0.8)
        score -= min(2.0, counts["LOW"] * 0.3)
        return round(max(35.0, min(60.0, score + coverage_adjustment)), 1)

    if counts["HIGH"]:
        score = 80.0
        score -= min(14.0, counts["HIGH"] * 4.0)
        score -= min(6.0, counts["MEDIUM"] * 0.8)
        score -= min(2.0, counts["LOW"] * 0.25)
        return round(max(60.0, min(80.0, score + coverage_adjustment)), 1)

    if counts["MEDIUM"]:
        score = 90.0
        score -= min(18.0, counts["MEDIUM"] * 1.6)
        score -= min(3.0, counts["LOW"] * 0.3)
        return round(max(70.0, min(90.0, score + coverage_adjustment)), 1)

    if counts["LOW"]:
        score = 95.0 - min(8.0, counts["LOW"] * 1.0)
        return round(max(85.0, min(95.0, score + coverage_adjustment)), 1)

    score = 100.0 if coverage_pct >= 90 else 95.0 + max(0.0, coverage_pct) / 90.0 * 5.0
    return round(max(0.0, min(100.0, score)), 1)
