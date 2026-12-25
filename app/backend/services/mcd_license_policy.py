"""MCD customer-specific OSS license policy classification."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Literal

from backend.services.license_classifier import normalize_license
from backend.services.sca_license_semantics import (
    LicenseBudgets,
    LicenseAnd,
    LicenseAtom,
    LicenseOr,
    LicenseWith,
    SPDXExpressionError,
    bounded_license_projection,
    get_license_budgets,
    is_license_projection_overflow,
    parse_spdx_expression,
    project_license_text,
)

MCDLicenseCategory = Literal["go", "caution", "stop", "unknown_stop"]


@dataclass(frozen=True)
class MCDLicenseClassification:
    category: MCDLicenseCategory
    label: str
    reason: str
    recommendation: str
    normalized_license: str | None


@dataclass(frozen=True)
class _MCDLicenseEvaluation:
    classification: MCDLicenseClassification
    rules: tuple[str, ...] = ()
    unsafe_failure: Literal["malformed", "budget"] | None = None


_LABELS: dict[MCDLicenseCategory, str] = {
    "go": "Go",
    "caution": "Caution",
    "stop": "Stop",
    "unknown_stop": "Unknown / Stop",
}

_RECOMMENDATIONS: dict[MCDLicenseCategory, str] = {
    "go": "Allowed under MCD policy. Preserve copyright, LICENSE, and NOTICE where applicable.",
    "caution": "Review before release. Confirm obligations or replace with a Go license.",
    "stop": "Not allowed under MCD policy without replacement or an explicit customer exception.",
    "unknown_stop": "Treat as Stop / legal review required because the license is missing, unknown, or unlisted by MCD policy.",
}

_GO_LICENSES = frozenset(
    {
        "public-domain",
        "bsd",
        "bsd-2-clause",
        "bsd-3-clause",
        "mit",
        "apache-1.1",
        "apache-2.0",
        "artistic-1.0",
        "php-3.0",
        "php-3.01",
        "psf-2.0",
        "zlib",
        "libpng",
        "bsl-1.0",
        "openssl",
        "ssleay",
        "wtfpl",
        "cc0-1.0",
        "cc-by-4.0",
        "unlicense",
        "0bsd",
        "isc",
    }
)

_CAUTION_LICENSES = frozenset(
    {
        "gpl-2.0",
        "gpl-2.0-only",
        "gpl-2.0-or-later",
        "lgpl-2.1",
        "lgpl-2.1-only",
        "lgpl-2.1-or-later",
        "mpl-1.1",
        "mpl-2.0",
        "cddl-1.0",
        "cddl-1.1",
        "cpl-1.0",
        "ipl-1.0",
        "epl-1.0",
        "epl-2.0",
        "apache-1.0",
    }
)

_STOP_LICENSES = frozenset(
    {
        "gpl-3.0",
        "gpl-3.0-only",
        "gpl-3.0-or-later",
        "lgpl-3.0",
        "lgpl-3.0-only",
        "lgpl-3.0-or-later",
        "gfdl-1.3",
        "cc-by-sa-4.0",
        "agpl-3.0",
        "agpl-3.0-only",
        "agpl-3.0-or-later",
        "sspl-1.0",
        "eupl-1.1",
        "eupl-1.2",
        "osl-3.0",
        "nposl-3.0",
        "afl-3.0",
        "artistic-2.0",
        "apsl-2.0",
        "rpsl-1.0",
        "rpl-1.5",
        "hpl",
        "sleepycat",
    }
)

_ALIASES = {
    "public domain": "public-domain",
    "apache 1.0": "apache-1.0",
    "apache-1.0": "apache-1.0",
    "apache 1.1": "apache-1.1",
    "apache-1.1": "apache-1.1",
    "boost": "bsl-1.0",
    "boost software license": "bsl-1.0",
    "php license": "php-3.0",
    "python software foundation license": "psf-2.0",
    "zlib/libpng": "zlib",
    "zlib/libpng license": "zlib",
    "openssl/ssleay": "openssl",
    "openssl / ssleay": "openssl",
    "cc by": "cc-by-4.0",
    "creative commons attribution": "cc-by-4.0",
    "academic free license": "afl-3.0",
    "non-profit open source license": "nposl-3.0",
    "gnu free documentation license": "gfdl-1.3",
    "gnu documentation license": "gfdl-1.3",
    "artistic license 2.0": "artistic-2.0",
    "apple public source license": "apsl-2.0",
    "realnetworks public source license": "rpsl-1.0",
    "reciprocal public license": "rpl-1.5",
    "honest public license": "hpl",
    "sleepycat license": "sleepycat",
}

_UNKNOWN_VALUES = frozenset({"", "unknown", "noassertion", "none", "null", "n/a"})
_CATEGORY_ORDER = {"go": 1, "caution": 2, "stop": 3, "unknown_stop": 4}


def _norm_one(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if stripped.lower() in _UNKNOWN_VALUES:
        return None
    normalized = normalize_license(stripped).strip()
    lowered = normalized.lower()
    return _ALIASES.get(lowered, lowered)


def _classify_single(value: str | None) -> MCDLicenseClassification:
    normalized = _norm_one(value)
    if normalized is None:
        return _result("unknown_stop", None, "License is missing or unknown under MCD policy.")
    if "with classpath-exception" in normalized or "with linking-exception" in normalized:
        if normalized.startswith("gpl-2.0"):
            return _result("caution", normalized, f"{normalized} is classified as Caution by MCD policy.")
    if normalized in _GO_LICENSES:
        return _result("go", normalized, f"{normalized} is listed in MCD Go licenses.")
    if normalized in _CAUTION_LICENSES:
        return _result("caution", normalized, f"{normalized} is classified as Caution by MCD policy.")
    if normalized in _STOP_LICENSES:
        return _result("stop", normalized, f"{normalized} is classified as Stop by MCD policy.")
    return _result("unknown_stop", normalized, f"{normalized} is not listed by MCD policy.")


def _result(
    category: MCDLicenseCategory,
    normalized: str | None,
    reason: str,
) -> MCDLicenseClassification:
    return MCDLicenseClassification(
        category=category,
        label=_LABELS[category],
        reason=reason,
        recommendation=_RECOMMENDATIONS[category],
        normalized_license=normalized,
    )


_EXPRESSION_CANDIDATE_RE = re.compile(r"\b(?:AND|OR|WITH)\b|[()]")


def _expression_result(node) -> MCDLicenseClassification:
    if isinstance(node, LicenseAtom):
        return _classify_single(node.value)
    if isinstance(node, LicenseWith):
        return _expression_result(node.license)
    results = [_expression_result(child) for child in node.children]
    if isinstance(node, LicenseAnd):
        chosen = max(results, key=lambda item: _CATEGORY_ORDER[item.category])
        return _result(
            chosen.category,
            chosen.normalized_license,
            f"SPDX AND obligations are classified as {chosen.label} by MCD policy.",
        )
    if isinstance(node, LicenseOr):
        known = [item for item in results if item.category != "unknown_stop"]
        if known:
            chosen = min(known, key=lambda item: _CATEGORY_ORDER[item.category])
            return _result(
                chosen.category,
                chosen.normalized_license,
                f"SPDX OR options are classified as {chosen.label} by MCD policy.",
            )
        return _result(
            "unknown_stop",
            None,
            "SPDX OR options are not listed by MCD policy.",
        )
    raise TypeError("Unsupported SPDX expression node")


def _expression_rules(node) -> list[str]:
    if isinstance(node, LicenseAtom):
        return []
    if isinstance(node, LicenseWith):
        rules = ["WITH=base license"]
        children = [node.license]
    elif isinstance(node, LicenseAnd):
        rules = ["AND=max risk"]
        children = node.children
    elif isinstance(node, LicenseOr):
        rules = ["OR=min risk"]
        children = node.children
    else:
        return []
    for child in children:
        for rule in _expression_rules(child):
            if rule not in rules:
                rules.append(rule)
    return rules


def _expression_reason(
    display: str,
    node,
    label: str,
) -> str:
    rules = _expression_rules(node)
    rule_summary = ", ".join(rules) if rules else "leaf classification"
    return (
        f"SPDX expression '{display}' applies {rule_summary}; "
        f"MCD result: {label}."
    )


def classify_mcd_license(
    license_text: str | None,
    *,
    budgets: LicenseBudgets | None = None,
) -> MCDLicenseClassification:
    budgets = budgets or get_license_budgets()
    return _classify_mcd_license_evaluation(
        license_text,
        budgets=budgets,
    ).classification


def _classify_mcd_license_evaluation(
    license_text: str | None,
    *,
    budgets: LicenseBudgets,
    entry_kind: Literal["license", "expression"] | None = None,
) -> _MCDLicenseEvaluation:
    if entry_kind == "expression":
        projection = bounded_license_projection(
            {"kind": "expression", "expression": license_text},
            None,
            budgets=budgets,
        )
    else:
        projection = project_license_text(license_text, budgets=budgets)
    if is_license_projection_overflow(projection.entries):
        return _MCDLicenseEvaluation(
            _result(
                "unknown_stop",
                None,
                "License data exceeds configured safety limits.",
            ),
            unsafe_failure="budget",
        )
    if projection.display is None:
        return _MCDLicenseEvaluation(_classify_single(None))
    value = projection.display
    if entry_kind == "license":
        return _MCDLicenseEvaluation(_classify_single(value))
    if entry_kind != "expression" and not _EXPRESSION_CANDIDATE_RE.search(value):
        return _MCDLicenseEvaluation(_classify_single(value))
    try:
        node = parse_spdx_expression(value, budgets=budgets)
        classification = _expression_result(node)
        return _MCDLicenseEvaluation(
            _result(
                classification.category,
                classification.normalized_license,
                _expression_reason(value, node, classification.label),
            ),
            rules=tuple(_expression_rules(node)),
        )
    except SPDXExpressionError as exc:
        return _MCDLicenseEvaluation(
            _result(
                "unknown_stop",
                None,
                "License expression is malformed under MCD policy.",
            ),
            unsafe_failure="budget" if exc.budget_name else "malformed",
        )


def classify_mcd_license_entries(
    licenses: object,
    fallback_license: str | None = None,
    *,
    budgets: LicenseBudgets | None = None,
) -> MCDLicenseClassification:
    budgets = budgets or get_license_budgets()
    projection = bounded_license_projection(
        licenses,
        fallback_license,
        budgets=budgets,
    )
    entries = projection.entries
    if is_license_projection_overflow(entries):
        return _result(
            "unknown_stop",
            None,
            "License data exceeds configured safety limits.",
        )
    if not entries:
        return classify_mcd_license(fallback_license, budgets=budgets)
    evaluations = [
        _classify_mcd_license_evaluation(
            entry.get("expression") or entry.get("id") or entry.get("name"),
            budgets=budgets,
            entry_kind=entry.get("kind"),
        )
        for entry in entries
    ]
    if len(evaluations) == 1:
        return evaluations[0].classification
    if any(evaluation.unsafe_failure for evaluation in evaluations):
        return _result(
            "unknown_stop",
            None,
            (
                "Independent license data is malformed or exceeds configured "
                "safety limits; MCD result: Unknown / Stop."
            ),
        )
    results = [evaluation.classification for evaluation in evaluations]
    chosen = max(results, key=lambda item: _CATEGORY_ORDER[item.category])
    rules: list[str] = []
    for evaluation in evaluations:
        for rule in evaluation.rules:
            if rule not in rules:
                rules.append(rule)
    rules.append("independent=max risk")
    return _result(
        chosen.category,
        chosen.normalized_license,
        (
            f"Independent licenses '{projection.display}' apply "
            f"{', '.join(rules)}; MCD result: {chosen.label}."
        ),
    )


def classify_mcd_licenses_bulk(
    components: list[dict],
    *,
    budgets: LicenseBudgets | None = None,
) -> dict[str, int]:
    budgets = budgets or get_license_budgets()
    distribution = {"go": 0, "caution": 0, "stop": 0, "unknown_stop": 0}
    for component in components:
        classification = classify_mcd_license_entries(
            component.get("licenses"),
            component.get("license"),
            budgets=budgets,
        )
        distribution[classification.category] += 1
    return distribution
