"""License risk classification with 3-tier defaults + Settings policy override.

Risk levels:
    high_risk   — strong copyleft (GPL, AGPL, SSPL) — commercial use
                  requires open-source
    medium_risk — weak copyleft (LGPL, MPL, EPL) — dynamic linking OK,
                  modifications need open-source
    low_risk    — permissive (MIT, Apache, BSD) — minimal restrictions
    unknown     — no license info or not in any category
"""
from __future__ import annotations

from fnmatch import fnmatch
import re

# ── Built-in defaults ────────────────────────────────────────────
_HIGH_RISK = frozenset({
    "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
    "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "SSPL-1.0", "EUPL-1.2", "OSL-3.0",
})
_MEDIUM_RISK = frozenset({
    "LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MPL-2.0", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CC-BY-SA-4.0",
})
_LOW_RISK = frozenset({
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC",
    "Unlicense", "0BSD", "CC0-1.0", "Zlib", "BSL-1.0",
    "PSF-2.0", "Artistic-2.0",
})

# Case-insensitive lookup
_DEFAULT_MAP: dict[str, str] = {}
for _lic in _HIGH_RISK:
    _DEFAULT_MAP[_lic.lower()] = "high_risk"
for _lic in _MEDIUM_RISK:
    _DEFAULT_MAP[_lic.lower()] = "medium_risk"
for _lic in _LOW_RISK:
    _DEFAULT_MAP[_lic.lower()] = "low_risk"

# ── Alias: common non-SPDX names → SPDX ID ──────────────────────
# Registries (especially PyPI) return verbose names; normalize them.
_ALIAS: dict[str, str] = {
    # Apache
    "the apache software license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache software license, version 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache license": "Apache-2.0",
    # MIT
    "mit license": "MIT",
    "the mit license": "MIT",
    "mit licence": "MIT",
    "the mit license (mit)": "MIT",
    # BSD
    "bsd license": "BSD-3-Clause",
    "bsd": "BSD-3-Clause",
    "bsd-3": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "modified bsd license": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "bsd-2": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "simplified bsd license": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "2-clause bsd license": "BSD-2-Clause",
    # ISC
    "isc license": "ISC",
    "isc license (iscl)": "ISC",
    # GPL
    "gnu general public license v2 (gplv2)": "GPL-2.0",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0",
    "gplv2": "GPL-2.0",
    "gpl-2": "GPL-2.0",
    "gpl 2.0": "GPL-2.0",
    "gpl v2": "GPL-2.0",
    "gnu general public license v3 (gplv3)": "GPL-3.0",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0",
    "gplv3": "GPL-3.0",
    "gpl-3": "GPL-3.0",
    "gpl 3.0": "GPL-3.0",
    "gpl v3": "GPL-3.0",
    "gnu gpl v3": "GPL-3.0",
    # LGPL
    "lglp-2.1-or-later": "LGPL-2.1-or-later",
    "lglp-2.1": "LGPL-2.1",
    "lgpl-2.1+": "LGPL-2.1-or-later",
    "lgplv2.1": "LGPL-2.1",
    "lgplv2.1+": "LGPL-2.1-or-later",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.1",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.1",
    "lgplv2": "LGPL-2.1",
    "lgplv2+": "LGPL-2.1",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0",
    "lgplv3": "LGPL-3.0",
    "lgplv3+": "LGPL-3.0",
    # AGPL
    "gnu affero general public license v3": "AGPL-3.0",
    "agplv3": "AGPL-3.0",
    # MPL
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mpl-2": "MPL-2.0",
    # EPL
    "eclipse public license 1.0": "EPL-1.0",
    "eclipse public license 2.0": "EPL-2.0",
    # Unlicense / CC0
    "the unlicense": "Unlicense",
    "the unlicense (unlicense)": "Unlicense",
    "public domain": "Unlicense",
    "cc0 1.0 universal": "CC0-1.0",
    "cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0",
    # PSF / Python
    "python software foundation license": "PSF-2.0",
    "psf license": "PSF-2.0",
    "psf": "PSF-2.0",
    "python software foundation": "PSF-2.0",
    # Artistic
    "artistic license 2.0": "Artistic-2.0",
    # Zlib
    "zlib license": "Zlib",
    "zlib/libpng license": "Zlib",
}


def normalize_license(license_str: str) -> str:
    """Normalize a license string to SPDX ID if a known alias exists."""
    if not license_str:
        return license_str
    stripped = license_str.strip()
    alias_hit = _ALIAS.get(stripped.lower())
    if alias_hit:
        return alias_hit
    return stripped


def _classify_single_id(license_id: str, policy: dict | None) -> str:
    """Classify a single SPDX license identifier."""
    lid = license_id.strip()
    if not lid:
        return "unknown"

    # Normalize alias first
    lid = normalize_license(lid)
    lid_lower = lid.lower()

    if policy:
        # Priority 1: override (exact match, case-insensitive)
        overrides = policy.get("override", {})
        for k, v in overrides.items():
            if k.lower() == lid_lower:
                return v

        # Priority 2: denied → high_risk (glob match)
        for pat in policy.get("denied", []):
            if fnmatch(lid_lower, pat.lower()):
                return "high_risk"

        # Priority 3: allowed → low_risk (glob match)
        for pat in policy.get("allowed", []):
            if fnmatch(lid_lower, pat.lower()):
                return "low_risk"

    # Priority 4: built-in defaults
    if lid_lower in _DEFAULT_MAP:
        return _DEFAULT_MAP[lid_lower]

    return "unknown"


_RISK_ORDER = {"high_risk": 3, "medium_risk": 2, "low_risk": 1, "unknown": 0}
_EXPRESSION_OPERATOR_RE = re.compile(r"\s+(?:AND|OR|WITH)\s+", re.IGNORECASE)
_AND_OR_RE = re.compile(r"\s+(?:AND|OR)\s+", re.IGNORECASE)
_WITH_RE = re.compile(r"\s+WITH\s+", re.IGNORECASE)


def _expression_license_ids(license_str: str) -> list[str]:
    """Extract base license IDs while ignoring SPDX exception identifiers."""
    if not _EXPRESSION_OPERATOR_RE.search(license_str):
        return [license_str]
    without_parentheses = license_str.replace("(", " ").replace(")", " ")
    terms = _AND_OR_RE.split(without_parentheses)
    return [
        _WITH_RE.split(term, maxsplit=1)[0].strip()
        for term in terms
        if term.strip()
    ]


def classify_license(
    license_str: str | None,
    policy: dict | None = None,
) -> str:
    """Classify a license string, handling SPDX expressions (OR/AND).

    Returns: 'high_risk' | 'medium_risk' | 'low_risk' | 'unknown'
    """
    if not license_str or not license_str.strip():
        return "unknown"

    worst = "unknown"
    for part in _expression_license_ids(license_str):
        risk = _classify_single_id(part, policy)
        if _RISK_ORDER[risk] > _RISK_ORDER[worst]:
            worst = risk
    return worst


def classify_licenses_bulk(
    components: list[dict],
    policy: dict | None = None,
) -> dict[str, int]:
    """Classify a list of components and return risk distribution.

    Args:
        components: List of dicts with 'license' key.
        policy: Optional Settings policy override.

    Returns: {"high_risk": N, "medium_risk": N, "low_risk": N, "unknown": N}
    """
    dist = {"high_risk": 0, "medium_risk": 0, "low_risk": 0, "unknown": 0}
    for comp in components:
        risk = classify_license(comp.get("license"), policy)
        dist[risk] += 1
    return dist
