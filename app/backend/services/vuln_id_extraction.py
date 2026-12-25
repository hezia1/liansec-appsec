"""Grype vuln ID extraction — shared between grype_plugin and sbom_service.

Extracts two separate identifiers from a grype **match** dict (the element
of ``matches[]`` in grype's JSON output):

- ``cve_id``: first ``CVE-*`` id from ``match.relatedVulnerabilities[]``,
  fallback to ``match.vulnerability.id`` if that is itself a CVE,
  else ``None``.
- ``advisory_id``: ``match.vulnerability.id`` if it is a non-CVE advisory
  (``GHSA-`` / ``OSV-`` / ``RUSTSEC-`` / ``GO-``), else ``None``.

**Critical grype JSON shape** (confirmed from live DB inspection
2026-04-09): ``relatedVulnerabilities`` lives at the **match level**, as a
sibling of ``vulnerability`` — NOT nested inside the vulnerability object.
The PR-AB initial commit incorrectly looked for ``vuln.relatedVulnerabilities``
and never found any CVE aliases. This fix takes the full match dict.

Example::

    {
      "vulnerability": { "id": "GHSA-vrm6-8vpv-qv8q", ... },
      "relatedVulnerabilities": [ { "id": "CVE-2026-1526", ... } ],
      "matchDetails": [...],
      "artifact": {...}
    }

Accepts legacy input where only the ``vulnerability`` dict is passed — in
that case ``related`` defaults to ``[]`` and only the primary id is classified.
"""
from typing import Any


def extract_grype_ids(match: dict[str, Any]) -> tuple[str | None, str | None]:
    """Returns ``(cve_id, advisory_id)``.

    Accepts a grype match dict with keys ``vulnerability`` and
    ``relatedVulnerabilities``. For backwards compatibility, also accepts a
    bare vulnerability dict (detected by the absence of the
    ``vulnerability`` key) — in that case ``relatedVulnerabilities`` is not
    searched and only the primary id is classified.
    """
    if not isinstance(match, dict):
        return None, None

    # Detect shape: match dict (has "vulnerability" sub-key) vs bare vuln dict
    if "vulnerability" in match and isinstance(match.get("vulnerability"), dict):
        vuln = match["vulnerability"]
        related = match.get("relatedVulnerabilities") or []
    else:
        # Legacy: bare vulnerability dict passed in
        vuln = match
        related = match.get("relatedVulnerabilities") or []

    if not isinstance(related, list):
        related = []

    primary = (vuln.get("id") or "") or ""

    cve_id: str | None = None
    for r in related:
        if isinstance(r, dict):
            rid = (r.get("id") or "") or ""
            if rid.startswith("CVE-"):
                cve_id = rid
                break

    if cve_id is None and primary.startswith("CVE-"):
        cve_id = primary

    advisory_id: str | None = None
    if primary.startswith(("GHSA-", "OSV-", "RUSTSEC-", "GO-")):
        advisory_id = primary

    return cve_id, advisory_id
