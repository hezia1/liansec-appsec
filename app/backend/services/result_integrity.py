"""Shared rules for combining stored observations and reporting incomplete imports."""

import json
import re
from urllib.parse import unquote


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NEGLIGIBLE", "UNKNOWN")


def severity_order(value):
    name = str(value or "UNKNOWN").upper()
    return (SEVERITIES.index(name) if name in SEVERITIES else len(SEVERITIES), name)


def json_object(raw):
    if isinstance(raw, dict):
        return dict(raw)
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def rating_history(raw, *ratings):
    previous = json_object(raw).get("liansec_severities")
    values = previous if isinstance(previous, list) else []
    return sorted({str(v).upper() for v in [*values, *ratings] if v}, key=severity_order)


def package_identity(purl):
    """Unversioned ecosystem and namespace, without platform qualifiers."""
    path = str(purl or "").split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("pkg:") or "/" not in path:
        return ""
    prefix, _, last = path.rpartition("/")
    name = unquote(last.split("@", 1)[0])
    if prefix == "pkg:pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return unquote(prefix) + "/" + name


def import_gaps(sbom):
    diagnostics = json_object(getattr(sbom, "sca_diagnostics", None))
    ingest = json_object(diagnostics.get("grype_ingest"))
    return sum(value for key in ("skipped_no_component", "skipped_no_id")
               if isinstance(value := ingest.get(key), int) and value > 0)


def finding_identity(data):
    return (data.get("source", "unknown"), data.get("title") or "",
            data.get("file_path") or "", data.get("line_number"), data.get("cwe_id"),
            data.get("cve_id"), data.get("package_name"), data.get("package_version") or "")


def merge_scan_ratings(observations):
    """Consolidate final ratings while preserving the model's original output fields."""
    from backend.services.result_parser import normalize_finding

    selected = {}
    for item in observations:
        normalized = normalize_finding(item)
        key = finding_identity(normalized)
        current = selected.get(key)
        if current is None:
            selected[key] = (item, normalized["severity"])
            continue
        previous, old_level = current
        level = normalized["severity"]
        if level == old_level:
            continue
        ratings = rating_history(previous.get("raw_json"), old_level, level)
        winner = item if severity_order(level) < severity_order(old_level) else previous
        raw = json_object(winner.get("raw_json"))
        raw["liansec_severities"] = ratings
        selected[key] = ({**winner, "raw_json": json.dumps(raw, ensure_ascii=False)}, ratings[0])
    return [item for item, _ in selected.values()]


def revision_anchor(item):
    """A provisional classification can change while a single observation is written."""
    if (item.get("source") != "ai" or item.get("cwe_id") not in {"CWE-78", "CWE-88"}
            or not item.get("file_path") or not item.get("line_number")
            or not str(item.get("vulnerable_code") or "").strip()
            or item.get("cve_id") or item.get("package_name")):
        return None
    raw = json_object(item.get("raw_json"))
    return (item["file_path"], item["line_number"], raw.get("line_end"), item["vulnerable_code"])


def final_revisions(items, reviews):
    """Only retire a draft when exactly one classification reached the final review."""
    final = {(v.get("file"), v.get("line"), v.get("title")) for v in reviews if isinstance(v, dict)}
    groups = {}
    for item in items:
        anchor = revision_anchor(item)
        if anchor:
            groups.setdefault(anchor, {})[finding_identity(item)] = item
    replacements = {}
    for group in groups.values():
        if len(group) != 2 or len({v["cwe_id"] for v in group.values()}) != 2:
            continue
        chosen = [v for v in group.values() if (v["file_path"], v["line_number"], v["title"]) in final]
        if len(chosen) == 1:
            draft = next(v for v in group.values() if v is not chosen[0])
            replacements[finding_identity(draft)] = chosen[0]
    return replacements
