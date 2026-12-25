"""Offline evidence for inventory presentation and reviewed range corrections."""
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from backend.services.dependency_parser import (
    TreeEdge, _find_project_dirs, _setting_int, make_purl,
)


def projected_components(entries):
    """Collapse identical Maven projections only. Raw CycloneDX keeps every reference."""
    seen = set()
    for entry in entries:
        purl = entry.get("purl") or ""
        version = entry.get("version")
        if version and purl.startswith("pkg:maven/") and purl.endswith("@" + str(version)):
            key = (purl, entry.get("type"), entry.get("name"),
                   json.dumps(entry.get("licenses"), sort_keys=True),
                   json.dumps(entry.get("hashes"), sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
        yield entry


def _read(path):
    if path.is_symlink() or not path.is_file():
        return ""
    with path.open("rb") as stream:
        data = stream.read(2_000_001)
    if len(data) > 2_000_000:
        return ""
    return data.decode("utf-8-sig")


def _declarations(path):
    content = _read(path)
    if not content:
        return
    if path.name == "requirements.txt":
        for line in content.splitlines():
            pin = re.fullmatch(r"\s*([\w.-]+)\s*==\s*([\w.+!-]+)\s*(?:#.*)?", line, re.ASCII)
            if pin:
                yield make_purl("pypi", *pin.groups())
    elif path.name == "pom.xml":
        if "<!DOCTYPE" in content or "\x00" in content:
            return
        for item in ET.fromstring(content).findall("./{*}dependencies/{*}dependency"):
            group, name, version = [(item.findtext("{*}" + k) or "").strip()
                                    for k in ("groupId", "artifactId", "version")]
            if all(re.fullmatch(r"[\w.+-]+", x) for x in (group, name, version)):
                yield make_purl("maven", f"{group}/{name}", version)
    else:
        in_deps = False
        for line in re.sub(r"/\*.*?\*/", "", content, flags=re.S).splitlines():
            if re.fullmatch(r"\s*dependencies\s*\{\s*", line):
                in_deps = True
            elif "}" in line:
                in_deps = False
            elif in_deps:
                dep = re.fullmatch(
                    r"""\s*(?:api|implementation|runtimeOnly|compileOnly)\s*\(?\s*["']([\w.-]+):([\w.-]+):([\w.+-]+)["']\s*\)?\s*;?\s*""",
                    line,
                )
                if dep:
                    group, name, version = dep.groups()
                    yield make_purl("maven", f"{group}/{name}", version)


def declaration_edges(workspace, inventory):
    """Only attach direct evidence to already inventoried, matching releases."""
    depth = _setting_int("dependency_graph_project_dir_depth", 1)
    present = {row.get("purl") for row in inventory}
    for language, files in (("python", ("requirements.txt",)),
                            ("java", ("pom.xml", "build.gradle", "build.gradle.kts"))):
        for directory in _find_project_dirs(workspace, language, depth):
            for filename in files:
                try:
                    for purl in _declarations(Path(directory) / filename):
                        if purl in present:
                            yield TreeEdge(None, purl, 0, relation_source="manifest")
                except (OSError, ValueError, ET.ParseError):
                    continue


def locked_nuget_edges(root):
    """Only use resolved Direct entries, including distinct target-framework versions."""
    path = root / "packages.lock.json"
    try:
        data = json.loads(_read(path))
        for framework in data["dependencies"].values():
            for name, package in framework.items():
                if package.get("type") != "Direct" or not re.fullmatch(r"[\w.-]{1,214}", name):
                    continue
                version = package.get("resolved")
                if isinstance(version, str) and re.fullmatch(r"[\w.+-]{1,100}", version):
                    yield TreeEdge(None, make_purl("nuget", name, version), 0,
                                   relation_source="lockfile", child_resolved_by="nuget_lock",
                                   child_version_source=path.name)
    except (OSError, ValueError, AttributeError, KeyError, TypeError, RecursionError):
        return


# Reviewed OSV correction for a legacy inclusive upper bound. Restrict to the
# observed stale constraint and stable versions. Do not extrapolate to siblings.
# https://api.osv.dev/v1/vulns/GHSA-f23m-r3pf-42rh (2026-11-03)
# SHA256 67536ba08183152187af9fb0cd7733a0696eb3d6e8f4f323f9dbf6ee3ffbcb77
_REVIEWED_STARTS = {
    ("GHSA-f23m-r3pf-42rh", "CVE-2026-2950", "pkg:npm/lodash", "<=4.17.23 (semantic)"): (4, 17, 23),
}


def before_reviewed_start(component, advisory, identifier, raw):
    version = component.version or ""
    if not re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){2}", version):
        return False
    purl, _, release = (component.purl or "").rpartition("@")
    artifact = raw.get("artifact") or {}
    if (version != release or component.purl != artifact.get("purl")
            or artifact.get("version") != version or not isinstance(advisory, str)):
        return False
    matches = raw.get("matchDetails")
    if not isinstance(matches, list) or not matches:
        return False
    for match in matches:
        found = match.get("found") if isinstance(match, dict) else None
        if not isinstance(found, dict) or found.get("vulnerabilityID") != advisory:
            return False
        start = _REVIEWED_STARTS.get((advisory, identifier, purl, str(found.get("versionConstraint"))))
        if start is None or tuple(map(int, version.split("."))) >= start:
            return False
    return True
