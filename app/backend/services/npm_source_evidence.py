"""Bind npm lock entries and static dependencies to exact SBOM components."""
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote


def collect_npm_evidence(workspace, components):
    coordinates = {}
    for component in components:
        purl = component.get("purl") or ""
        match = re.fullmatch(r"pkg:npm/([^?#]+)@([^@/?#]+)", purl)
        if match:
            coordinates[purl] = tuple(unquote(value) for value in match.groups())
    evidence = {"status": "unresolved_lock", "packages": {}, "uses": {}}
    if not coordinates or not workspace:
        return evidence
    root = Path(workspace).resolve()
    if not any((root / lock).is_file() for lock in ("package-lock.json", "bun.lock")):
        return evidence
    try:
        run = subprocess.run(["node", "--max-old-space-size=192", str(Path(__file__).with_suffix(".cjs")),
                              str(root)], capture_output=True, text=True,
                             encoding="utf8", timeout=45, check=True)
        parsed = json.loads(run.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return {**evidence, "status": "analysis_failed"}
    evidence["status"] = parsed["status"]
    evidence["syntaxes"] = parsed.get("syntaxes", [])
    for purl, (name, version) in coordinates.items():
        coordinate = f"{name}@{version}"
        pkg = parsed["packages"].get(coordinate)
        if pkg and pkg["version"] == version:
            evidence["packages"][purl] = pkg
            evidence["uses"][purl] = parsed["uses"].get(coordinate, [])
    return evidence
