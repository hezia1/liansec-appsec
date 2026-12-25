"""Bind Maven binary method references to the SBOM produced from this workspace."""
import os
import json
import re
import subprocess
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote


def advisory_snapshot(purls):
    """Read the operator's offline mapping once per SBOM, outside the scanned tree."""
    path = os.environ.get("SCA_JAVA_ADVISORY_MAP")
    if not path:
        return {"status": "not_configured", "packages": {}}
    try:
        if not Path(path).is_absolute():
            raise ValueError("absolute catalog path required")
        with open(path, "rb") as stream:
            raw = stream.read(2 * 1024**2 + 1)
        if len(raw) > 2 * 1024**2:
            raise ValueError("catalog too large")
        catalog = json.loads(raw)
        if not isinstance(catalog, dict) or catalog.get("schema") != 1 or not isinstance(catalog.get("packages"), dict):
            raise ValueError("invalid catalog")
        packages = {}
        for purl in purls:
            for advisory, record in catalog["packages"].get(purl, {}).items():
                source, targets = record["source"], record["targets"]
                if not (isinstance(source, str) and source.strip() and isinstance(targets, list)
                        and targets and all(isinstance(t, str) and re.fullmatch(r"[^#\s]+#[^#(]+\([^()]*\)", t) for t in targets)):
                    raise ValueError("invalid mapping")
                packages.setdefault(purl, {})[advisory] = {"source": source, "targets": targets}
        return {"status": "available", "packages": packages}
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return {"status": "invalid_catalog", "packages": {}}


def java_advisory_assessment(evidence, purl, advisory):
    catalog = evidence.get("advisories") or {}
    record = catalog.get("packages", {}).get(purl, {}).get(advisory)
    result = {"status": "unknown", "runtime": "unverified"}
    if not record:
        if catalog.get("status") == "invalid_catalog":
            return {**result, "reason": "本次扫描无法读取有效的本地公告映射文件。"}
        return {**result, "reason": "本次清单缺少有效的公告与组件版本功能映射。"}
    result.update(record)
    uses = evidence.get("uses", {}).get(purl, [])
    matches = [site for site in uses if site["target"] in record["targets"]]
    if matches and evidence.get("status") == "analyzed":
        return {**result, "status": "affected_call", "matches": matches,
                "reason": "源码调用与公告映射的函数签名一致。"}
    if (evidence.get("status") != "analyzed" or purl not in evidence.get("indexed", [])
            or purl in evidence.get("limited", [])):
        return {**result, "reason": "缺少完整的源码、版本符号或调用记录。"}
    if uses:
        return {**result, "status": "other_calls", "reason": "已解析的直接调用仅命中组件的其他函数。"}
    return {**result, "status": "component_only", "reason": "清单含此版本，在已解析源码中未观察到直接调用。"}


def collect_java_evidence(workspace, components):
    root = Path(workspace).resolve()
    coordinates = {}
    for component in components:
        purl = component.get("purl") or ""
        if purl.startswith("pkg:maven/"):
            coordinate = unquote(purl[10:].split("?")[0].split("#")[0])
            coordinates[coordinate] = purl
    result = {"status": "no_maven_components", "uses": {}, "files": 0,
              "indexed": [], "limited": [], "advisories": advisory_snapshot(
                  p for p in coordinates.values() if "?" not in p and "#" not in p)}
    if not coordinates:
        return result
    sources, jars = [], []
    for directory, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", ".gradle"})
        for name in sorted(files):
            path = Path(directory, name)
            if path.is_symlink() or any(c in str(path) for c in "\r\n\t"):
                continue
            if name.endswith(".java"):
                sources.append(path)
            elif name.endswith(".jar"):
                jars.append(path)
            if len(sources) > 1500 or len(jars) > 300:
                return {**result, "status": "input_limit"}
    result["files"] = len(sources)
    if not sources:
        return {**result, "status": "no_java_sources"}
    for coordinate in coordinates:
        match = re.fullmatch(r"([\w.-]+)/([\w.-]+)@([\w.+-]+)", coordinate)
        if not match:
            continue
        group, artifact, version = match.groups()
        if any(not part or part in {".", ".."} for part in [*group.split("."), artifact, version]):
            continue
        relative = Path(*group.split("."), artifact, version, f"{artifact}-{version}.jar")
        for cache in (Path("/app/data/.m2/repository"), Path("/usr/share/maven-repo")):
            cached = cache / relative
            if cached.is_file():
                jars.append(cached)
                break
    if len(jars) > 300 or sum(p.stat().st_size for p in jars) > 256 * 1024**2:
        return {**result, "status": "input_limit"}
    # Only index archives with a unique, matching embedded Maven identity.
    owners = defaultdict(set)
    classpath = []
    for jar in jars:
        with zipfile.ZipFile(jar) as archive:
            names = archive.namelist()
            props = [n for n in names if n.startswith("META-INF/maven/") and n.endswith("/pom.properties")]
            if len(props) != 1 or archive.getinfo(props[0]).file_size > 32768:
                continue
            if "META-INF/MANIFEST.MF" in names:
                manifest = archive.getinfo("META-INF/MANIFEST.MF")
                if manifest.file_size > 65536 or b"class-path:" in archive.read(manifest).lower():
                    continue
            fields = dict(line.split("=", 1) for line in archive.read(props[0]).decode("latin1").splitlines() if "=" in line)
            key = "{groupId}/{artifactId}@{version}".format_map(defaultdict(str, fields))
            if key not in coordinates:
                continue
            classpath.append(str(jar))
            if coordinates[key] not in result["indexed"]:
                result["indexed"].append(coordinates[key])
            for name in names:
                if name.endswith(".class") and not name.startswith("META-INF/"):
                    owners[name[:-6].replace("/", ".")].add(coordinates[key])
    if not classpath:
        return {**result, "status": "missing_dependency_jars"}
    with tempfile.TemporaryDirectory() as tmp:
        listing = Path(tmp, "sources")
        listing.write_text("\n".join(map(str, sources)), encoding="utf8")
        run = subprocess.run(["java", "-Xmx384m", str(Path(__file__).with_name("JavaReferences.java")),
                              str(root), str(listing), os.pathsep.join(classpath), tmp],
                             cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=90, check=True, text=True, encoding="utf8")
    incoming = defaultdict(list)
    external = []
    for line in run.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) == 3 and fields[0] == "STATUS":
            result["status"] = "partial" if int(fields[1]) or int(fields[2]) > 30000 else "analyzed"
        if len(fields) != 6:
            continue
        file, number, caller, target, owner, kind = fields
        site = {"file": file, "line": int(number), "caller": caller, "target": target}
        if kind == "source":
            incoming[target].append(site)
        elif len(owners[owner]) == 1:
            external.append((next(iter(owners[owner])), site))
        else:
            result["limited"].extend(p for p in owners[owner] if p not in result["limited"])
    for purl, site in external:
        uses = result["uses"].setdefault(purl, [])
        if len(uses) < 50:
            uses.append({**site, "callers": incoming[site["caller"]][:8]})
        elif purl not in result["limited"]:
            result["limited"].append(purl)
    return result

