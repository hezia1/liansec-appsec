"""Static Python imports backed by uv's locked wheel digest and module inventory."""
import ast
import hashlib
import io
import os
import re
import tomllib
import zipfile
from collections import defaultdict, deque
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename


_MULTIPLE_EXCEPTIONS = re.compile(rb"(^[ \t]*except\*?[ \t]+)([\w.]+(?:[ \t]*,[ \t]*[\w.]+)+)([ \t]*:)")


def _read(path, limit):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("unsupported input")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input limit")
    return data


def _matches_workspace(path, pattern):
    segments = PurePosixPath(pattern).parts
    return len(path.parts) == len(segments) and all(
        fnmatchcase(part, glob) for part, glob in zip(path.parts, segments, strict=True)
    )


def _workspace_projects(root, document, lock):
    workspace = document.get("tool", {}).get("uv", {}).get("workspace")
    declared = set(lock.get("manifest", {}).get("members", []))
    projects = []
    for local in lock["package"]:
        source = local["source"]
        member = source.get("editable", source.get("virtual"))
        if member is None:
            continue
        folder = root / member
        if member == "." and "project" in document:
            project = document["project"]
        elif workspace and local["name"] in declared:
            path = PurePosixPath(member)
            if not path.parts or path.is_absolute() or ".." in path.parts or folder.resolve() != folder:
                continue
            if (not any(_matches_workspace(path, pattern) for pattern in workspace.get("members", []))
                or any(_matches_workspace(path, pattern) for pattern in workspace.get("exclude", []))):
                continue
            project = tomllib.loads(_read(folder / "pyproject.toml", 512_000).decode())["project"]
        else:
            continue
        if canonicalize_name(project["name"]) == canonicalize_name(local["name"]):
            projects.append((folder, project, local))
    if not projects or len(projects) > 64:
        raise ValueError("unsupported uv workspace")
    return projects, bool(workspace)


def _member_packages(project, local, groups, coordinates):
    requirements = [Requirement(s) for s in project.get("dependencies", [])]
    requirements = [r for r in requirements if not (r.marker or r.url)]
    root_edges = defaultdict(list)
    for dep in local.get("dependencies", []):
        if not dep.get("marker"):
            key = canonicalize_name(dep["name"]), frozenset(map(canonicalize_name, dep.get("extra", [])))
            root_edges[key].append(dep)
    queue = deque()
    direct = set()
    for req in requirements:
        name = canonicalize_name(req.name)
        edges = root_edges[name, frozenset(map(canonicalize_name, req.extras))]
        if not edges:
            raise ValueError("stale member")
        candidates = [pkg for pkg in groups[name] if pkg["version"] in req.specifier and any(
            edge.get("version", pkg["version"]) == pkg["version"]
            and edge.get("source", pkg["source"]) == pkg["source"] for edge in edges
        )]
        if len(candidates) == 1:
            pkg, = candidates
            queue.append(pkg)
            direct.add((name, pkg["version"]))
    seen = set()
    packages, digests = {}, {}
    while queue:
        pkg = queue.popleft()
        identity = canonicalize_name(pkg["name"]), pkg["version"]
        if identity in seen or not pkg["source"].get("registry"):
            continue
        seen.add(identity)
        for dep in pkg.get("dependencies", []):
            if not dep.get("marker") and not dep.get("extra"):
                children = groups[canonicalize_name(dep["name"])]
                if len(children) == 1:
                    queue.append(children[0])
        purl = coordinates.get(identity)
        if purl:
            packages[purl] = {"version": pkg["version"], "relation": "direct" if identity in direct else "transitive",
                              "lock": "uv.lock", "module_inventory": False}
            digests[purl] = {wheel.get("hash") for wheel in pkg.get("wheels", [])}
    return packages, digests


def collect_python_evidence(workspace, components):
    result = {"status": "unresolved_lock", "packages": {}, "uses": {}}
    coordinates = {}
    for component in components:
        purl = component.get("purl") or ""
        match = re.fullmatch(r"pkg:pypi/([\w.-]+)@([^@/?#]+)", purl)
        if match:
            coordinates[canonicalize_name(match[1]), unquote(match[2])] = purl
    if not coordinates or not workspace:
        return result
    root = Path(workspace).resolve()
    try:
        document = tomllib.loads(_read(root / "pyproject.toml", 512_000).decode())
        lock = tomllib.loads(_read(root / "uv.lock", 4_000_000).decode())
        if lock.get("version") != 1:
            return result
        groups = defaultdict(list)
        for entry in lock["package"]:
            groups[canonicalize_name(entry["name"])].append(entry)
        projects, workspace_mode = _workspace_projects(root, document, lock)
        packages, digests, members = result["packages"], {}, {}
        for folder, project, local in projects:
            scoped, hashes = _member_packages(project, local, groups, coordinates)
            members[folder] = set(scoped)
            digests.update(hashes)
            for purl, data in scoped.items():
                record = packages.setdefault(purl, data)
                if data["relation"] == "direct":
                    record["relation"] = "direct"
                if workspace_mode:
                    record.setdefault("workspaces", []).append(folder.relative_to(root).as_posix())
        owners = defaultdict(set)
        ambiguous = set()
        folder = root / "wheelhouse"
        remaining = 64 * 1024**2
        if folder.is_dir() and not folder.is_symlink():
            for i, wheel in enumerate(folder.glob("*-none-any.whl")):
                if i >= 200:
                    raise ValueError("wheel limit")
                name, version, _, _ = parse_wheel_filename(wheel.name)
                purl = coordinates.get((name, str(version)))
                if purl not in packages:
                    continue
                data = _read(wheel, min(remaining, 16 * 1024**2))
                remaining -= len(data)
                digest = "sha256:" + hashlib.sha256(data).hexdigest()
                if digest not in digests[purl]:
                    continue
                if packages[purl].get("wheel_hash") not in (None, digest):
                    ambiguous.add(purl)
                    packages[purl]["module_inventory"] = False
                    continue
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    for member in archive.namelist():
                        if member.endswith(".py"):
                            parts = member[:-3].split("/")
                            if parts[-1] == "__init__":
                                parts.pop()
                            if parts and all(p.isidentifier() for p in parts):
                                owners[".".join(parts)].add(purl)
                packages[purl].update(module_inventory=True, wheel_hash=digest)
        result["status"] = "analyzed"
        if not owners:
            return result
        count = size = 0
        for member, allowed in members.items():
            for path in _source_files(member):
                count += 1
                if count > 1500 or size > 24 * 1024**2:
                    return {**result, "status": "partial"}
                try:
                    source = _read(path, 256 * 1024)
                    size += len(source)
                    tree = _parse_source(source)
                except (ValueError, OSError, SyntaxError, RecursionError):
                    result["status"] = "partial"
                    continue
                for module, line in _imports(tree):
                    matches = owners.get(module, set()) & allowed
                    if len(matches) != 1:
                        continue
                    purl, = matches
                    top = module.split(".")[0]
                    roots = (root, member, member / "src", path.parent)
                    if purl in ambiguous or any((d / top).exists() or (d / (top + ".py")).exists() for d in roots):
                        continue
                    sites = result["uses"].setdefault(purl, [])
                    if len(sites) == 50:
                        result["status"] = "partial"
                        continue
                    site = {"file": path.relative_to(root).as_posix(), "line": line,
                            "target": module, "kind": "python_import", "callers": []}
                    if workspace_mode:
                        site["workspace"] = member.relative_to(root).as_posix()
                    sites.append(site)
        if not count:
            result["status"] = "no_python_sources"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, zipfile.BadZipFile, RecursionError):
        result["status"] = "partial" if result["packages"] else "unresolved_lock"
    return result


def _parse_source(source):
    # Python 3.14 permits multiple exception types without parentheses. On
    # older workers, normalize that one grammar form while preserving lines.
    for attempt in range(9):
        try:
            return ast.parse(source)
        except SyntaxError as error:
            if attempt == 8 or error.msg != "multiple exception types must be parenthesized" or not error.lineno:
                raise
            lines = source.splitlines(keepends=True)
            index = error.lineno - 1
            lines[index], matched = _MULTIPLE_EXCEPTIONS.subn(rb"\1(\2)\3", lines[index], count=1)
            if not matched:
                raise
            source = b"".join(lines)


def _source_files(member):
    for parent, dirs, files in os.walk(member):
        base = Path(parent)
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in {
            "wheelhouse", "site-packages", "node_modules", "venv", "build", "dist", "__pycache__"
        } and not (base / d).is_symlink())
        if base != member and "pyproject.toml" in files:
            dirs.clear()
            continue
        for filename in sorted(files):
            if filename.endswith(".py"):
                yield base / filename


def _imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, node.lineno
        elif isinstance(node, ast.ImportFrom) and not node.level:
            yield node.module, node.lineno
