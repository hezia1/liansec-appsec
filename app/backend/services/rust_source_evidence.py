"""Join Rust import declarations to Cargo's offline, locked dependency resolution."""
import hashlib
import json
import os
import subprocess
import tempfile
import tomllib
from collections import deque
from pathlib import Path
from urllib.parse import unquote


def _read(path, limit):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("unsupported file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input limit")
    return data


def _metadata(root, vendor):
    manifest = _read(root / "Cargo.toml", 512_000)
    config = tomllib.loads(manifest.decode())
    if any(k in config for k in ("workspace", "patch", "replace")) or "workspace" in config["package"]:
        raise ValueError("workspace or overrides")
    # Only registry dependency resolution is in scope; never follow a project path dependency.
    for table in [config, *config.get("target", {}).values()]:
        for key in ("dependencies", "dev-dependencies", "build-dependencies",
                    "dev_dependencies", "build_dependencies"):
            for dep in table.get(key, {}).values():
                if isinstance(dep, dict) and set(dep) & {"path", "git", "registry", "workspace"}:
                    raise ValueError("unsupported source")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        (tmp / "Cargo.toml").write_bytes(manifest)
        (tmp / "Cargo.lock").write_bytes(_read(root / "Cargo.lock", 4_000_000))
        (tmp / "src").mkdir()
        (tmp / "src/lib.rs").touch()
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
        env["CARGO_HOME"] = str(tmp / "cargo-home")
        run = subprocess.run(["cargo", "metadata", "--format-version", "1", "--frozen", "--offline",
                              "--config", 'source.crates-io.replace-with="snapshot"',
                              "--config", "source.snapshot.directory="+json.dumps(str(vendor))],
                             cwd=tmp, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=40, check=True)
        return json.loads(run.stdout)


def _import_sites(parser, data):
    tree = parser.parse(data)
    if tree.root_node.has_error:
        return None
    sites = []
    nodes = [tree.root_node]
    while nodes:
        node = nodes.pop()
        if node.type == "extern_crate_declaration":
            name = node.child_by_field_name("name")
            sites.append((name.text.decode(), name.start_point[0]+1, "extern_crate"))
        elif node.type == "use_declaration":
            roots = [node.child_by_field_name("argument")]
            while roots:
                arg = roots.pop()
                if arg.type == "use_list":
                    roots.extend(reversed(arg.named_children))
                elif arg.type == "identifier":
                    sites.append((arg.text.decode(), arg.start_point[0]+1, "use"))
                elif arg.type in {"scoped_identifier", "scoped_use_list", "use_as_clause", "use_wildcard"}:
                    child = arg.child_by_field_name("path")
                    if child is None:
                        children = [c for c in arg.named_children if c.type not in {"line_comment", "block_comment"}]
                        child = children[0] if children else None
                    if child is not None:
                        roots.append(child)
        else:
            nodes.extend(reversed(node.named_children))
    return sites


def collect_rust_evidence(workspace, components):
    result = {"status": "unresolved_lock", "packages": {}, "uses": {}}
    coords = {unquote(p[10:]): p for c in components if (p := c.get("purl") or "").startswith("pkg:cargo/")
              and "?" not in p and "#" not in p}
    if not workspace or not coords:
        return result
    root = Path(workspace).resolve()
    vendor = root / "vendor"
    if vendor.is_symlink() or not vendor.is_dir():
        return result
    try:
        meta = _metadata(root, vendor)
        from tree_sitter_language_pack import get_parser
        parser = get_parser("rust")
        root_id = meta["resolve"]["root"]
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        pkgs = {p["id"]: p for p in meta["packages"]}
        queue, visited = deque([root_id]), set()
        count = size = 0
        result["status"] = "analyzed"
        while queue:
            current = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            aliases = {}
            for dep in nodes[current]["deps"]:
                if not any(k["kind"] is None and k["target"] is None for k in dep["dep_kinds"]):
                    continue
                target = pkgs[dep["pkg"]]
                if target["source"] != "registry+https://github.com/rust-lang/crates.io-index":
                    continue
                queue.append(dep["pkg"])
                purl = coords.get(target["name"]+"@"+target["version"])
                if purl:
                    aliases[dep["name"]] = purl
                    result["packages"].setdefault(purl, {"version": target["version"], "lock": "Cargo.lock",
                        "relation": "direct" if current == root_id else "transitive"})
            if not aliases:
                continue
            base = root if current == root_id else Path(pkgs[current]["manifest_path"]).parent
            checksums = None
            if current != root_id:
                if base.resolve().parent != vendor or base.is_symlink():
                    result["status"] = "partial"
                    continue
                checksums = json.loads(_read(base / ".cargo-checksum.json", 4_000_000))["files"]
            src = base / "src"
            if src.is_symlink() or not src.is_dir():
                result["status"] = "partial"
                continue
            for parent, dirs, files in os.walk(src):
                folder = Path(parent)
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and not (folder/d).is_symlink())
                if "Cargo.toml" in files:
                    dirs.clear()
                    continue
                for name in sorted(files):
                    if not name.endswith(".rs"):
                        continue
                    path = folder / name
                    count += 1
                    if count > 1500 or size > 24*1024**2:
                        return {**result, "status": "partial"}
                    try:
                        data = _read(path, 256*1024)
                        size += len(data)
                        if checksums is not None and checksums.get(path.relative_to(base).as_posix()) != hashlib.sha256(data).hexdigest():
                            raise ValueError("vendor file differs")
                        imports = _import_sites(parser, data)
                    except (OSError, ValueError):
                        imports = None
                    if imports is None:
                        result["status"] = "partial"
                        continue
                    for alias, line, kind in imports:
                        if alias not in aliases:
                            continue
                        sites = result["uses"].setdefault(aliases[alias], [])
                        if len(sites) < 50:
                            sites.append({"file": path.relative_to(root).as_posix(), "line": line,
                                          "target": alias, "kind": kind, "callers": []})
                        else:
                            result["status"] = "partial"
    except (ValueError, KeyError, TypeError, OSError, ImportError, RuntimeError, subprocess.SubprocessError):
        result["status"] = "partial" if result["packages"] else "unresolved_lock"
    return result
