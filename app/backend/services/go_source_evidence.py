"""Join root Go requirements, exact vendor package paths and static import sites."""
import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import unquote


def _read(path, limit):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("unsupported manifest")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("manifest too large")
    return data


def _startup_files(root, owners):
    from tree_sitter_language_pack import get_parser
    parser = get_parser("go")
    evidence = {}
    budget = 24 * 1024**2
    entries = 0
    vendor = root / "vendor"
    for package, purl in owners.items():
        folder = vendor / package
        if not purl or not folder.is_relative_to(vendor) or folder.resolve() != folder or not folder.is_dir():
            continue
        for path in folder.iterdir():
            entries += 1
            if entries > 5000 or budget <= 0:
                return evidence
            if path.suffix != ".go" or path.name.endswith("_test.go") or path.name.startswith((".", "_")):
                continue
            try:
                source = _read(path, min(budget, 256*1024))
            except (OSError, ValueError):
                continue
            budget -= len(source)
            tree = parser.parse(source)
            if tree.root_node.has_error:
                continue
            alerts = []
            for decl in tree.root_node.named_children:
                if decl.type != "function_declaration":
                    continue
                name = decl.child_by_field_name("name")
                if name.text == b"init" and not decl.child_by_field_name("result") and not any(
                    p.type == "parameter_declaration" for p in decl.child_by_field_name("parameters").named_children
                ):
                    alerts.append({"stage":"Go 包初始化", "reason":f"第 {name.start_point[0]+1} 行声明 init 函数"})
            evidence.setdefault(purl, []).append({"file":path.relative_to(root).as_posix(), "alerts":alerts})
    return evidence


def collect_go_evidence(workspace, components):
    result = {"status": "unresolved_lock", "packages": {}, "uses": {}}
    coordinates = {}
    for component in components:
        purl = component.get("purl") or ""
        match = re.fullmatch(r"pkg:golang/([^@?#]+)@([^@/?#]+)", purl)
        if match:
            coordinates[unquote(match[1]), unquote(match[2])] = purl
    if not workspace or not coordinates:
        return result
    root = Path(workspace).resolve()
    if (root / "go.work").exists() or (root / "vendor").is_symlink():
        return result
    env = {**os.environ, "GOENV": "off", "GOFLAGS": "", "GOWORK": "off", "GO111MODULE": "off",
           "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off", "CGO_ENABLED": "0"}
    try:
        manifest = _read(root / "go.mod", 512_000)
        inventory = _read(root / "vendor/modules.txt", 4_000_000).decode()
        with tempfile.TemporaryDirectory() as tmp:
            # Use only a private copy for the Go tool. Never compile or import project code.
            Path(tmp, "go.mod").write_bytes(manifest)
            parsed = subprocess.run(["go", "mod", "edit", "-json", "go.mod"], cwd=tmp,
                                    env={**env, "GO111MODULE": "on"}, capture_output=True, timeout=15, check=True)
            mod = json.loads(parsed.stdout)
            replaced = {r["Old"]["Path"] for r in mod.get("Replace") or []}
            excluded = {(r["Path"], r["Version"]) for r in mod.get("Exclude") or []}
            requirements = {(r["Path"], r["Version"]): r for r in mod.get("Require") or []}
            headers = Counter(line.split()[1] for line in inventory.splitlines()
                              if line.startswith("# ") and len(line.split()) >= 2)
            owners = {}
            purl = None
            module = None
            for line in inventory.splitlines():
                if line.startswith("# "):
                    parts = line[2:].split()
                    purl = None
                    module = parts[0] if parts else None
                    if len(parts) != 2:
                        continue
                    key = tuple(parts)
                    if key not in requirements or key in excluded or key[0] in replaced or headers[key[0]] != 1:
                        continue
                    purl = coordinates.get(key)
                    if purl:
                        result["packages"][purl] = {"lock": "go.mod + vendor/modules.txt", "version": key[1],
                            "relation": "transitive" if requirements[key].get("Indirect") else "direct"}
                elif module and (line == module or line.startswith(module + "/")):
                    # Ambiguous package ownership cannot support a source attribution.
                    if line in owners and owners[line] != purl:
                        owners[line] = None
                    else:
                        owners[line] = purl
            helper = Path(__file__).with_name("go_import_sites.go").resolve()
            if not result["packages"]:
                return result
            try:
                result["startup_files"] = _startup_files(root, owners)
            except (ImportError, RuntimeError, OSError):
                result["startup_files"] = {}
            run = subprocess.run(["go", "run", str(helper), str(root)], cwd=tmp, env=env,
                                 input=json.dumps([s for s, p in owners.items() if p]).encode(),
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=90, check=True)
            scan = json.loads(run.stdout)
            result["status"] = scan["status"]
            for site in scan.get("sites") or []:
                sites = result["uses"].setdefault(owners[site["target"]], [])
                if len(sites) < 50:
                    sites.append({**site, "kind": "go_import", "callers": []})
                else:
                    result["status"] = "partial"
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        if result["packages"]:
            result["status"] = "analysis_failed"
    return result
