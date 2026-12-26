"""Lightweight multi-language AST/lexical call-site extraction for SCA reachability.

Complements lockfile/binary-backed evidence (wheelhouse, vendor, compiled JARs)
so standard source repositories across Python, JS/TS, Java, and Go get
function/method-level call-site evidence with surrounding code snippets without
executing project code or requiring build artifacts.
"""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from backend.services.audit_inventory import SKIP

MAX_FILES = 1500
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 24 * 1024 * 1024
MAX_SITES_PER_PURL = 20

# Canonical PyPI distribution name (normalized) -> importable top-level module names
_PYPI_MODULE_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "pyjwt": ("jwt",),
    "python-jose": ("jose",),
    "psycopg2": ("psycopg2",),
    "psycopg2-binary": ("psycopg2",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "python-multipart": ("multipart",),
    "python-dotenv": ("dotenv",),
    "python-dateutil": ("dateutil",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "pymysql": ("pymysql",),
    "mysqlclient": ("MySQLdb",),
    "pyopenssl": ("OpenSSL",),
    "attrs": ("attr", "attrs"),
    "grpcio": ("grpc",),
    "protobuf": ("google.protobuf",),
    "ruamel-yaml": ("ruamel.yaml", "ruamel"),
    "markupsafe": ("markupsafe",),
    "jinja2": ("jinja2",),
    "sqlalchemy": ("sqlalchemy",),
    "werkzeug": ("werkzeug",),
    "cryptography": ("cryptography",),
    "urllib3": ("urllib3",),
    "requests": ("requests",),
    "lxml": ("lxml",),
    "django": ("django",),
    "flask": ("flask",),
    "fastapi": ("fastapi",),
    "starlette": ("starlette",),
    "aiohttp": ("aiohttp",),
    "tornado": ("tornado",),
    "paramiko": ("paramiko",),
    "celery": ("celery",),
}

_JS_IMPORT_RE = re.compile(
    r"""^\s*import\s+(?:(?P<default>[A-Za-z_$][\w$]*)\s*,?\s*)?(?:\*\s+as\s+(?P<ns>[A-Za-z_$][\w$]*)|\{(?P<named>[^}]+)\})?\s*from\s*['"](?P<spec>[^'"]+)['"]""",
    re.M,
)
_JS_REQUIRE_RE = re.compile(
    r"""^\s*(?:const|let|var)\s+(?:(?P<ident>[A-Za-z_$][\w$]*)|\{(?P<destruct>[^}]+)\})\s*=\s*require\(\s*['"](?P<spec>[^'"]+)['"]\s*\)""",
    re.M,
)
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*(?:\.\*)?)\s*;", re.M)
_GO_SINGLE_IMPORT_RE = re.compile(r'^\s*import\s+(?:([A-Za-z_]\w*|\.)\s+)?"([^"]+)"', re.M)
_GO_BLOCK_IMPORT_RE = re.compile(r"import\s*\(([^)]*)\)", re.S)
_GO_BLOCK_ENTRY_RE = re.compile(r'^\s*(?:([A-Za-z_]\w*|\.)\s+)?"([^"]+)"', re.M)


def _snippet(lines: list[str], lineno: int, radius: int = 1) -> str:
    start = max(0, lineno - 1 - radius)
    end = min(len(lines), lineno + radius)
    return "\n".join(line.rstrip() for line in lines[start:end]).strip()[:320]


def _norm_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _pypi_modules_for_package(pkg_name: str) -> tuple[str, ...]:
    norm = _norm_pypi_name(pkg_name)
    if norm in _PYPI_MODULE_ALIASES:
        return _PYPI_MODULE_ALIASES[norm]
    base = norm.replace("-", "_")
    return (base,)


def _extract_python_callsites(root: Path, py_files: list[Path], pypi_purls: dict[str, str]) -> dict[str, list[dict]]:
    """Extract Python AST call sites mapped to PyPI PURLs."""
    if not pypi_purls or not py_files:
        return {}

    mod_to_purls: dict[str, list[str]] = {}
    for pkg_name, purl in pypi_purls.items():
        for mod in _pypi_modules_for_package(pkg_name):
            mod_to_purls.setdefault(mod.split(".")[0], []).append(purl)

    uses: dict[str, list[dict]] = {}

    def _attr_chain(node: ast.AST) -> list[str]:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            parts.reverse()
            return parts
        return []

    for path in py_files:
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
            tree = ast.parse(text)
        except (OSError, SyntaxError, ValueError, RecursionError):
            continue
        lines = text.splitlines()
        rel = path.relative_to(root).as_posix()

        # Map local alias -> (canonical_symbol_prefix, target_purls)
        alias_map: dict[str, tuple[str, list[str]]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in mod_to_purls:
                        local = alias.asname or top
                        alias_map[local] = (alias.name if alias.asname else top, mod_to_purls[top])
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                top = node.module.split(".")[0]
                if top in mod_to_purls:
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        local = alias.asname or alias.name
                        alias_map[local] = (f"{node.module}.{alias.name}", mod_to_purls[top])

        if not alias_map:
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            chain = _attr_chain(node.func)
            if not chain or chain[0] not in alias_map:
                continue
            prefix, purls = alias_map[chain[0]]
            symbol = prefix if len(chain) == 1 else f"{prefix}.{'.'.join(chain[1:])}"
            lineno = getattr(node, "lineno", 1)
            snip = _snippet(lines, lineno, radius=1)
            for purl in purls:
                bucket = uses.setdefault(purl, [])
                if len(bucket) < MAX_SITES_PER_PURL:
                    bucket.append({
                        "file": rel,
                        "line": lineno,
                        "symbol": symbol,
                        "target": symbol,
                        "kind": "python_callsite",
                        "snippet": snip,
                    })
    return uses


def _npm_spec_package(spec: str) -> str | None:
    if not spec or spec.startswith((".", "/", "node:")):
        return None
    parts = spec.split("/")
    if spec.startswith("@") and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _extract_js_ts_callsites(root: Path, js_files: list[Path], npm_purls: dict[str, str]) -> dict[str, list[dict]]:
    """Extract JS/TS member and function call sites mapped to npm PURLs."""
    if not npm_purls or not js_files:
        return {}
    uses: dict[str, list[dict]] = {}

    for path in js_files:
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        rel = path.relative_to(root).as_posix()

        # local_ident -> (canonical_pkg_or_export, purl)
        bindings: dict[str, tuple[str, str]] = {}

        for m in _JS_IMPORT_RE.finditer(text):
            pkg = _npm_spec_package(m.group("spec"))
            purl = npm_purls.get(pkg or "")
            if not purl or not pkg:
                continue
            if m.group("default"):
                bindings[m.group("default")] = (pkg, purl)
            if m.group("ns"):
                bindings[m.group("ns")] = (pkg, purl)
            if m.group("named"):
                for part in m.group("named").split(","):
                    part = part.strip()
                    if not part or part.startswith("type "):
                        continue
                    if " as " in part:
                        orig, alias = [p.strip() for p in part.split(" as ", 1)]
                    else:
                        orig = alias = part
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
                        bindings[alias] = (f"{pkg}.{orig}", purl)

        for m in _JS_REQUIRE_RE.finditer(text):
            pkg = _npm_spec_package(m.group("spec"))
            purl = npm_purls.get(pkg or "")
            if not purl or not pkg:
                continue
            if m.group("ident"):
                bindings[m.group("ident")] = (pkg, purl)
            if m.group("destruct"):
                for part in m.group("destruct").split(","):
                    part = part.strip()
                    if not part:
                        continue
                    if ":" in part:
                        orig, alias = [p.strip() for p in part.split(":", 1)]
                    else:
                        orig = alias = part
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", alias):
                        bindings[alias] = (f"{pkg}.{orig}", purl)

        if not bindings:
            continue

        # Search call sites across lines (skipping import/require declaration lines)
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(("import ", "//", "*", "/*")) or "require(" in stripped:
                continue
            for ident, (canon, purl) in bindings.items():
                # Match either ident.member(...) or ident(...)
                pattern = re.compile(rf"(?<![\w$.]){re.escape(ident)}(?:\.([A-Za-z_$][\w$]*))?\s*\(")
                for cm in pattern.finditer(line):
                    member = cm.group(1)
                    symbol = f"{canon}.{member}" if member else canon
                    bucket = uses.setdefault(purl, [])
                    if len(bucket) < MAX_SITES_PER_PURL:
                        bucket.append({
                            "file": rel,
                            "line": lineno,
                            "symbol": symbol,
                            "target": symbol,
                            "kind": "js_callsite",
                            "snippet": _snippet(lines, lineno, radius=1),
                        })
    return uses


def _extract_java_callsites(root: Path, java_files: list[Path], maven_purls: dict[str, tuple[str, tuple[str, ...]]]) -> dict[str, list[dict]]:
    """Extract Java static/instance method call sites from source imports without requiring JARs."""
    if not maven_purls or not java_files:
        return {}
    uses: dict[str, list[dict]] = {}

    for path in java_files:
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        rel = path.relative_to(root).as_posix()

        # Find imported classes matching any Maven package prefix
        imported_classes: dict[str, tuple[str, str]] = {}  # SimpleClass -> (FQCN, purl)
        for imp in _JAVA_IMPORT_RE.findall(text):
            if imp.endswith(".*"):
                continue
            simple = imp.rsplit(".", 1)[-1]
            for purl, (_ga, prefixes) in maven_purls.items():
                if any(imp == pref or imp.startswith(pref + ".") for pref in prefixes):
                    imported_classes[simple] = (imp, purl)
                    break

        if not imported_classes:
            continue

        # Track local variables instantiated/typed with imported classes (e.g., ObjectMapper mapper = ...; Yaml yaml = ...)
        var_to_class: dict[str, tuple[str, str]] = {}
        for simple, (fqcn, purl) in imported_classes.items():
            decl_re = re.compile(rf"\b{re.escape(simple)}\s+([a-z_$][\w$]*)\b")
            for dm in decl_re.finditer(text):
                var_to_class[dm.group(1)] = (fqcn, purl)

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(("import ", "package ", "//", "*", "/*")):
                continue
            # 1. Static calls or constructors: ClassName.method( or new ClassName(
            for simple, (fqcn, purl) in imported_classes.items():
                for cm in re.finditer(rf"\b{re.escape(simple)}\.([A-Za-z_][\w$]*)\s*\(", line):
                    symbol = f"{fqcn}#{cm.group(1)}"
                    bucket = uses.setdefault(purl, [])
                    if len(bucket) < MAX_SITES_PER_PURL:
                        bucket.append({
                            "file": rel,
                            "line": lineno,
                            "symbol": symbol,
                            "target": symbol,
                            "kind": "java_callsite",
                            "snippet": _snippet(lines, lineno, radius=1),
                        })
                if re.search(rf"\bnew\s+{re.escape(simple)}\s*\(", line):
                    symbol = f"{fqcn}#<init>"
                    bucket = uses.setdefault(purl, [])
                    if len(bucket) < MAX_SITES_PER_PURL:
                        bucket.append({
                            "file": rel,
                            "line": lineno,
                            "symbol": symbol,
                            "target": symbol,
                            "kind": "java_callsite",
                            "snippet": _snippet(lines, lineno, radius=1),
                        })
            # 2. Instance calls on typed variables: mapper.enableDefaultTyping(
            for var_name, (fqcn, purl) in var_to_class.items():
                for vm in re.finditer(rf"(?<![\w$.]){re.escape(var_name)}\.([A-Za-z_][\w$]*)\s*\(", line):
                    symbol = f"{fqcn}#{vm.group(1)}"
                    bucket = uses.setdefault(purl, [])
                    if len(bucket) < MAX_SITES_PER_PURL:
                        bucket.append({
                            "file": rel,
                            "line": lineno,
                            "symbol": symbol,
                            "target": symbol,
                            "kind": "java_callsite",
                            "snippet": _snippet(lines, lineno, radius=1),
                        })
    return uses


def _extract_go_callsites(root: Path, go_files: list[Path], go_purls: dict[str, str]) -> dict[str, list[dict]]:
    """Extract Go package selector call sites without requiring a vendor/ directory."""
    if not go_purls or not go_files:
        return {}
    uses: dict[str, list[dict]] = {}
    sorted_mods = sorted(go_purls.items(), key=lambda kv: len(kv[0]), reverse=True)

    for path in go_files:
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        rel = path.relative_to(root).as_posix()

        imports: list[tuple[str | None, str]] = []
        for alias, mod_path in _GO_SINGLE_IMPORT_RE.findall(text):
            imports.append((alias or None, mod_path))
        for block in _GO_BLOCK_IMPORT_RE.findall(text):
            for alias, mod_path in _GO_BLOCK_ENTRY_RE.findall(block):
                imports.append((alias or None, mod_path))

        alias_map: dict[str, tuple[str, str]] = {}
        for alias, imp_path in imports:
            if alias in {"_", "."}:
                continue
            for mod_prefix, purl in sorted_mods:
                if imp_path == mod_prefix or imp_path.startswith(mod_prefix + "/"):
                    local = alias or imp_path.rsplit("/", 1)[-1]
                    # Strip Go major version suffix like /v2 -> previous segment if no alias
                    if not alias and re.fullmatch(r"v\d+", local) and "/" in imp_path:
                        local = imp_path.rsplit("/", 2)[-2]
                    alias_map[local] = (imp_path, purl)
                    break

        if not alias_map:
            continue

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(("//", "import ", "package ")):
                continue
            for local, (imp_path, purl) in alias_map.items():
                for gm in re.finditer(rf"(?<![\w.]){re.escape(local)}\.([A-Z][A-Za-z0-9_]*)\s*\(", line):
                    symbol = f"{imp_path}.{gm.group(1)}"
                    bucket = uses.setdefault(purl, [])
                    if len(bucket) < MAX_SITES_PER_PURL:
                        bucket.append({
                            "file": rel,
                            "line": lineno,
                            "symbol": symbol,
                            "target": symbol,
                            "kind": "go_callsite",
                            "snippet": _snippet(lines, lineno, radius=1),
                        })
    return uses


def collect_callsite_evidence(workspace_dir: str | Path | None, components: list[dict[str, Any]]) -> dict[str, Any]:
    """Collect multi-language AST/lexical call sites for SBOM components."""
    result: dict[str, Any] = {"status": "no_workspace", "uses": {}, "files_scanned": 0}
    if not workspace_dir or not components:
        return result

    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        return result

    from backend.services.java_source_evidence import _java_package_prefixes

    pypi_purls: dict[str, str] = {}
    npm_purls: dict[str, str] = {}
    maven_purls: dict[str, tuple[str, tuple[str, ...]]] = {}
    go_purls: dict[str, str] = {}

    for comp in components:
        purl = str(comp.get("purl") or "")
        if not purl:
            continue
        clean_purl = purl.split("?", 1)[0].split("#", 1)[0]
        if clean_purl.startswith("pkg:pypi/"):
            name = unquote(clean_purl[9:]).split("@", 1)[0]
            if name:
                pypi_purls[name] = purl
        elif clean_purl.startswith("pkg:npm/"):
            name = unquote(clean_purl[8:]).split("@", 1)[0]
            if name:
                npm_purls[name] = purl
        elif clean_purl.startswith("pkg:maven/"):
            coord = unquote(clean_purl[10:]).split("@", 1)[0]
            if "/" in coord:
                grp, art = coord.split("/", 1)
                maven_purls[purl] = (coord, _java_package_prefixes(grp, art))
        elif clean_purl.startswith("pkg:golang/"):
            mod = unquote(clean_purl[11:]).split("@", 1)[0]
            if mod:
                go_purls[mod] = purl

    if not (pypi_purls or npm_purls or maven_purls or go_purls):
        return {"status": "no_supported_components", "uses": {}, "files_scanned": 0}

    py_files: list[Path] = []
    js_files: list[Path] = []
    java_files: list[Path] = []
    go_files: list[Path] = []

    remaining = MAX_TOTAL_BYTES
    total_files = 0
    budget_limited = False

    for parent, dirs, files in os.walk(root):
        dirs[:] = sorted(
            d for d in dirs
            if d not in SKIP and d != "output" and not d.startswith(".")
            and not Path(parent, d).is_symlink()
        )
        for name in sorted(files):
            path = Path(parent, name)
            suffix = path.suffix.lower()
            if suffix not in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go"}:
                continue
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                size = path.stat().st_size
                if size == 0 or size > MAX_FILE_BYTES:
                    continue
                if remaining - size < 0 or total_files >= MAX_FILES:
                    budget_limited = True
                    break
                remaining -= size
                total_files += 1
            except OSError:
                continue

            if suffix == ".py" and pypi_purls:
                py_files.append(path)
            elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} and npm_purls:
                js_files.append(path)
            elif suffix == ".java" and maven_purls:
                java_files.append(path)
            elif suffix == ".go" and go_purls:
                go_files.append(path)
        if budget_limited:
            break

    merged_uses: dict[str, list[dict]] = {}
    for eco_map in (
        _extract_python_callsites(root, py_files, pypi_purls),
        _extract_js_ts_callsites(root, js_files, npm_purls),
        _extract_java_callsites(root, java_files, maven_purls),
        _extract_go_callsites(root, go_files, go_purls),
    ):
        for purl, sites in eco_map.items():
            merged_uses.setdefault(purl, []).extend(sites[:MAX_SITES_PER_PURL])

    return {
        "status": "budget_limited" if budget_limited else "analyzed",
        "files_scanned": total_files,
        "uses": merged_uses,
    }
