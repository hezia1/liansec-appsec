"""Inspect package installation and startup declarations without executing them."""
import base64
import csv
from email.parser import BytesHeaderParser
import hashlib
import io
import json
from pathlib import Path
import re
import shlex
import zipfile
import zlib
from urllib.parse import unquote
from packaging.utils import canonicalize_name


def _python_startup_files(root, component, remaining):
    records = []
    def read(path, limit):
        nonlocal remaining
        if (path.resolve() != path or not path.is_relative_to(root) or not path.is_file()
                or path.stat().st_size > min(remaining, limit)):
            raise ValueError("unsupported input")
        with path.open("rb") as stream:
            data = stream.read(min(limit, remaining) + 1)
        remaining -= len(data)
        if len(data) > limit or remaining < 0:
            raise ValueError("input limit")
        return data

    for prop in component.get("properties") or []:
        if not re.fullmatch(r"syft:location:\d+:path", prop.get("name", "")):
            continue
        meta = root / prop.get("value", "").lstrip("/")
        if meta.name != "METADATA" or not meta.parent.name.endswith(".dist-info"):
            continue
        try:
            headers = BytesHeaderParser().parsebytes(read(meta, 1024**2))
            name, version = unquote(component["purl"][9:]).rsplit("@", 1)
            if canonicalize_name(headers.get("Name", "")) != canonicalize_name(name) or headers.get("Version") != version:
                continue
            listing = read(meta.with_name("RECORD"), 1024**2).decode("utf-8")
            for row in csv.reader(io.StringIO(listing)):
                if len(row) != 3:
                    continue
                filename, digest, _ = row
                if not re.fullmatch(r"[^./\\][^/\\]*\.pth", filename) or not digest.startswith("sha256="):
                    continue
                path = meta.parent.parent / filename
                data = read(path, 256*1024)
                actual = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
                if digest != "sha256="+actual:
                    continue
                alerts = [{"stage":"Python site 初始化", "reason":f"第 {n} 行声明启动时执行的 import"}
                          for n, line in enumerate(data.decode("utf-8-sig").splitlines(), 1)
                          if line.startswith(("import ", "import\t"))][:50]
                records.append({"file":path.relative_to(root).as_posix(), "alerts":alerts})
        except (OSError, ValueError, RuntimeError, csv.Error):
            continue
    return records, remaining


def _java_launcher(root, component, remaining):
    records = []
    for prop in component.get("properties") or []:
        if not re.fullmatch(r"syft:location:\d+:path", prop.get("name", "")):
            continue
        path = root / prop.get("value", "").lstrip("/")
        try:
            if (path.suffix != ".jar" or path.resolve() != path or not path.is_relative_to(root)
                    or not path.is_file() or path.stat().st_size > min(remaining, 16*1024**2)):
                continue
            remaining -= path.stat().st_size
            with zipfile.ZipFile(path) as archive:
                props, = [n for n in archive.namelist() if re.fullmatch(r"META-INF/maven/[^/]+/[^/]+/pom\.properties", n)]
                manifest = "META-INF/MANIFEST.MF"
                if max(archive.getinfo(n).file_size for n in (props, manifest)) > 65536:
                    continue
                fields = dict(line.split("=",1) for line in archive.read(props).decode("latin1").splitlines() if "=" in line)
                if unquote(component["purl"][10:]) != "{groupId}/{artifactId}@{version}".format(**fields):
                    continue
                main = archive.read(manifest).decode().replace("\r\n","\n").split("\n\n",1)[0].replace("\n ","")
                attrs = {k.lower():v.strip() for k,v in (s.split(":",1) for s in main.splitlines() if ":" in s)}
                alerts = []
                if attrs.get("main-class") and attrs.get("launcher-agent-class"):
                    alerts.append({"stage":"Java 可执行 JAR 启动", "reason":"主清单声明了 Launcher-Agent-Class"})
                records.append({"file":path.relative_to(root).as_posix()+"!/"+manifest,"alerts":alerts})
        except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile, zlib.error):
            continue
    return records, remaining


def _network_command(script):
    try:
        lexer = shlex.shlex(script, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        command = True
        for token in lexer:
            if token in (";", "&&", "||", "|", "&"):
                command = True
            elif command:
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                    continue
                if token.rsplit("/", 1)[-1] in {"curl", "wget"}:
                    argument = next(lexer, "")
                    if argument and argument not in {"--version", "-V", "--help", "-h"}:
                        return True
                command = False
    except ValueError:
        return None
    return False


def collect_package_install_evidence(workspace, components):
    evidence = {}
    if not workspace:
        return evidence
    root = Path(workspace).resolve()
    remaining = 24 * 1024**2
    inspectors = {"pkg:pypi":_python_startup_files, "pkg:maven":_java_launcher}
    budgets = dict.fromkeys(inspectors, remaining)
    lock_paths = {}
    for component in components:
        purl = component.get("purl") or ""
        ecosystem = purl.partition("/")[0]
        if ecosystem in inspectors:
            if budgets[ecosystem] <= 0:
                continue
            records, budgets[ecosystem] = inspectors[ecosystem](root, component, budgets[ecosystem])
            if records:
                evidence.setdefault(purl, []).extend(records)
            continue
        if not purl.startswith("pkg:npm/") or remaining <= 0:
            continue
        pending = list(component.get("properties") or [])
        for prop in pending:
            ref = prop.get("value", "")
            basename = ref.rsplit("/",1)[-1]
            if not re.fullmatch(r"syft:location:\d+:path", prop.get("name", "")) or basename not in {"package.json","package-lock.json"}:
                continue
            try:
                path = (root / ref.lstrip("/")).resolve()
                limit = 4*1024**2 if basename == "package-lock.json" else 256*1024
                if basename == "package-lock.json" and path in lock_paths:
                    pending.extend(lock_paths[path].get(unquote(purl[8:]), []))
                    continue
                if not path.is_relative_to(root) or not path.is_file() or path.stat().st_size > min(remaining, limit):
                    continue
                with path.open("rb") as stream:
                    data = stream.read(limit+1)
                remaining -= len(data)
                manifest = json.loads(data)
                if basename == "package-lock.json":
                    index = lock_paths[path] = {}
                    for loc, package in manifest.get("packages", {}).items():
                        if not loc.startswith("node_modules/") or ".." in loc.split("/") or package.get("link"):
                            continue
                        name = package.get("name") or loc.rsplit("node_modules/",1)[-1]
                        key = f"{name}@{package.get('version')}"
                        index.setdefault(key, []).append({"name":prop["name"], "value":str((path.parent/loc/"package.json").relative_to(root))})
                    pending.extend(index.get(unquote(purl[8:]), []))
                    continue
                if unquote(purl[8:]) != f"{manifest['name']}@{manifest['version']}":
                    continue
                alerts = []
                for stage in ("preinstall", "install", "postinstall"):
                    script = manifest.get("scripts", {}).get(stage)
                    if isinstance(script, str) and _network_command(script):
                        alerts.append({"stage":stage, "reason":"安装阶段声明了网络传输命令"})
                record = {"file":path.relative_to(root).as_posix(), "alerts":alerts}
                records = evidence.setdefault(purl, [])
                if record not in records:
                    records.append(record)
            except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
                continue
    return evidence
