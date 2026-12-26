"""Bidirectional SAST <-> SCA context fusion (zero schema migrations).

Direction 1 (SCA -> SAST):
  Extract exact locked/declared versions of security-relevant frameworks,
  web containers, auth/JWT libraries, serializers, ORMs, and template engines
  from the task/project SBOM (or workspace manifests as fallback) and inject a
  compact summary into SAST prompts.

Direction 2 (SAST -> SCA):
  Load the Phase 0 Security Architecture Profile from the current SAST run,
  the latest completed SAST task for the same project/branch, or fast on-demand
  static profiling of the workspace, and feed exposure surface + active security
  configuration flags into SCA AI denoise.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tomllib
from pathlib import Path
from typing import Any

from backend.services.audit_inventory import SKIP as _WALK_SKIP
from backend.services.grype_intel import is_core_runtime_package
from backend.services.sast_arch_profile import build_architecture_profile

logger = logging.getLogger(__name__)

_MAX_LOCKFILE_BYTES = 10 * 1024 * 1024
_MAX_MANIFEST_BYTES = 2 * 1024 * 1024
_MANIFEST_SKIP_DIRS = set(_WALK_SKIP) | {
    "test", "tests", "__tests__", "spec", "specs", "fixtures", "example", "examples",
}

_SECURITY_RELEVANT_EXTRA_TOKENS = (
    "oauth", "oidc", "saml", "keycloak", "passport", "helmet", "cors", "csurf",
    "pydantic", "aiohttp", "tornado", "bottle", "sanic", "uvicorn", "gunicorn",
    "requests", "urllib3", "httpx", "axios", "got", "undici", "node-fetch",
    "lxml", "defusedxml", "dom4j", "xerces", "jsoup", "bleach", "dompurify",
    "lodash", "handlebars", "ejs", "pug", "mustache", "nunjucks", "marked",
    "paramiko", "crypt", "bcrypt", "argon2", "passlib", "jose", "jwt",
    "gin-gonic", "echo", "fiber", "gorilla", "chi", "gorm", "ent", "sqlx",
    "actix", "axum", "rocket", "warp", "tokio", "serde", "reqwest",
    "laravel", "symfony", "guzzle", "twig", "doctrine",
    "microsoft.aspnetcore", "entityframework", "newtonsoft.json",
)


def _is_sast_relevant_package(name: str | None, purl: str | None = None) -> bool:
    if is_core_runtime_package(name, purl):
        return True
    haystack = f"{name or ''} {purl or ''}".lower()
    return any(tok in haystack for tok in _SECURITY_RELEVANT_EXTRA_TOKENS)


def _iter_manifest_paths(root: Path, filename: str, *, max_depth: int = 2, max_files: int = 4) -> list[Path]:
    """Return bounded, root-first manifest paths (skipping symlinks and non-prod dirs)."""
    results: list[Path] = []
    root_candidate = root / filename
    if root_candidate.is_file() and not root_candidate.is_symlink():
        results.append(root_candidate)
        if len(results) >= max_files:
            return results

    for current, dirs, files in os.walk(root):
        cur_path = Path(current)
        try:
            rel_parts = cur_path.relative_to(root).parts
        except ValueError:
            dirs[:] = []
            continue
        depth = len(rel_parts)
        if depth >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = sorted(
                d for d in dirs
                if d.lower() not in _MANIFEST_SKIP_DIRS
                and not d.startswith(".")
                and not (cur_path / d).is_symlink()
            )
        if depth == 0:
            continue
        if filename in files:
            candidate = cur_path / filename
            if candidate.is_file() and not candidate.is_symlink():
                results.append(candidate)
                if len(results) >= max_files:
                    break
    return results


def _parse_package_lock_versions(lock_path: Path, add_fn) -> None:
    """Extract exact locked npm versions from package-lock.json (v1/v2/v3)."""
    try:
        if lock_path.stat().st_size > _MAX_LOCKFILE_BYTES:
            return
        data = json.loads(lock_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return

    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        root_meta = packages.get("") if isinstance(packages.get(""), dict) else {}
        direct_names = set()
        for sec in ("dependencies", "peerDependencies"):
            if isinstance(root_meta.get(sec), dict):
                direct_names.update(str(k) for k in root_meta[sec].keys())

        direct_rows: list[tuple[str, str]] = []
        transitive_rows: list[tuple[str, str]] = []
        for pkg_key, meta in packages.items():
            if not pkg_key or not isinstance(meta, dict):
                continue
            if meta.get("dev") is True and not meta.get("inBundle"):
                continue
            ver = str(meta.get("version") or "").strip()
            if not ver:
                continue
            # Extract package name from last node_modules/ segment
            if "node_modules/" in pkg_key:
                name = pkg_key.rsplit("node_modules/", 1)[-1].strip("/")
            else:
                name = str(meta.get("name") or "").strip()
            if not name:
                continue
            if name in direct_names:
                direct_rows.append((name, ver))
            else:
                transitive_rows.append((name, ver))
        for name, ver in direct_rows:
            add_fn("npm", name, ver, True, is_direct=True)
        for name, ver in transitive_rows:
            add_fn("npm", name, ver, True, is_direct=False)
        return

    # Lockfile v1 fallback
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name, meta in deps.items():
            if not isinstance(meta, dict) or meta.get("dev") is True:
                continue
            ver = str(meta.get("version") or "").strip()
            if ver:
                add_fn("npm", str(name), ver, True, is_direct=True)


def _resolve_maven_props(raw_ver: str, props: dict[str, str]) -> str:
    """Resolve up to 2 rounds of Maven ${property} references."""
    ver = raw_ver.strip()
    for _ in range(2):
        if "${" not in ver:
            break
        replaced = re.sub(
            r"\$\{([A-Za-z0-9_.-]+)\}",
            lambda m: props.get(m.group(1), m.group(0)),
            ver,
        )
        if replaced == ver:
            break
        ver = replaced
    return ver


def _parse_pom_versions(pom_path: Path, add_fn) -> None:
    """Extract Maven dependency versions with <properties> & <parent> resolution."""
    try:
        if pom_path.stat().st_size > _MAX_MANIFEST_BYTES:
            return
        raw_text = pom_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return
    text = re.sub(r"<!--.*?-->", "", raw_text, flags=re.S)

    props: dict[str, str] = {}
    pm = re.search(r"<properties\b[^>]*>(.*?)</properties>", text, flags=re.S)
    if pm:
        for k, v in re.findall(r"<([A-Za-z0-9_.-]+)>\s*([^<]+?)\s*</\1>", pm.group(1)):
            props[k.strip()] = v.strip()

    # Extract <parent> version (e.g. spring-boot-starter-parent)
    parent_m = re.search(r"<parent\b[^>]*>(.*?)</parent>", text, flags=re.S)
    if parent_m:
        pblock = parent_m.group(1)
        pam = re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", pblock)
        pvm = re.search(r"<version>\s*([^<]+?)\s*</version>", pblock)
        if pvm:
            pver = pvm.group(1).strip()
            props.setdefault("project.parent.version", pver)
            if pam:
                add_fn("maven", pam.group(1).strip(), pver, not pver.startswith("${"), is_direct=True)

    # Top-level project version (outside <parent> / <dependencies>)
    no_blocks = re.sub(r"<(?:parent|dependencies|dependencyManagement|build|profiles)\b[^>]*>.*?</(?:parent|dependencies|dependencyManagement|build|profiles)>", "", text, flags=re.S)
    proj_vm = re.search(r"<version>\s*([^<]+?)\s*</version>", no_blocks)
    if proj_vm:
        props.setdefault("project.version", proj_vm.group(1).strip())

    # Skip <dependencyManagement> when scanning actual <dependencies>, or parse after
    for block in re.findall(r"<dependency\b[^>]*>(.*?)</dependency>", text, flags=re.S):
        sm = re.search(r"<scope>\s*([^<]+?)\s*</scope>", block)
        if sm and sm.group(1).strip().lower() in ("test", "provided"):
            continue
        am = re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", block)
        if not am:
            continue
        vm = re.search(r"<version>\s*([^<]+?)\s*</version>", block)
        if vm:
            ver = _resolve_maven_props(vm.group(1), props)
            locked = bool(ver) and not ver.startswith("${") and "${" not in ver
        else:
            ver = "managed"
            locked = False
        add_fn("maven", am.group(1).strip(), ver, locked, is_direct=True)


def _extract_manifest_versions_fallback(workspace_dir: str | Path | None) -> list[dict[str, Any]]:
    """Lightweight offline manifest & lockfile fallback when no SBOM exists yet."""
    if not workspace_dir:
        return []
    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        return []

    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(eco: str, name: str, version: str, locked: bool, *, is_direct: bool = True) -> None:
        key = f"{eco}:{name.lower()}"
        if key in seen or not _is_sast_relevant_package(name):
            return
        seen.add(key)
        found.append({
            "ecosystem": eco,
            "name": name,
            "version": version or "unknown",
            "locked": locked,
            "is_direct": is_direct,
        })

    # 1. npm: package-lock.json first (exact locked versions), then package.json fallback
    for lock_path in _iter_manifest_paths(root, "package-lock.json"):
        _parse_package_lock_versions(lock_path, _add)

    for pkg_json in _iter_manifest_paths(root, "package.json"):
        try:
            if pkg_json.stat().st_size > _MAX_MANIFEST_BYTES:
                continue
            data = json.loads(pkg_json.read_text(encoding="utf-8-sig"))
            for section in ("dependencies", "peerDependencies"):
                deps = data.get(section)
                if isinstance(deps, dict):
                    for name, ver in deps.items():
                        v = str(ver or "").strip()
                        locked = bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", v))
                        _add("npm", str(name), v, locked)
        except (OSError, ValueError):
            pass

    # 2. Python: pyproject.toml / requirements.txt
    for pyproject in _iter_manifest_paths(root, "pyproject.toml"):
        try:
            if pyproject.stat().st_size > _MAX_MANIFEST_BYTES:
                continue
            data = tomllib.loads(pyproject.read_text(encoding="utf-8-sig"))
            for spec in data.get("project", {}).get("dependencies") or []:
                m = re.match(r"^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]+\])?\s*(==\s*([\w.+-]+)|[~^>=<!,\s\d.*+-]+)?", str(spec))
                if m:
                    name = m.group(1)
                    pinned = m.group(3)
                    raw_spec = (m.group(2) or "").strip()
                    _add("pypi", name, pinned or raw_spec or "unspecified", bool(pinned))
        except (OSError, ValueError):
            pass

    for req_txt in _iter_manifest_paths(root, "requirements.txt"):
        try:
            if req_txt.stat().st_size > _MAX_MANIFEST_BYTES:
                continue
            for line in req_txt.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                line = line.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = re.match(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]+\])?\s*(==\s*([\w.+-]+)|[~^>=<!,\s\d.*+-]+)?", line)
                if m:
                    name = m.group(1)
                    pinned = m.group(3)
                    raw_spec = (m.group(2) or "").strip()
                    _add("pypi", name, pinned or raw_spec or "unspecified", bool(pinned))
        except OSError:
            pass

    # 3. Maven: pom.xml (with <properties> & <parent> resolution)
    for pom in _iter_manifest_paths(root, "pom.xml"):
        _parse_pom_versions(pom, _add)

    # 4. Go: go.mod
    for gomod in _iter_manifest_paths(root, "go.mod"):
        try:
            if gomod.stat().st_size > _MAX_MANIFEST_BYTES:
                continue
            for line in gomod.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                m = re.match(r"^\s*(?:require\s+)?([a-zA-Z0-9._/-]+)\s+(v\d+\.\d+\.\d+[^\s]*)", line)
                if m:
                    _add("golang", m.group(1), m.group(2), True)
        except OSError:
            pass

    # Prioritize direct dependencies first, then locked transitive dependencies
    found.sort(key=lambda item: (not bool(item.get("is_direct", True)), not bool(item.get("locked", False))))
    return found[:30]


def build_dependency_version_context(
    db,
    project_id: int | None,
    branch: str | None = None,
    *,
    workspace_dir: str | Path | None = None,
    sbom_id: int | None = None,
) -> dict[str, Any]:
    """Build a compact security-relevant dependency version summary for SAST."""
    packages: list[dict[str, Any]] = []
    source = "none"
    resolved_sbom_id: int | None = None

    if db is not None and (sbom_id is not None or project_id is not None):
        try:
            from backend.db.models import ProjectSBOM, SBOMComponent

            target_sbom = None
            if sbom_id is not None:
                target_sbom = db.get(ProjectSBOM, sbom_id)
            elif project_id is not None:
                q = db.query(ProjectSBOM).filter(ProjectSBOM.project_id == project_id)
                if branch:
                    branch_sbom = q.filter(ProjectSBOM.branch == branch).order_by(ProjectSBOM.id.desc()).first()
                    target_sbom = branch_sbom or q.order_by(ProjectSBOM.id.desc()).first()
                else:
                    target_sbom = q.order_by(ProjectSBOM.id.desc()).first()

            if target_sbom is not None:
                resolved_sbom_id = target_sbom.id
                source = "current_sbom" if sbom_id is not None else "latest_project_sbom"
                rows = db.query(SBOMComponent).filter(SBOMComponent.sbom_id == target_sbom.id).all()
                seen: set[tuple[str, str]] = set()
                # Prioritize direct dependencies first, then security-relevant transitive libs
                rows.sort(key=lambda c: (not bool(c.is_direct), str(c.name or "").lower()))
                for comp in rows:
                    purl = str(comp.purl or "")
                    name = str(comp.name or "").strip()
                    version = str(comp.version or "").strip()
                    if not name or not _is_sast_relevant_package(name, purl):
                        continue
                    eco = purl.split(":", 1)[1].split("/", 1)[0] if purl.startswith("pkg:") and "/" in purl else (comp.type or "unknown")
                    key = (eco, name.lower())
                    if key in seen:
                        continue
                    seen.add(key)
                    packages.append({
                        "ecosystem": eco,
                        "name": name,
                        "version": version or "unknown",
                        "locked": bool(version) and not bool(getattr(comp, "version_is_dynamic", False)),
                        "is_direct": bool(comp.is_direct),
                    })
                    if len(packages) >= 30:
                        break
        except Exception as exc:
            logger.debug("build_dependency_version_context DB lookup skipped: %s", exc)

    if not packages and workspace_dir:
        packages = _extract_manifest_versions_fallback(workspace_dir)
        if packages:
            source = "workspace_manifests"

    return {
        "source": source,
        "sbom_id": resolved_sbom_id,
        "packages": packages,
    }


def format_dependency_versions_for_sast(dep_ctx: dict[str, Any] | None) -> str:
    """Render SCA dependency versions into a concise prompt section for SAST."""
    if not isinstance(dep_ctx, dict):
        return ""
    packages = dep_ctx.get("packages") or []
    if not packages:
        return ""

    formatted = []
    for pkg in packages[:25]:
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        ver = pkg.get("version") or "unknown"
        tag = "" if pkg.get("locked") else "(未锁定)"
        formatted.append(f"{pkg['name']}@{ver}{tag}")
    if not formatted:
        return ""

    src_label = {
        "current_sbom": "本次任务 SBOM",
        "latest_project_sbom": "项目最新 SBOM",
        "workspace_manifests": "工作区清单静态解析",
    }.get(str(dep_ctx.get("source") or ""), "SCA")

    return (
        f"## 核心依赖与框架版本画像（来源：{src_label}）\n"
        "审计框架默认安全行为（如 Spring Security 默认授权/CSRF、JWT 库默认算法校验、Jackson/SnakeYAML 反序列化默认配置、"
        "模板引擎自动转义、CORS/Session 默认策略）时，请结合以下实际版本判断；标注「未锁定」的条目不可假定为精确运行版本：\n"
        + ", ".join(formatted)
    )[:2000]


def load_project_architecture_context(
    db,
    project_id: int | None,
    branch: str | None = None,
    *,
    current_profile: dict[str, Any] | None = None,
    workspace_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Load compact application exposure & security config context for SCA denoise."""
    profile = current_profile if isinstance(current_profile, dict) and current_profile.get("exposure") else None
    source = "current_sast" if profile is not None else "none"

    if profile is None and db is not None and project_id is not None:
        try:
            from backend.db.models import ScanTask

            q = (
                db.query(ScanTask)
                .filter(
                    ScanTask.project_id == project_id,
                    ScanTask.status.in_(["completed", "completed_partial"]),
                    ScanTask.summary.isnot(None),
                )
            )
            if branch:
                q = q.filter(ScanTask.branch == branch)
            recent_tasks = q.order_by(ScanTask.id.desc()).limit(10).all()
            for t in recent_tasks:
                try:
                    summary = json.loads(t.summary or "{}")
                except (TypeError, ValueError):
                    continue
                if isinstance(summary, dict) and isinstance(summary.get("architecture_profile"), dict):
                    profile = summary["architecture_profile"]
                    source = f"prior_sast_task#{t.id}"
                    break
        except Exception as exc:
            logger.debug("load_project_architecture_context DB lookup skipped: %s", exc)

    if profile is None and workspace_dir:
        entries_report = None
        try:
            from backend.services.sast_entries import collect_entries
            entries_report = collect_entries(str(workspace_dir))
        except Exception as exc:
            logger.debug("On-demand entry discovery skipped for %s: %s", workspace_dir, exc)
        profile = build_architecture_profile(workspace_dir, entries_report=entries_report)
        source = "on_demand_workspace_profile"

    if not isinstance(profile, dict):
        return {}

    exposure = profile.get("exposure") or {}
    return {
        "source": source,
        "exposure_surface": exposure.get("surface", "unknown"),
        "http_entries": exposure.get("http_entries", 0),
        "upload_entries": exposure.get("upload_entries", 0),
        "websocket_entries": exposure.get("websocket_entries", 0),
        "message_entries": exposure.get("message_entries", 0),
        "auth_mechanisms": [it["pattern"] for it in (profile.get("auth_mechanisms") or [])[:6] if isinstance(it, dict)],
        "global_filters": [it["pattern"] for it in (profile.get("global_filters") or [])[:6] if isinstance(it, dict)],
        "serialization_and_parsers": [
            it["pattern"] for it in (profile.get("serialization_and_parsers") or [])[:6] if isinstance(it, dict)
        ],
        "config_flags": [it["pattern"] for it in (profile.get("config_flags") or [])[:6] if isinstance(it, dict)],
    }
