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
import re
import tomllib
from pathlib import Path
from typing import Any

from backend.services.grype_intel import is_core_runtime_package
from backend.services.sast_arch_profile import build_architecture_profile

logger = logging.getLogger(__name__)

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


def _extract_manifest_versions_fallback(workspace_dir: str | Path | None) -> list[dict[str, Any]]:
    """Lightweight offline manifest fallback when no SBOM exists yet."""
    if not workspace_dir:
        return []
    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        return []

    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(eco: str, name: str, version: str, locked: bool) -> None:
        key = f"{eco}:{name.lower()}"
        if key in seen or not _is_sast_relevant_package(name):
            return
        seen.add(key)
        found.append({
            "ecosystem": eco,
            "name": name,
            "version": version or "unknown",
            "locked": locked,
        })

    # 1. package.json (root)
    pkg_json = root / "package.json"
    if pkg_json.is_file() and not pkg_json.is_symlink():
        try:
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

    # 2. pyproject.toml / requirements.txt (root)
    pyproject = root / "pyproject.toml"
    if pyproject.is_file() and not pyproject.is_symlink():
        try:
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

    req_txt = root / "requirements.txt"
    if req_txt.is_file() and not req_txt.is_symlink():
        try:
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

    # 3. pom.xml (root)
    pom = root / "pom.xml"
    if pom.is_file() and not pom.is_symlink():
        try:
            text = re.sub(r"<!--.*?-->", "", pom.read_text(encoding="utf-8-sig", errors="replace"), flags=re.S)
            for block in re.findall(r"<dependency\b[^>]*>(.*?)</dependency>", text, flags=re.S):
                am = re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", block)
                if not am:
                    continue
                vm = re.search(r"<version>\s*([^<]+?)\s*</version>", block)
                ver = vm.group(1).strip() if vm else "managed"
                locked = bool(vm and not ver.startswith("${"))
                _add("maven", am.group(1).strip(), ver, locked)
        except OSError:
            pass

    # 4. go.mod (root)
    gomod = root / "go.mod"
    if gomod.is_file() and not gomod.is_symlink():
        try:
            for line in gomod.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                m = re.match(r"^\s*(?:require\s+)?([a-zA-Z0-9._/-]+)\s+(v\d+\.\d+\.\d+[^\s]*)", line)
                if m:
                    _add("golang", m.group(1), m.group(2), True)
        except OSError:
            pass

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
        profile = build_architecture_profile(workspace_dir)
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
