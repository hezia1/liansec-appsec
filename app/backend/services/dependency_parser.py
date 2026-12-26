"""Dependency tree parsers for Maven, Gradle, Python, Go, Node, Rust.

Parses build-tool tree output into TreeEdge records for storage in
dependency_edges.  Each parser is a standalone function that returns
a list of TreeEdge — the caller (build_dependency_edges) handles DB
writes.

Strategy chains per language:
  Java:    Maven / Gradle                              (existing)
  Python:  poetry.lock → pdm.lock → uv.lock → pipdeptree
  Go:      go mod graph → go.sum flat fallback
  Node:    package-lock.json → pnpm-lock.yaml → yarn.lock → npm ls
  Rust:    Cargo.lock → cargo tree
"""

import inspect
import json
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from collections import deque
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any

from sqlalchemy.orm import Session

from backend.core.config import get_bool_setting as _setting_bool
from backend.core.config import get_setting
from backend.core.redact import redact_command_args, redact_text
from backend.db.models import DependencyEdge, SBOMComponent
from backend.services.dependency_graph_types import ExtractorDiagnostic
from backend.services.npm_manifest import LOCKFILES
from backend.services.gradle_resolver import (
    classify_gradle_project,
    configuration_candidates,
    gradle_dependency_tasks,
    gradle_flavor_configuration_candidates,
    run_gradle_dependency_candidates,
)
from backend.services.gradle_command import (
    gradle_candidate_diagnostic,
    gradle_command_candidates,
    gradle_env_for_candidate,
    gradle_runtime_diagnostic,
)
from backend.services.java_resolver_profile import build_java_resolver_context
from backend.services.mobile_dependency_parser import parse_mobile_dependencies
from backend.services.package_credential_resolver import (
    PackageCredentialContext,
    build_package_manager_env,
    cleanup_package_manager_env,
    discover_maven_repository_urls,
    resolve_package_credentials,
)

logger = logging.getLogger(__name__)

_RESOLVER_WARNING_MAX_COUNT = 10
_RESOLVER_WARNING_MAX_STRING = 160
_RESOLVER_WARNING_MAX_BYTES = 2048


@dataclass(frozen=True)
class TreeEdge:
    """One parent -> child edge extracted from a dependency tree."""
    parent_purl: str | None  # None = root node (direct dependency)
    child_purl: str
    depth: int
    relation_source: str | None = None
    child_resolved_by: str | None = None
    child_metadata_confidence: str | None = None
    child_version_source: str | None = None
    child_version_is_dynamic: bool = False
    child_resolver_warnings: list[str] = field(default_factory=list)


def _setting_int(key: str, default: int) -> int:
    """Read an integer setting with a safe fallback."""
    try:
        return int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        return default


def _default_command_timeout(fallback: int) -> int:
    """Read the shared dependency graph timeout fallback."""
    return _setting_int("dependency_graph_timeout_default", fallback)


def _command_timeout(key: str, fallback: int) -> int:
    """Read a command timeout, falling back through the shared default."""
    return _setting_int(key, _default_command_timeout(fallback))


def _deadline_expired(deadline: float | None) -> bool:
    """Return whether the total dependency graph deadline has expired."""
    return deadline is not None and time.monotonic() >= deadline


def _deadline_remaining(deadline: float | None, default_timeout: int) -> int:
    """Return seconds available under a total deadline."""
    if deadline is None:
        return max(1, default_timeout)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return 0
    return max(1, min(default_timeout, math.ceil(remaining)))


def _stderr_tail(stderr: str | None, limit: int = 500) -> str | None:
    """Trim stderr to the diagnostic tail."""
    if not stderr:
        return None
    return redact_text(stderr[-limit:])


def _stdout_tail(stdout: str | None, limit: int = 500) -> str | None:
    """Trim stdout to the diagnostic tail."""
    if not stdout:
        return None
    return redact_text(stdout[-limit:])


def _timeout_output(value: str | bytes | None) -> str | None:
    """Normalize output captured by subprocess.TimeoutExpired."""
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return str(value)


def _append_diag(
    diagnostics: list[ExtractorDiagnostic] | None,
    *,
    language: str,
    ecosystem: str,
    project_dir: str,
    strategy: str,
    success: bool,
    edge_count: int = 0,
    component_count: int | None = None,
    timed_out: bool = False,
    error: str | None = None,
    command: list[str] | None = None,
    stdout_tail: str | None = None,
    stderr_tail: str | None = None,
    partial_reason: str | None = None,
    duration_ms: int | None = None,
    configuration: str | None = None,
    task: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Append an extractor diagnostic when a diagnostics list is supplied."""
    if diagnostics is None:
        return
    diagnostics.append(ExtractorDiagnostic(
        language=language,
        ecosystem=ecosystem,
        project_dir=project_dir,
        strategy=strategy,
        success=success,
        edge_count=edge_count,
        component_count=(
            edge_count if component_count is None else component_count
        ),
        timed_out=timed_out,
        error=error,
        command=redact_command_args(command) if command else None,
        stdout_tail=stdout_tail,
        stderr_tail=stderr_tail,
        partial_reason=partial_reason,
        duration_ms=duration_ms,
        configuration=configuration,
        task=task,
        details=details or {},
    ))


def _append_deadline_timeout(
    diagnostics: list[ExtractorDiagnostic] | None,
    *,
    language: str,
    ecosystem: str,
    project_dir: str,
    strategy: str,
    deadline: float | None,
    configuration: str | None = None,
    task: str | None = None,
) -> bool:
    """Append a timeout diagnostic if the total deadline is already expired."""
    if not _deadline_expired(deadline):
        return False
    _append_diag(
        diagnostics,
        language=language,
        ecosystem=ecosystem,
        project_dir=project_dir,
        strategy=strategy,
        success=False,
        timed_out=True,
        partial_reason="timeout",
        configuration=configuration,
        task=task,
    )
    return True


def _append_command_failed_diag(
    diagnostics: list[ExtractorDiagnostic] | None,
    *,
    project_dir: str,
    strategy: str,
    returncode: int,
    stderr: str | None,
) -> None:
    """Append a Python dependency command failure diagnostic."""
    _append_diag(
        diagnostics,
        language="python",
        ecosystem="pypi",
        project_dir=project_dir,
        strategy=strategy,
        success=False,
        error=f"{strategy} failed with exit code {returncode}",
        stderr_tail=_stderr_tail(stderr),
        partial_reason="command_failed",
    )


def _append_empty_output_diag(
    diagnostics: list[ExtractorDiagnostic] | None,
    *,
    project_dir: str,
    strategy: str,
) -> None:
    """Append a Python dependency command empty-output diagnostic."""
    _append_diag(
        diagnostics,
        language="python",
        ecosystem="pypi",
        project_dir=project_dir,
        strategy=strategy,
        success=False,
        error=f"{strategy} produced empty output",
        partial_reason="empty_output",
    )


def _build_java_resolver_context_safe(
    workspace_dir: str,
    repo_urls: list[str] | None = None,
    package_credentials: Any = None,
) -> Any:
    """Build Java resolver context without failing dependency extraction."""
    try:
        parameters = inspect.signature(build_java_resolver_context).parameters
        if "repo_urls" in parameters or "package_credentials" in parameters:
            return build_java_resolver_context(
                workspace_dir,
                repo_urls=repo_urls,
                package_credentials=package_credentials,
            )
        return build_java_resolver_context(workspace_dir)
    except Exception as exc:
        logger.warning("Java resolver context unavailable: %s", exc)
        return SimpleNamespace(
            enabled=False,
            env=None,
            maven_home=None,
            maven_settings_path=None,
            gradle_init_path=None,
        )


def _resolve_package_credentials_safe(
    workspace_dir: str,
) -> PackageCredentialContext:
    """Resolve package credentials without aborting dependency extraction."""
    try:
        return resolve_package_credentials(workspace_dir)
    except Exception as exc:
        logger.warning("Package credential context unavailable: %s", exc)
        return PackageCredentialContext(
            diagnostics={
                "enabled": False,
                "reason": "package_credential_resolution_failed",
            }
        )


def _java_resolver_details(
    context: Any,
    *,
    project_type: str | None = None,
    stages: list[dict[str, Any]] | None = None,
    degraded_to_static: bool = False,
) -> dict[str, Any]:
    """Build bounded Java resolver details for dependency diagnostics."""
    profile = {}
    diagnostic_summary = getattr(context, "diagnostic_summary", None)
    if callable(diagnostic_summary):
        try:
            profile = diagnostic_summary()
        except Exception:
            profile = {}

    return {
        "java_resolver": {
            "enabled": bool(getattr(context, "enabled", False)),
            "project_type": project_type or "unknown",
            "profile": profile,
            "stages": stages or [],
            "degraded_to_static": degraded_to_static,
        }
    }


def _maven_repo_local_from_context(context: Any) -> str:
    """Return the Maven local repository path used by resolver commands."""
    maven_home = getattr(context, "maven_home", None)
    if maven_home:
        return os.path.join(str(maven_home), "repository")

    env = getattr(context, "env", None) or {}
    maven_opts = str(env.get("MAVEN_OPTS", "") or "")
    match = re.search(r"(?:^|\s)-Dmaven\.repo\.local=([^\s]+)", maven_opts)
    if match:
        return match.group(1)

    if getattr(context, "maven_repo_local_forced", True) is False:
        home = str(env.get("HOME") or "").strip()
        if home:
            return os.path.join(home, ".m2", "repository")

    return "/app/data/.m2/repository"


def _cleanup_maven_last_updated(repo_dir: str) -> int:
    """Delete Maven .lastUpdated poison markers from a local repository."""
    if not repo_dir or not os.path.isdir(repo_dir):
        return 0

    deleted = 0
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "node_modules", "build", "target"}
        ]
        for filename in files:
            if not filename.endswith(".lastUpdated"):
                continue
            path = os.path.join(root, filename)
            try:
                os.unlink(path)
                deleted += 1
            except OSError:
                continue
    return deleted


def _pom_uses_ci_friendly_versions(workspace_dir: str) -> bool:
    """Detect Maven CI Friendly placeholders that require parent POM install."""
    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "node_modules", "build", "target", ".gradle"}
        ]
        if root[len(workspace_dir):].count(os.sep) > 5:
            dirs.clear()
            continue
        if "pom.xml" not in files:
            continue
        pom = os.path.join(root, "pom.xml")
        try:
            content = open(pom, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        if any(
            token in content
            for token in ("${revision}", "${sha1}", "${changelist}")
        ):
            return True
    return False


def _append_java_resolver_profile_diagnostic(
    diagnostics: list[ExtractorDiagnostic] | None,
    *,
    context: Any,
    project_type: str | None,
    project_dir: str,
) -> None:
    """Record Java resolver profile before resolver-specific early returns."""
    if diagnostics is None:
        return
    resolver_details = _java_resolver_details(
        context,
        project_type=project_type,
    )
    java_resolver = resolver_details["java_resolver"]
    _append_diag(
        diagnostics,
        language="java",
        ecosystem="maven/gradle",
        project_dir=project_dir,
        strategy="java_resolver_profile",
        success=True,
        details={
            "profile": java_resolver["profile"],
            "project_type": java_resolver["project_type"],
            **resolver_details,
        },
    )


def _merge_java_resolver_details(
    diagnostics: list[ExtractorDiagnostic],
    start_index: int,
    details: dict[str, Any],
) -> None:
    """Attach Java resolver details to diagnostics appended by helpers."""
    for index in range(start_index, len(diagnostics)):
        diagnostic = diagnostics[index]
        if diagnostic.language != "java":
            continue
        merged = dict(diagnostic.details or {})
        merged.update(details)
        diagnostics[index] = replace(diagnostic, details=merged)


def _java_resolver_stages_from_diagnostics(
    diagnostics: list[ExtractorDiagnostic],
    start_index: int,
) -> list[dict[str, Any]]:
    """Summarize resolver attempts without duplicating command output."""
    stages: list[dict[str, Any]] = []
    for diagnostic in diagnostics[start_index:]:
        if diagnostic.language != "java":
            continue
        stages.append({
            "resolver": diagnostic.ecosystem,
            "stage": diagnostic.strategy,
            "task": diagnostic.task,
            "configuration": diagnostic.configuration,
            "success": diagnostic.success,
            "partial_reason": diagnostic.partial_reason,
            "duration_ms": diagnostic.duration_ms,
        })
    return stages


def _maven_registry_urls_from_context(
    package_credentials: PackageCredentialContext,
) -> list[str]:
    """Return Maven registry URLs already discovered for a credential context."""
    urls: list[str] = []
    seen: set[str] = set()
    for registry in package_credentials.registries:
        if registry.ecosystem != "maven":
            continue
        url = str(registry.registry_url or "").strip()
        key = url.rstrip("/")
        if not key or key in seen:
            continue
        seen.add(key)
        urls.append(key)
    return urls


# ---------------------------------------------------------------------------
# Shared purl helpers
# ---------------------------------------------------------------------------

def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalization — must match Syft's output."""
    return re.sub(r"[-_.]+", "-", name).lower()


def make_purl(ecosystem: str, name: str, version: str) -> str:
    """Central purl builder with per-ecosystem normalization."""
    if ecosystem == "pypi":
        return f"pkg:pypi/{normalize_pypi_name(name)}@{version}"
    elif ecosystem == "golang":
        return f"pkg:golang/{name}@{version}"
    elif ecosystem == "npm":
        if name.startswith("@"):
            encoded = name.replace("@", "%40", 1)
            return f"pkg:npm/{encoded}@{version}"
        return f"pkg:npm/{name.lower()}@{version}"
    elif ecosystem == "cargo":
        return f"pkg:cargo/{name.lower()}@{version}"
    elif ecosystem == "maven":
        return f"pkg:maven/{name}@{version}"
    return f"pkg:{ecosystem}/{name}@{version}"


def _normalize_purl_for_match(purl: str) -> str:
    """Normalize purl for fuzzy matching across ecosystems."""
    if not purl.startswith("pkg:"):
        return purl.lower()
    rest = purl[4:]
    slash_idx = rest.find("/")
    if slash_idx < 0:
        return purl.lower()
    prefix = rest[:slash_idx]
    name_ver = rest[slash_idx + 1:]
    if prefix == "pypi":
        at_idx = name_ver.find("@")
        if at_idx > 0:
            name = name_ver[:at_idx]
            ver = name_ver[at_idx:]
            return f"pkg:{prefix}/{normalize_pypi_name(name)}{ver}".lower()
    return purl.lower()


def _strip_purl_qualifiers(purl: str) -> str:
    """Strip ?qualifiers from purl for fuzzy matching."""
    return purl.split("?")[0].split("#")[0]


def _parse_purl_name_version(purl: str) -> tuple[str, str]:
    """Extract human-readable name and version from a purl string.

    Example: 'pkg:pypi/flask@2.3.0' → ('flask', '2.3.0')
             'pkg:npm/%40babel/core@7.29.0' → ('@babel/core', '7.29.0')
    """
    from urllib.parse import unquote

    stripped = _strip_purl_qualifiers(purl)
    # Remove 'pkg:type/' prefix
    _, _, remainder = stripped.partition("/")
    if "@" in remainder:
        name, _, version = remainder.rpartition("@")
    else:
        name, version = remainder, ""
    # URL-decode: %40 → @ (purl spec encodes @ in namespace)
    return unquote(name), version


def _maven_coord_key(purl: str | None) -> str | None:
    """Return version-independent Maven coordinate key from a purl."""
    if not purl:
        return None
    stripped = _strip_purl_qualifiers(purl)
    if not stripped.startswith("pkg:maven/"):
        return None
    coord = stripped[len("pkg:maven/"):]
    if "@" in coord:
        coord = coord.rsplit("@", 1)[0]
    if "/" not in coord:
        return None
    return coord.lower()


def serialize_resolver_warnings(warnings: Any) -> str | None:
    """Serialize resolver warnings as bounded, redacted JSON text."""
    if not warnings:
        return None
    if isinstance(warnings, str):
        try:
            decoded = json.loads(warnings)
            if isinstance(decoded, list):
                warning_items = decoded
            else:
                warning_items = [warnings]
        except json.JSONDecodeError:
            warning_items = [warnings]
    elif isinstance(warnings, (list, tuple, set)):
        warning_items = list(warnings)
    else:
        warning_items = [warnings]

    sanitized: list[str] = []
    for warning in warning_items[:_RESOLVER_WARNING_MAX_COUNT]:
        text = redact_text(str(warning))
        if len(text) > _RESOLVER_WARNING_MAX_STRING:
            text = text[:_RESOLVER_WARNING_MAX_STRING] + "...[truncated]"
        sanitized.append(text)

    if not sanitized:
        return None

    encoded = json.dumps(sanitized, ensure_ascii=True)
    while (
        len(encoded.encode("utf-8")) > _RESOLVER_WARNING_MAX_BYTES
        and sanitized
    ):
        sanitized.pop()
        encoded = json.dumps(sanitized, ensure_ascii=True)

    return encoded if sanitized else None


def _metadata_can_replace(
    existing_resolved_by: str | None,
    current: str | None,
) -> bool:
    """Return whether edge metadata should replace a stored value."""
    return not current or existing_resolved_by in (None, "", "syft")


def _apply_tree_edge_child_metadata(
    component: SBOMComponent,
    edge: TreeEdge | None,
) -> None:
    """Persist child resolver metadata from a dependency-tree edge."""
    if edge is None:
        return
    existing_resolved_by = component.resolved_by
    if (
        edge.child_resolved_by is not None
        and _metadata_can_replace(existing_resolved_by, component.resolved_by)
    ):
        component.resolved_by = edge.child_resolved_by
    if (
        edge.child_metadata_confidence is not None
        and _metadata_can_replace(
            existing_resolved_by,
            component.metadata_confidence,
        )
    ):
        component.metadata_confidence = edge.child_metadata_confidence
    if (
        edge.child_version_source is not None
        and _metadata_can_replace(existing_resolved_by, component.version_source)
    ):
        component.version_source = edge.child_version_source
    if edge.child_version_is_dynamic:
        component.version_is_dynamic = True
    if edge.child_resolver_warnings:
        serialized = serialize_resolver_warnings(edge.child_resolver_warnings)
        if serialized and _metadata_can_replace(
            existing_resolved_by,
            component.resolver_warnings,
        ):
            component.resolver_warnings = serialized


# ---------------------------------------------------------------------------
# Multi-language subdirectory detection (root + depth-1 subdirs)
# ---------------------------------------------------------------------------

_JAVA_MARKERS = (
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradlew",
    "gradlew.bat",
)
_PYTHON_MARKERS = ("poetry.lock", "pdm.lock", "uv.lock", "requirements.txt")
_GO_MARKERS = ("go.mod",)
_NODE_MARKERS = ("package.json",)
_RUST_MARKERS = ("Cargo.toml",)
_IOS_MARKERS = (
    "Package.resolved",
    "Package.swift",
    "Podfile.lock",
    "Podfile",
    "Cartfile.resolved",
)
_HARMONY_MARKERS = (
    "oh-package-lock.json5",
    "oh-package.json5",
    "build-profile.json5",
    "hvigorfile.ts",
    "hvigorfile.js",
    "src/main/ets",
)
_DIRECTORY_MARKERS = frozenset({"src/main/ets"})

# Map language -> marker files to probe
_LANG_MARKERS: dict[str, tuple[str, ...]] = {
    "java": _JAVA_MARKERS,
    "python": _PYTHON_MARKERS,
    "go": _GO_MARKERS,
    "node": _NODE_MARKERS,
    "declared": ("composer.json",),
    "rust": _RUST_MARKERS,
    "ios": _IOS_MARKERS,
    "harmony": _HARMONY_MARKERS,
}

# B1 fix: directories to skip during subdirectory scan — avoids node_modules
# traversal bomb and other non-project directories
_SKIP_DIRS = frozenset({
    "node_modules", ".git", "__pycache__", "venv", ".venv", ".tox",
    "vendor", "target", "build", "dist", ".cache", ".eggs",
})


def _has_python_deps(directory: str) -> bool:
    """Check if directory contains Python dependency declarations.

    Checks for lock files / requirements.txt first.  If only pyproject.toml
    exists, verifies it actually declares dependencies (S7 — avoid false
    positives from build-only pyproject.toml files).

    Pipfile.lock is intentionally excluded (S8 — no parser exists).
    """
    for marker in _PYTHON_MARKERS:
        if os.path.isfile(os.path.join(directory, marker)):
            return True
    # PEP 621 / poetry / pdm pyproject.toml with actual deps (S2)
    pyproject = os.path.join(directory, "pyproject.toml")
    if os.path.isfile(pyproject):
        try:
            with open(pyproject, encoding="utf-8", errors="replace") as f:
                data = tomllib.loads(f.read())
            # PEP 621
            if data.get("project", {}).get("dependencies"):
                return True
            # Poetry
            if data.get("tool", {}).get("poetry", {}).get("dependencies"):
                return True
            # PDM
            if data.get("tool", {}).get("pdm", {}).get("dependencies"):
                return True
        except Exception:
            pass
    return False


def _marker_exists(directory: str, marker: str) -> bool:
    """Return whether a marker file or directory exists under directory."""
    path = os.path.join(directory, marker)
    if marker in _DIRECTORY_MARKERS:
        return os.path.isdir(path)
    return os.path.isfile(path)


def _has_lang_markers(directory: str, language: str) -> bool:
    """Check if directory has marker files for the given language."""
    if language == "python":
        return _has_python_deps(directory)
    if language == "declared":
        try:
            if any(name.endswith(".csproj") for name in os.listdir(directory)):
                return True
        except OSError:
            return False
    markers = _LANG_MARKERS.get(language, ())
    return any(_marker_exists(directory, marker) for marker in markers)


def _find_project_dirs(
    workspace_dir: str,
    language: str,
    max_depth: int | None = None,
) -> list[str]:
    """Find directories with dependency files through ``max_depth``.

    Returns list of absolute directory paths, root first (if applicable),
    then sorted subdirs.  By default scans root (depth 0) and immediate
    children (depth 1) for compatibility with existing callers.
    Skips directories in _SKIP_DIRS (B1: avoids node_modules traversal bomb).
    """
    if max_depth is None:
        max_depth = 1
    max_depth = max(0, max_depth)
    dirs: list[str] = []

    try:
        root_abs = os.path.abspath(workspace_dir)
        queue: deque[tuple[str, int]] = deque([(root_abs, 0)])
        while queue:
            current, depth = queue.popleft()
            if _has_lang_markers(current, language):
                dirs.append(current)
            if depth >= max_depth:
                continue
            try:
                entries = sorted(os.listdir(current))
            except OSError:
                continue
            for entry in entries:
                if entry.startswith(".") or entry in _SKIP_DIRS:
                    continue
                subdir = os.path.join(current, entry)
                if not os.path.islink(subdir) and os.path.isdir(subdir):
                    queue.append((subdir, depth + 1))
    except OSError:
        pass

    return dirs


def find_dependency_project_dirs(
    workspace_dir: str,
    max_depth: int = 1,
) -> list[str]:
    """Find directories containing any supported dependency project marker."""
    seen: set[str] = set()
    dirs: list[str] = []
    for language in _LANG_MARKERS:
        for project_dir in _find_project_dirs(
            workspace_dir,
            language,
            max_depth=max_depth,
        ):
            if project_dir not in seen:
                seen.add(project_dir)
                dirs.append(project_dir)
    return sorted(dirs, key=lambda p: (p != os.path.abspath(workspace_dir), p))


# Backward-compat wrappers (used in tests, keep public API stable)
def _has_python_project(workspace_dir: str) -> bool:
    return bool(_find_project_dirs(workspace_dir, "python"))


def _has_go_project(workspace_dir: str) -> bool:
    return bool(_find_project_dirs(workspace_dir, "go"))


def _has_node_project(workspace_dir: str) -> bool:
    return bool(_find_project_dirs(workspace_dir, "node"))


def _has_rust_project(workspace_dir: str) -> bool:
    return bool(_find_project_dirs(workspace_dir, "rust"))


# ---------------------------------------------------------------------------
# Maven dependency:tree parser
# ---------------------------------------------------------------------------

_MAVEN_TREE_LINE = re.compile(
    r"^(?:\[INFO\] )?([ |]*)[+\\]-\s+(\S+)"
)

_MAVEN_SKIP = re.compile(
    r"\(omitted for conflict|"
    r"omitted for duplicate|"
    r"This conflicts with"
)


def parse_maven_tree(tree_output: str) -> list[TreeEdge]:
    """Parse ``mvn dependency:tree`` output into TreeEdge list."""
    edges: list[TreeEdge] = []
    stack: list[tuple[int, str]] = []

    for line in tree_output.splitlines():
        if _MAVEN_SKIP.search(line):
            continue
        m = _MAVEN_TREE_LINE.match(line)
        if not m:
            continue

        indent_str, coordinate = m.groups()
        parts = coordinate.split(":")
        if len(parts) not in (5, 6) or not all(parts):
            continue
        group_id, artifact_id = parts[:2]
        version = parts[-2]

        purl = f"pkg:maven/{group_id}/{artifact_id}@{version}"
        indent_level = len(indent_str) // 3

        while stack and stack[-1][0] >= indent_level:
            stack.pop()

        parent_purl = stack[-1][1] if stack else None
        depth = indent_level

        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth,
                              relation_source="maven_tree", child_resolved_by="maven_tree",
                              child_version_source="resolved", child_metadata_confidence="high"))
        stack.append((indent_level, purl))

    logger.info("Maven tree parser: extracted %d edges", len(edges))
    return edges


# ---------------------------------------------------------------------------
# Gradle dependency tree parser
# ---------------------------------------------------------------------------

_GRADLE_TREE_LINE = re.compile(
    r"([\s|]*)"
    r"[+\\]---\s+"
    r"([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+)"
    r"(?::([^\s>]+))?"
    r"(?:\s+->\s+([^\s(]+))?"
)


def parse_gradle_tree(tree_output: str) -> list[TreeEdge]:
    """Parse ``gradlew dependencies`` tree output into TreeEdge list."""
    edges: list[TreeEdge] = []
    stack: list[tuple[int, str]] = []

    for line in tree_output.splitlines():
        if "project :" in line:
            continue
        m = _GRADLE_TREE_LINE.match(line)
        if not m:
            continue

        indent_str = m.group(1)
        group = m.group(2)
        artifact = m.group(3)
        version = m.group(5) or m.group(4) or ""

        if not version:
            continue
        if "(*)" in line:
            continue

        purl = f"pkg:maven/{group}/{artifact}@{version}"
        indent_level = len(indent_str) // 5

        while stack and stack[-1][0] >= indent_level:
            stack.pop()

        parent_purl = stack[-1][1] if stack else None
        depth = indent_level

        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))
        stack.append((indent_level, purl))

    logger.info("Gradle tree parser: extracted %d edges", len(edges))
    return edges


# ---------------------------------------------------------------------------
# Go dependency tree parser
# ---------------------------------------------------------------------------

_GO_MOD_REQUIRE_BLOCK = re.compile(r"require\s*\((.*?)\)", re.DOTALL)
_GO_MOD_REQUIRE_SINGLE = re.compile(r"^require\s+(\S+)\s+(\S+)", re.MULTILINE)
_GO_MOD_DIRECT_LINE = re.compile(r"^\s+(\S+)\s+(\S+)")
_GO_MOD_INDIRECT = re.compile(r"//\s*indirect")


def parse_gomod_direct(go_mod_content: str) -> set[str]:
    """Extract direct dependency module paths from go.mod require block.

    Handles both single-line and block require forms.
    Skips lines with // indirect.
    """
    direct: set[str] = set()

    # Block form: require ( ... )
    for block_match in _GO_MOD_REQUIRE_BLOCK.finditer(go_mod_content):
        for line in block_match.group(1).splitlines():
            m = _GO_MOD_DIRECT_LINE.match(line)
            if m and not _GO_MOD_INDIRECT.search(line):
                direct.add(m.group(1))

    # Single-line form: require github.com/foo/bar v1.2.3
    for m in _GO_MOD_REQUIRE_SINGLE.finditer(go_mod_content):
        if not _GO_MOD_INDIRECT.search(m.group(0)):
            direct.add(m.group(1))

    return direct


def parse_gosum(gosum_content: str) -> dict[str, str]:
    """Parse go.sum into {module_path: version} mapping.

    go.sum format: ``module_path version h1:hash`` or ``module_path version/go.mod h1:hash``
    Skip /go.mod lines. Deduplicate.
    """
    modules: dict[str, str] = {}
    for line in gosum_content.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        mod_path = parts[0]
        version = parts[1]
        # Skip /go.mod lines (version field ends with /go.mod)
        if version.endswith("/go.mod"):
            continue
        # Skip if version is a hash
        if version.startswith("h1:"):
            continue
        modules[mod_path] = version
    return modules


def _go_version_key(version: str) -> tuple:
    """Go semver precedence, including pseudo-versions and +incompatible."""
    core, _, pre = version.split("+", 1)[0].partition("-")
    numbers = core.lstrip("v").split(".")
    if not all(n.isdecimal() and len(n) <= 64 for n in numbers):
        return ()
    identifiers = tuple((0, len(x), x) if x.isdecimal() else (1, x)
                        for x in pre.split("."))
    return tuple(map(int, numbers)), not pre, identifiers


def parse_go_mod_graph(output: str, direct_modules: set[str]) -> list[TreeEdge]:
    """Select the highest required release per path within one Go module graph."""
    selected = {}
    requirements = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        parent, child = parts
        for item in parts:
            path, sep, version = item.rpartition("@")
            if not sep or not version.startswith("v"):
                continue
            key = _go_version_key(version)
            if key and (path not in selected or key > selected[path][0]):
                selected[path] = (key, item)
        requirements.append((parent, child))

    key_to_purl = {item: make_purl("golang", path, item.rsplit("@", 1)[1])
                   for path, (_, item) in selected.items()}
    adj: dict[str, list[tuple[str, str]]] = {}
    for parent, child in requirements:
        path = child.rpartition("@")[0]
        if parent not in key_to_purl or path not in selected:
            continue
        target = selected[path][1]
        adj.setdefault(parent, []).append((target, key_to_purl[target]))

    edges: list[TreeEdge] = []
    # BFS from each direct dep
    for mod_path in sorted(direct_modules):
        # Find matching key (direct deps in go.mod don't have @version)
        matching_keys = [k for k in key_to_purl if k.startswith(mod_path + "@")]
        for start_key in matching_keys:
            visited: set[str] = set()
            queue: deque[tuple[str, str | None, int]] = deque()
            queue.append((start_key, None, 0))

            while queue:
                key, parent_purl, depth = queue.popleft()
                if key in visited:
                    continue
                visited.add(key)

                purl = key_to_purl[key]
                edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))

                for child_key, child_purl in adj.get(key, []):
                    if child_key not in visited:
                        queue.append((child_key, purl, depth + 1))

    logger.info("Go mod graph parser: extracted %d edges", len(edges))
    return edges


def _extract_go_tree(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
    package_credentials: PackageCredentialContext | None = None,
) -> list[TreeEdge]:
    """Go dependency tree extraction.

    Strategy:
    1b. go mod graph (if ``go`` binary available) → full tree with edges
    1a. go.sum parsing (fallback) → direct/transitive flat classification
    """
    go_mod_path = os.path.join(workspace_dir, "go.mod")
    if not os.path.isfile(go_mod_path):
        return []

    try:
        with open(go_mod_path, encoding="utf-8", errors="replace") as f:
            go_mod_content = f.read()
    except OSError:
        return []

    direct_modules = parse_gomod_direct(go_mod_content)
    if not direct_modules:
        return []

    # Strategy 1b: go mod graph (full tree)
    if shutil.which("go"):
        if _append_deadline_timeout(
            diagnostics,
            language="go",
            ecosystem="golang",
            project_dir=workspace_dir,
            strategy="go mod graph",
            deadline=deadline,
        ):
            return []
        env = None
        try:
            env = os.environ.copy()
            if not _setting_bool("dependency_graph_online_resolve", True):
                env["GOPROXY"] = "off"
                env["GOSUMDB"] = "off"
            if package_credentials is None:
                package_credentials = _resolve_package_credentials_safe(
                    workspace_dir
                )
            env = build_package_manager_env(
                package_credentials,
                "golang",
                base_env=env,
            )
            result = subprocess.run(
                ["go", "mod", "graph"],
                cwd=workspace_dir,
                capture_output=True, text=True,
                timeout=_deadline_remaining(
                    deadline,
                    _command_timeout("go_dependency_timeout", 120),
                ),
                env=env,
            )
            if result.returncode == 0 and result.stdout:
                edges = parse_go_mod_graph(result.stdout, direct_modules)
                if edges:
                    return edges
            elif result.returncode != 0:
                _append_diag(
                    diagnostics,
                    language="go",
                    ecosystem="golang",
                    project_dir=workspace_dir,
                    strategy="go mod graph",
                    success=False,
                    error=f"go mod graph exited {result.returncode}",
                    stderr_tail=_stderr_tail(result.stderr),
                    partial_reason="command_failed",
                )
        except subprocess.TimeoutExpired:
            _append_diag(
                diagnostics,
                language="go",
                ecosystem="golang",
                project_dir=workspace_dir,
                strategy="go mod graph",
                success=False,
                timed_out=True,
                partial_reason="timeout",
            )
            logger.warning("go mod graph timed out")
        except Exception as e:
            _append_diag(
                diagnostics,
                language="go",
                ecosystem="golang",
                project_dir=workspace_dir,
                strategy="go mod graph",
                success=False,
                error=str(e),
                partial_reason="command_failed",
            )
            logger.warning("go mod graph failed: %s", e)
        finally:
            cleanup_package_manager_env(env)

    # Strategy 1a: go.sum fallback (flat classification)
    go_sum_path = os.path.join(workspace_dir, "go.sum")
    if not os.path.isfile(go_sum_path):
        return []

    try:
        with open(go_sum_path, encoding="utf-8", errors="replace") as f:
            gosum_content = f.read()
    except OSError:
        return []

    all_modules = parse_gosum(gosum_content)
    edges: list[TreeEdge] = []

    for mod_path, version in all_modules.items():
        purl = make_purl("golang", mod_path, version)
        if mod_path in direct_modules:
            edges.append(TreeEdge(parent_purl=None, child_purl=purl, depth=0))
        else:
            edges.append(TreeEdge(parent_purl=None, child_purl=purl, depth=1))

    logger.info("Go go.sum fallback: %d edges (%d direct)",
                len(edges), len(direct_modules))
    return edges


def _extract_go_tree_multi(workspace_dir: str) -> list[TreeEdge]:
    """Go dependency tree — supports subdirectories with separate go.mod (S4)."""
    all_edges: list[TreeEdge] = []
    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    for project_dir in _find_project_dirs(
        workspace_dir, "go", max_depth=max_depth,
    ):
        all_edges.extend(_extract_go_tree(project_dir))
    return _dedup_edges(all_edges)


# ---------------------------------------------------------------------------
# Python dependency tree parser
# ---------------------------------------------------------------------------

def _extract_dep_names(deps) -> set[str]:
    """Extract dependency names from a poetry/pdm/uv [package.dependencies].

    Handles three formats:
    - poetry dict: ``{"werkzeug": ">=2.3", "click": {"version": ">=8.0", "optional": true}}``
    - pdm list:    ``["anyio>=2.0", "idna>=2.8"]``
    - uv list:     ``[{"name": "soupsieve"}, {"name": "typing-extensions", "marker": "..."}]``

    Skips ``python`` key (version constraint, not a real dep).
    Skips optional deps.
    """
    names: set[str] = set()
    if isinstance(deps, dict):
        for name, spec in deps.items():
            if name == "python":
                continue
            if isinstance(spec, dict):
                if spec.get("optional", False):
                    continue
            names.add(name)
    elif isinstance(deps, list):
        for item in deps:
            if isinstance(item, str):
                # pdm format: "anyio>=2.0; python_version < '3.11'"
                name = re.split(r"[>=<!;\s\[]", item, maxsplit=1)[0].strip()
                if name and name != "python":
                    names.add(name)
            elif isinstance(item, dict):
                # uv format: {"name": "soupsieve", "marker": "..."}
                name = item.get("name", "")
                if name and name != "python":
                    names.add(name)
    return names


def _parse_lock_toml(lock_data: dict, direct_names: set[str]) -> list[TreeEdge]:
    """Parse a poetry.lock / pdm.lock / uv.lock TOML dict into TreeEdge list.

    Builds an adjacency map from ``[package.dependencies]`` sections,
    then BFS from each direct dep with cycle detection.
    """
    packages = lock_data.get("package", [])
    if not packages:
        return []

    # Build name@version → info + adjacency
    pkg_map: dict[str, dict] = {}
    adj: dict[str, list[str]] = {}  # key -> list of dep keys

    for pkg in packages:
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        if not name or not version:
            continue
        key = f"{normalize_pypi_name(name)}@{version}"
        pkg_map[key] = pkg

        dep_names = _extract_dep_names(pkg.get("dependencies", {}))
        dep_keys: list[str] = []
        for dep_name in dep_names:
            norm = normalize_pypi_name(dep_name)
            # Find matching version in pkg_map
            matches = [k for k in pkg_map if k.startswith(norm + "@")]
            if matches:
                dep_keys.append(matches[-1])  # latest version
            else:
                # May not be resolved yet (forward reference), store name for later
                dep_keys.append(norm)
        adj[key] = dep_keys

    # Second pass: resolve name-only deps now that all packages are indexed
    for key, dep_keys in adj.items():
        resolved: list[str] = []
        for dk in dep_keys:
            if "@" in dk:
                resolved.append(dk)
            else:
                # Find by normalized name
                matches = [k for k in pkg_map if k.startswith(dk + "@")]
                if matches:
                    resolved.append(matches[-1])
        adj[key] = resolved

    # Find direct dep keys
    direct_keys: set[str] = set()
    for dname in direct_names:
        norm = normalize_pypi_name(dname)
        matches = [k for k in pkg_map if k.startswith(norm + "@")]
        if matches:
            direct_keys.add(matches[-1])

    # BFS
    edges: list[TreeEdge] = []
    visited: set[str] = set()
    queue: deque[tuple[str, str | None, int]] = deque()

    for dk in direct_keys:
        queue.append((dk, None, 0))

    while queue:
        key, parent_purl, depth = queue.popleft()
        if key in visited:
            continue
        visited.add(key)

        pkg = pkg_map.get(key, {})
        purl = make_purl("pypi", pkg.get("name", ""), pkg.get("version", ""))
        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))

        for dep_key in adj.get(key, []):
            if dep_key not in visited:
                queue.append((dep_key, purl, depth + 1))

    return edges


def parse_poetry_lock(lock_content: str, direct_names: set[str]) -> list[TreeEdge]:
    """Parse poetry.lock TOML into TreeEdge list."""
    try:
        data = tomllib.loads(lock_content)
    except Exception as e:
        logger.warning("Failed to parse poetry.lock: %s", e)
        return []
    return _parse_lock_toml(data, direct_names)


def parse_pdm_lock(lock_content: str, direct_names: set[str]) -> list[TreeEdge]:
    """Parse pdm.lock TOML into TreeEdge list."""
    try:
        data = tomllib.loads(lock_content)
    except Exception as e:
        logger.warning("Failed to parse pdm.lock: %s", e)
        return []
    return _parse_lock_toml(data, direct_names)


def parse_uv_lock(lock_content: str, direct_names: set[str]) -> list[TreeEdge]:
    """Parse uv.lock TOML into TreeEdge list."""
    try:
        data = tomllib.loads(lock_content)
    except Exception as e:
        logger.warning("Failed to parse uv.lock: %s", e)
        return []
    return _parse_lock_toml(data, direct_names)


def parse_pyproject_direct_deps(pyproject_content: str) -> set[str]:
    """Extract direct dependency names from pyproject.toml.

    Supports [tool.poetry.dependencies], [tool.pdm.dependencies],
    and PEP 621 [project.dependencies].
    """
    try:
        data = tomllib.loads(pyproject_content)
    except Exception:
        return set()

    names: set[str] = set()

    # [tool.poetry.dependencies]
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    names.update(_extract_dep_names(poetry_deps))

    # [tool.pdm.dependencies]
    pdm_deps = data.get("tool", {}).get("pdm", {}).get("dependencies", {})
    names.update(_extract_dep_names(pdm_deps))

    # [project.dependencies] (PEP 621) — list of "name>=1.0" strings
    pep621_deps = data.get("project", {}).get("dependencies", [])
    for dep_str in pep621_deps:
        # Extract name from "name>=1.0" or "name[extra]>=1.0"
        m = re.match(r"^([a-zA-Z0-9][-a-zA-Z0-9_.]*)", dep_str)
        if m:
            names.add(m.group(1))

    return names


def _clean_requirements(content: str) -> str:
    """Remove -e, --hash, --index-url, --extra-index-url, comments, blank lines."""
    lines: list[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("-e ") or stripped.startswith("--hash"):
            continue
        if stripped.startswith("--index-url") or stripped.startswith("--extra-index-url"):
            continue
        if "--hash" in stripped:
            stripped = stripped.split("--hash")[0].strip()
        if stripped:
            lines.append(stripped)
    return "\n".join(lines)


def _pyproject_to_requirements(project_dir: str) -> str | None:
    """Extract requirements text from pyproject.toml for pipdeptree fallback.

    Supports PEP 621 [project].dependencies and [tool.poetry.dependencies].
    Returns requirements text (one dep per line) or None if no deps found.
    """
    pyproject_path = os.path.join(project_dir, "pyproject.toml")
    if not os.path.isfile(pyproject_path):
        return None

    try:
        with open(pyproject_path, encoding="utf-8", errors="replace") as f:
            data = tomllib.loads(f.read())
    except Exception:
        return None

    lines: list[str] = []

    # PEP 621: [project].dependencies — list of "name>=ver" strings
    pep621_deps = data.get("project", {}).get("dependencies", [])
    for dep_str in pep621_deps:
        dep_str = dep_str.strip()
        if dep_str:
            lines.append(dep_str)

    # Poetry: [tool.poetry.dependencies] — dict
    if not lines:
        poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        for name, spec in poetry_deps.items():
            if name.lower() == "python":
                continue
            if isinstance(spec, dict):
                if spec.get("optional"):
                    continue
                ver = spec.get("version", "")
            else:
                ver = str(spec)
            # W3: rough conversion of poetry spec to pip-compatible.
            # ^3.0 -> >=3.0 (actually means >=3.0,<4.0 in poetry).
            # Acceptable: pipdeptree just needs packages installed, not exact versions.
            if ver.startswith(("^", "~")):
                ver = ">=" + ver.lstrip("^~")
            if not ver:
                lines.append(name)
            elif ver[0] in ">=<!":
                lines.append(f"{name}{ver}")
            else:
                lines.append(f"{name}>={ver}")

    if not lines:
        return None

    return "\n".join(lines)


def _parse_pipdeptree_json(
    data: list[dict],
    parent_purl: str | None = None,
    depth: int = 0,
) -> list[TreeEdge]:
    """Recursively parse pipdeptree --json-tree output.

    Supports two formats:
    - Legacy (<2.x): {"package": {"key": ..., "installed_version": ...}, "dependencies": [...]}
    - Modern (>=2.x): {"key": ..., "package_name": ..., "installed_version": ...,
      "dependencies": [...]}
    """
    edges: list[TreeEdge] = []
    for entry in data:
        if "package" in entry:
            pkg = entry["package"]
            name = pkg["key"]
            version = pkg["installed_version"]
        else:
            name = entry["key"]
            version = entry["installed_version"]
        purl = make_purl("pypi", name, version)
        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))
        edges.extend(
            _parse_pipdeptree_json(entry.get("dependencies", []), purl, depth + 1)
        )
    return edges


_PYPI_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:(===|==|>=|<=|~=|>|<|!=)\s*([^\s;#]+))?"
)


def _pep503_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _parse_direct_req_specs(cleaned: str) -> list[tuple[str, str]]:
    """Return [(pep503_name, exact_version_or_empty)] declared in requirements text."""
    specs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw_line in cleaned.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+", "file:")):
            continue
        m = _PYPI_REQ_LINE_RE.match(line)
        if not m:
            continue
        norm = _pep503_name(m.group(1))
        op = m.group(2) or ""
        ver = (m.group(3) or "").split(",", 1)[0].strip() if op in ("==", "===") else ""
        if norm not in seen:
            seen.add(norm)
            specs.append((norm, ver))
    return specs


def _edges_from_pip_report(report_data: dict, direct_names: set[str]) -> list[TreeEdge]:
    """Convert `pip install --dry-run --report` JSON into TreeEdge list."""
    installs = report_data.get("install")
    if not isinstance(installs, list) or not installs:
        return []
    by_name: dict[str, tuple[str, list[str]]] = {}
    for entry in installs:
        if not isinstance(entry, dict):
            continue
        meta = entry.get("metadata")
        if not isinstance(meta, dict):
            continue
        raw_name = str(meta.get("name") or "").strip()
        version = str(meta.get("version") or "").strip()
        if not raw_name or not version:
            continue
        norm = _pep503_name(raw_name)
        purl = make_purl("pypi", norm, version)
        reqs: list[str] = []
        for req_str in meta.get("requires_dist") or []:
            if not isinstance(req_str, str):
                continue
            # Skip optional extras unless core
            if "extra ==" in req_str or "extra==" in req_str:
                continue
            rm = _PYPI_REQ_LINE_RE.match(req_str.split(";", 1)[0].strip())
            if rm:
                reqs.append(_pep503_name(rm.group(1)))
        by_name[norm] = (purl, reqs)

    if not by_name:
        return []

    roots = [n for n in direct_names if n in by_name]
    if not roots:
        roots = list(by_name.keys())

    edges: list[TreeEdge] = []
    visited: set[tuple[str | None, str]] = set()
    queue: deque[tuple[str | None, str, int]] = deque((None, name, 0) for name in roots)
    while queue:
        parent_purl, name, depth = queue.popleft()
        if name not in by_name or depth > 12:
            continue
        child_purl, deps = by_name[name]
        key = (parent_purl, child_purl)
        if key in visited:
            continue
        visited.add(key)
        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=child_purl, depth=depth))
        for dep in deps:
            if dep in by_name and dep != name:
                queue.append((child_purl, dep, depth + 1))

    # Attach any resolved packages not reached via BFS as depth-1 orphans under root
    reached = {e.child_purl for e in edges}
    for norm, (purl, _deps) in by_name.items():
        if purl not in reached:
            edges.append(TreeEdge(parent_purl=None, child_purl=purl, depth=0 if norm in direct_names else 1))
    return _dedup_edges(edges)


def _resolve_requirements_via_pip_report(
    cleaned_path: str,
    direct_names: set[str],
    pip_cache: str,
    pip_env: dict | None,
    timeout: int | float | None,
) -> list[TreeEdge]:
    """Fast dependency graph resolution using pip 22.2+ --dry-run --report (no wheel install)."""
    report_path = os.path.join(os.path.dirname(cleaned_path), "pip_report.json")
    try:
        res = subprocess.run(
            [
                sys.executable, "-m", "pip", "install",
                "--dry-run", "--ignore-installed", "--quiet",
                "--report", report_path,
                "--cache-dir", pip_cache,
                "-r", cleaned_path,
            ],
            capture_output=True, text=True, timeout=timeout, env=pip_env,
        )
        if res.returncode != 0 or not os.path.isfile(report_path):
            return []
        with open(report_path, encoding="utf-8", errors="replace") as f:
            report_data = json.load(f)
        return _edges_from_pip_report(report_data, direct_names)
    except Exception:
        return []


def _fetch_pypi_requires_dist(name: str, version: str, cache_dir: str) -> list[str]:
    """Best-effort cached lookup of requires_dist from PyPI JSON API (no code execution)."""
    import urllib.request
    safe_key = re.sub(r"[^a-zA-Z0-9._-]", "_", f"{name}-{version or 'latest'}")
    os.makedirs(cache_dir, exist_ok=True)
    cache_file = os.path.join(cache_dir, f"{safe_key}.json")
    data = None
    if os.path.isfile(cache_file):
        try:
            with open(cache_file, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = None
    if data is None:
        url = f"https://pypi.org/pypi/{name}/{version}/json" if version else f"https://pypi.org/pypi/{name}/json"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "LianSec-SCA/1.0"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                if resp.status == 200:
                    raw = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
                    info = raw.get("info") if isinstance(raw, dict) else {}
                    data = {
                        "version": str(info.get("version") or version or ""),
                        "requires_dist": info.get("requires_dist") or [],
                    }
                    with open(cache_file, "w", encoding="utf-8") as f:
                        json.dump(data, f)
        except Exception:
            return []
    reqs: list[str] = []
    for req_str in (data or {}).get("requires_dist") or []:
        if not isinstance(req_str, str) or "extra ==" in req_str or "extra==" in req_str:
            continue
        rm = _PYPI_REQ_LINE_RE.match(req_str.split(";", 1)[0].strip())
        if rm:
            reqs.append(_pep503_name(rm.group(1)))
    return reqs


def _parse_requirements_static_edges(cleaned: str, online: bool = True, pip_cache: str = "/app/data/.pip-cache") -> list[TreeEdge]:
    """Static fallback for legacy requirements.txt that cannot build on Python 3.12."""
    specs = _parse_direct_req_specs(cleaned)
    if not specs:
        return []
    purl_by_name: dict[str, str] = {}
    edges: list[TreeEdge] = []
    for name, ver in specs:
        purl = make_purl("pypi", name, ver) if ver else f"pkg:pypi/{name}"
        purl_by_name[name] = purl
        edges.append(TreeEdge(parent_purl=None, child_purl=purl, depth=0))

    # When online, use cached PyPI JSON metadata to connect declared deps into parent->child edges
    # without compiling legacy C extensions.
    if online and len(specs) <= 80:
        meta_cache = os.path.join(pip_cache, "pypi-meta")
        in_edges: dict[str, list[str]] = {}
        for name, ver in specs[:40]:
            reqs = _fetch_pypi_requires_dist(name, ver, meta_cache)
            for dep in reqs:
                if dep in purl_by_name and dep != name:
                    in_edges.setdefault(dep, []).append(name)
        if in_edges:
            rebuilt: list[TreeEdge] = []
            for name, _ver in specs:
                purl = purl_by_name[name]
                parents = in_edges.get(name) or []
                if not parents:
                    rebuilt.append(TreeEdge(parent_purl=None, child_purl=purl, depth=0))
                else:
                    for p in parents:
                        rebuilt.append(TreeEdge(parent_purl=purl_by_name[p], child_purl=purl, depth=1))
            return _dedup_edges(rebuilt)
    return _dedup_edges(edges)


def run_pipdeptree(
    workspace_dir: str,
    requirements_path: str,
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
    package_credentials: PackageCredentialContext | None = None,
) -> list[TreeEdge]:
    """Run pipdeptree in a temporary venv.

    Creates a temp venv, installs requirements, runs pipdeptree,
    and cleans up.  Returns empty list on any failure.
    """
    # Pre-filter requirements
    try:
        with open(requirements_path, encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError:
        return []

    cleaned = _clean_requirements(content)
    if not cleaned.strip():
        return []

    direct_specs = _parse_direct_req_specs(cleaned)
    direct_names = {n for n, _ in direct_specs}
    online_resolve = _setting_bool("dependency_graph_online_resolve", True)
    if not online_resolve:
        _append_diag(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=workspace_dir,
            strategy="pipdeptree install",
            success=False,
            partial_reason="skipped_offline",
        )
        return _parse_requirements_static_edges(cleaned, online=False)

    if _append_deadline_timeout(
        diagnostics,
        language="python",
        ecosystem="pypi",
        project_dir=workspace_dir,
        strategy="pipdeptree",
        deadline=deadline,
    ):
        return _parse_requirements_static_edges(cleaned, online=False)

    venv_dir = tempfile.mkdtemp(prefix=".sca-venv-")
    pip_env = None
    pip_cache = "/app/data/.pip-cache"
    try:
        if package_credentials is None:
            package_credentials = _resolve_package_credentials_safe(
                workspace_dir
            )
        pip_env = build_package_manager_env(
            package_credentials,
            "pypi",
            base_env=os.environ.copy(),
        )
        # Write cleaned requirements to temp file
        cleaned_path = os.path.join(venv_dir, "requirements_cleaned.txt")
        with open(cleaned_path, "w") as f:
            f.write(cleaned)

        # Tier 1 (fast, no wheel/sdist compilation): pip --dry-run --report
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        report_edges = _resolve_requirements_via_pip_report(
            cleaned_path, direct_names, pip_cache, pip_env, min(timeout or 90, 90),
        )
        if report_edges:
            logger.info("Python pip --dry-run --report (%s): %d edges", workspace_dir, len(report_edges))
            return report_edges

        # Tier 2: venv with --system-site-packages (inherits setuptools/wheel/pipdeptree)
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        subprocess.run(
            [sys.executable, "-m", "venv", "--system-site-packages", venv_dir],
            capture_output=True, text=True, timeout=timeout,
        )

        # Locate pip AFTER venv creation (not before)
        pip_path = os.path.join(venv_dir, "bin", "pip")
        if not os.path.isfile(pip_path):
            pip_path = os.path.join(venv_dir, "Scripts", "pip.exe")
        if not os.path.isfile(pip_path):
            logger.warning("pipdeptree: venv creation failed (no pip at %s)", venv_dir)
            return _parse_requirements_static_edges(cleaned, online=online_resolve, pip_cache=pip_cache)

        # Install requirements. Use persistent pip cache on /app/data volume.
        if _append_deadline_timeout(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=workspace_dir,
            strategy="pip install requirements",
            deadline=deadline,
        ):
            return _parse_requirements_static_edges(cleaned, online=False)
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        install_result = subprocess.run(
            [pip_path, "install", "-r", cleaned_path, "--cache-dir", pip_cache],
            capture_output=True, text=True, timeout=timeout, env=pip_env,
        )
        if install_result.returncode != 0:
            _append_command_failed_diag(
                diagnostics,
                project_dir=workspace_dir,
                strategy="pip install requirements",
                returncode=install_result.returncode,
                stderr=install_result.stderr,
            )
            logger.warning(
                "pipdeptree: requirements install failed, falling back to static/PyPI metadata: %s",
                (install_result.stderr or "")[:500],
            )
            return _parse_requirements_static_edges(cleaned, online=online_resolve, pip_cache=pip_cache)

        # Install pipdeptree
        if _append_deadline_timeout(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=workspace_dir,
            strategy="pipdeptree install",
            deadline=deadline,
        ):
            return []
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        pipdeptree_install = subprocess.run(
            [pip_path, "install", "pipdeptree", "--cache-dir", pip_cache],
            capture_output=True, text=True, timeout=timeout, env=pip_env,
        )
        if pipdeptree_install.returncode != 0:
            _append_command_failed_diag(
                diagnostics,
                project_dir=workspace_dir,
                strategy="pipdeptree install",
                returncode=pipdeptree_install.returncode,
                stderr=pipdeptree_install.stderr,
            )
            logger.warning(
                "pipdeptree: pipdeptree install failed: %s",
                (pipdeptree_install.stderr or "")[:500],
            )
            return []

        # Run pipdeptree
        pipdeptree_path = os.path.join(venv_dir, "bin", "pipdeptree")
        if not os.path.isfile(pipdeptree_path):
            pipdeptree_path = os.path.join(venv_dir, "Scripts", "pipdeptree.exe")

        if _append_deadline_timeout(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=workspace_dir,
            strategy="pipdeptree",
            deadline=deadline,
        ):
            return []
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        result = subprocess.run(
            [pipdeptree_path, "--json-tree"],
            capture_output=True, text=True, timeout=timeout, env=pip_env,
        )

        if result.returncode != 0:
            _append_command_failed_diag(
                diagnostics,
                project_dir=workspace_dir,
                strategy="pipdeptree",
                returncode=result.returncode,
                stderr=result.stderr,
            )
            logger.warning(
                "pipdeptree: final command failed: %s",
                (result.stderr or "")[:500],
            )
            return []
        if not result.stdout or not result.stdout.strip():
            _append_empty_output_diag(
                diagnostics,
                project_dir=workspace_dir,
                strategy="pipdeptree",
            )
            logger.warning("pipdeptree: final command produced empty output")
            return []

        data = json.loads(result.stdout)
        return _parse_pipdeptree_json(data)

    except subprocess.TimeoutExpired:
        _append_diag(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=workspace_dir,
            strategy="pipdeptree",
            success=False,
            timed_out=True,
            partial_reason="timeout",
        )
        logger.warning("pipdeptree timed out")
    except (json.JSONDecodeError, Exception) as e:
        _append_diag(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=workspace_dir,
            strategy="pipdeptree",
            success=False,
            error=str(e),
            partial_reason="command_failed",
        )
        logger.warning("pipdeptree failed: %s", e)
    finally:
        cleanup_package_manager_env(pip_env)
        shutil.rmtree(venv_dir, ignore_errors=True)

    return []


def run_pipdeptree_from_text(
    requirements_text: str,
    project_dir: str | None = None,
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
    package_credentials: PackageCredentialContext | None = None,
) -> list[TreeEdge]:
    """Run pipdeptree with inline requirements text (no file needed).

    W2: shares ~30 lines of venv logic with run_pipdeptree — acceptable
    duplication for now; extract _run_in_temp_venv helper if a third
    caller appears.
    """
    if not _setting_bool("dependency_graph_online_resolve", True):
        _append_diag(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=project_dir or "",
            strategy="pipdeptree install",
            success=False,
            partial_reason="skipped_offline",
        )
        return []

    if _append_deadline_timeout(
        diagnostics,
        language="python",
        ecosystem="pypi",
        project_dir=project_dir or "",
        strategy="pipdeptree",
        deadline=deadline,
    ):
        return []

    venv_dir = tempfile.mkdtemp(prefix=".sca-venv-")
    pip_env = None
    try:
        pip_env = os.environ.copy()
        if project_dir:
            if package_credentials is None:
                package_credentials = _resolve_package_credentials_safe(
                    project_dir
                )
            pip_env = build_package_manager_env(
                package_credentials,
                "pypi",
                base_env=pip_env,
            )
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        # Create venv using sys.executable (S6 — reliable path in Docker)
        subprocess.run(
            [sys.executable, "-m", "venv", "--system-site-packages", venv_dir],
            capture_output=True, text=True, timeout=timeout,
        )
        pip_path = os.path.join(venv_dir, "bin", "pip")
        if not os.path.isfile(pip_path):
            pip_path = os.path.join(venv_dir, "Scripts", "pip.exe")
        if not os.path.isfile(pip_path):
            logger.warning("pipdeptree: venv creation failed (no pip)")
            return []

        # Write requirements to temp file
        req_path = os.path.join(venv_dir, "requirements_gen.txt")
        with open(req_path, "w") as f:
            f.write(requirements_text)

        # Install requirements
        pip_cache = "/app/data/.pip-cache"
        if _append_deadline_timeout(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=project_dir or "",
            strategy="pip install pyproject",
            deadline=deadline,
        ):
            return []
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        result = subprocess.run(
            [pip_path, "install", "-r", req_path, "--cache-dir", pip_cache],
            capture_output=True, text=True, timeout=timeout, env=pip_env,
        )
        if result.returncode != 0:
            _append_command_failed_diag(
                diagnostics,
                project_dir=project_dir or "",
                strategy="pip install pyproject",
                returncode=result.returncode,
                stderr=result.stderr,
            )
            logger.warning(
                "pipdeptree: pip install failed: %s",
                (result.stderr or "")[:500],
            )
            return []

        # Install and run pipdeptree
        if _append_deadline_timeout(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=project_dir or "",
            strategy="pipdeptree install",
            deadline=deadline,
        ):
            return []
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        pipdeptree_install = subprocess.run(
            [pip_path, "install", "pipdeptree", "--cache-dir", pip_cache],
            capture_output=True, text=True, timeout=timeout, env=pip_env,
        )
        if pipdeptree_install.returncode != 0:
            _append_command_failed_diag(
                diagnostics,
                project_dir=project_dir or "",
                strategy="pipdeptree install",
                returncode=pipdeptree_install.returncode,
                stderr=pipdeptree_install.stderr,
            )
            logger.warning(
                "pipdeptree: pipdeptree install failed: %s",
                (pipdeptree_install.stderr or "")[:500],
            )
            return []
        pipdeptree_bin = os.path.join(venv_dir, "bin", "pipdeptree")
        if _append_deadline_timeout(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=project_dir or "",
            strategy="pipdeptree",
            deadline=deadline,
        ):
            return []
        timeout = _deadline_remaining(
            deadline,
            _command_timeout("python_dependency_timeout", 300),
        )
        result = subprocess.run(
            [pipdeptree_bin, "--json-tree"],
            capture_output=True, text=True, timeout=timeout, env=pip_env,
        )
        if result.returncode != 0:
            _append_command_failed_diag(
                diagnostics,
                project_dir=project_dir or "",
                strategy="pipdeptree",
                returncode=result.returncode,
                stderr=result.stderr,
            )
            logger.warning(
                "pipdeptree: final command failed: %s",
                (result.stderr or "")[:500],
            )
            return []
        if not result.stdout or not result.stdout.strip():
            _append_empty_output_diag(
                diagnostics,
                project_dir=project_dir or "",
                strategy="pipdeptree",
            )
            logger.warning("pipdeptree: final command produced empty output")
            return []

        data = json.loads(result.stdout)
        edges = _parse_pipdeptree_json(data)
        logger.info("pipdeptree (from pyproject): %d edges", len(edges))
        return edges

    except subprocess.TimeoutExpired:
        _append_diag(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=project_dir or "",
            strategy="pipdeptree",
            success=False,
            timed_out=True,
            partial_reason="timeout",
        )
        logger.warning("pipdeptree timed out")
    except Exception as e:
        _append_diag(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=project_dir or "",
            strategy="pipdeptree",
            success=False,
            error=str(e),
            partial_reason="command_failed",
        )
        logger.warning("pipdeptree failed: %s", e)
    finally:
        cleanup_package_manager_env(pip_env)
        shutil.rmtree(venv_dir, ignore_errors=True)

    return []


def _dedup_edges(edges: list[TreeEdge]) -> list[TreeEdge]:
    """Deduplicate edges by (parent_purl, child_purl). B2 fix."""
    seen: set[tuple[str | None, str]] = set()
    result: list[TreeEdge] = []
    for e in edges:
        key = (e.parent_purl, e.child_purl)
        if key not in seen:
            seen.add(key)
            result.append(e)
    return result


def _extract_python_tree_multi(workspace_dir: str) -> list[TreeEdge]:
    """Python dependency tree extraction — supports subdirectories.

    For each detected Python project dir (root + depth-1 subdirs):
    1. Try lock files: poetry.lock -> pdm.lock -> uv.lock
    2. Try requirements.txt -> pipdeptree via temp venv
    3. Try pyproject.toml -> generate requirements -> pipdeptree (S2)

    Deduplicates edges from overlapping subdirs (B2).
    """
    all_edges: list[TreeEdge] = []
    max_depth = _setting_int("dependency_graph_project_dir_depth", 3)

    for project_dir in _find_project_dirs(
        workspace_dir, "python", max_depth=max_depth,
    )[:40]:
        edges = _extract_python_tree_single(project_dir)
        all_edges.extend(edges)

    return _dedup_edges(all_edges)


def _extract_python_tree_single(
    project_dir: str,
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
    package_credentials: PackageCredentialContext | None = None,
) -> list[TreeEdge]:
    """Extract Python dependency tree from a single directory."""
    # Try lock files first
    for lock_file, parser in [
        ("poetry.lock", parse_poetry_lock),
        ("pdm.lock", parse_pdm_lock),
        ("uv.lock", parse_uv_lock),
    ]:
        lock_path = os.path.join(project_dir, lock_file)
        if not os.path.isfile(lock_path):
            continue
        try:
            with open(lock_path, encoding="utf-8", errors="replace") as f:
                lock_content = f.read()
        except OSError:
            continue

        direct_names: set[str] = set()
        pyproject_path = os.path.join(project_dir, "pyproject.toml")
        if os.path.isfile(pyproject_path):
            try:
                with open(pyproject_path, encoding="utf-8", errors="replace") as f:
                    direct_names = parse_pyproject_direct_deps(f.read())
            except OSError:
                pass

        edges = parser(lock_content, direct_names)
        if edges:
            logger.info("Python %s (%s): %d edges", lock_file, project_dir, len(edges))
            return edges

    # Fallback: requirements.txt -> pipdeptree
    req_path = os.path.join(project_dir, "requirements.txt")
    if os.path.isfile(req_path):
        if package_credentials is None:
            package_credentials = _resolve_package_credentials_safe(
                project_dir
            )
        return run_pipdeptree(
            project_dir,
            req_path,
            diagnostics=diagnostics,
            deadline=deadline,
            package_credentials=package_credentials,
        )

    # Fallback: pyproject.toml -> generate requirements -> pipdeptree (S2)
    reqs_text = _pyproject_to_requirements(project_dir)
    if reqs_text:
        logger.info("Python pyproject.toml fallback (%s)", project_dir)
        if package_credentials is None:
            package_credentials = _resolve_package_credentials_safe(
                project_dir
            )
        return run_pipdeptree_from_text(
            reqs_text,
            project_dir=project_dir,
            diagnostics=diagnostics,
            deadline=deadline,
            package_credentials=package_credentials,
        )

    return []


# ---------------------------------------------------------------------------
# Node / TypeScript dependency tree parser
# ---------------------------------------------------------------------------

def parse_package_json_direct(content: str) -> set[str]:
    """Extract direct dependency names from package.json."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return set()
    if not isinstance(data, dict):
        return set()
    names: set[str] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        if isinstance(data.get(section), dict):
            names.update(data[section])
    return names


def parse_package_lock(lock_content: str, direct_names: set[str]) -> list[TreeEdge]:
    """Parse package-lock.json into TreeEdge list.

    Handles V1 (no ``packages`` key) and V2/V3 (has ``packages`` key).
    """
    try:
        data = json.loads(lock_content)
    except json.JSONDecodeError:
        return []

    if not isinstance(data, dict):
        return []
    if "packages" in data:
        return _parse_package_lock_v2(data, direct_names)
    elif "dependencies" in data:
        return _parse_package_lock_v1(data, direct_names)
    return []


def _parse_package_lock_v2(
    data: dict, direct_names: set[str],
) -> list[TreeEdge]:
    """Parse V2/V3 lockfile (has ``packages`` key)."""
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        return []

    # Resolve against installation paths, not a global package-name index.
    def resolve(directory, name):
        if not isinstance(name, str) or not re.fullmatch(r"(?:@[^/]+/)?[^/]+", name):
            return None
        while True:
            path = f"{directory}/node_modules/{name}" if directory else f"node_modules/{name}"
            if path in packages:
                info = packages[path]
                if not isinstance(info, dict):
                    return None
                if info.get("link"):
                    path = info.get("resolved")
                    info = packages.get(path) if isinstance(path, str) else None
                    if not isinstance(info, dict):
                        return None
                version = info.get("version")
                actual = info.get("name") or name
                if isinstance(actual, str) and isinstance(version, str) and version:
                    return path, make_purl("npm", actual, version)
                return None
            if not directory:
                return None
            directory = directory.rpartition("/")[0]
            if directory.rpartition("/")[2] == "node_modules":
                directory = directory.rpartition("/")[0]

    edges = []
    expanded = set()
    queue = deque([("", None, 0, direct_names)])
    while queue:
        directory, parent, depth, names = queue.popleft()
        for name in sorted(names):
            target = resolve(directory, name)
            if not target:
                continue
            path, child = target
            # Keep every incoming relationship. Expand each physical install once.
            edges.append(TreeEdge(parent_purl=parent, child_purl=child, depth=depth))
            if path in expanded:
                continue
            expanded.add(path)
            info = packages[path]
            required = set()
            for key in ("dependencies", "optionalDependencies", "peerDependencies"):
                group = info.get(key, info.get("requires") if key == "dependencies" else None)
                if isinstance(group, dict):
                    # Workspace dev dependencies override peers in npm's virtual tree.
                    dev = info.get("devDependencies")
                    if key == "peerDependencies" and isinstance(dev, dict) and not path.startswith("node_modules/"):
                        required.update(group.keys() - dev.keys())
                    else:
                        required.update(group)
            if required:
                queue.append((path, child, depth + 1, required))
    return _dedup_edges(edges)


def _parse_package_lock_v1(
    data: dict, direct_names: set[str], _parent_purl: str | None = None, _depth: int = 0,
) -> list[TreeEdge]:
    """Parse V1 lockfile (no ``packages`` key, recursive ``dependencies``)."""
    edges: list[TreeEdge] = []
    deps = data.get("dependencies", {})

    for name, info in deps.items():
        version = info.get("version", "")
        if not version:
            continue
        purl = make_purl("npm", name, version)
        edges.append(TreeEdge(parent_purl=_parent_purl, child_purl=purl, depth=_depth))

        # Recurse into nested dependencies
        if "dependencies" in info:
            edges.extend(
                _parse_package_lock_v1(info, set(), purl, _depth + 1)
            )

    return edges


def _parse_pnpm_name_version(key: str) -> tuple[str, str] | None:
    """Parse pnpm package key into (name, version).

    Supports two formats:
    - v5/v6: '/express/4.18.2' or '/@scope/name/4.18.2'
    - v9+:   'express@4.18.2' or '@scope/name@4.18.2'
    """
    if "@" in key and not key.startswith("/"):
        # v9 format: name@version or @scope/name@version
        # Find last @ that separates name from version
        if key.startswith("@"):
            # Scoped: @scope/name@version — find @ after the first /
            slash_idx = key.find("/")
            if slash_idx == -1:
                return None
            at_idx = key.find("@", slash_idx + 1)
        else:
            at_idx = key.find("@")
        if at_idx == -1:
            return None
        name = key[:at_idx]
        version = key[at_idx + 1:].split("(")[0]  # strip peer dep suffix
        return name, version
    elif key.startswith("/"):
        # v5: /name/version or /@scope/name/version
        # v6: /name@version or /@scope/name@version
        stripped = key.lstrip("/")
        if stripped.startswith("@"):
            # Scoped: find the scope boundary first
            scope_slash = stripped.find("/")
            if scope_slash == -1:
                return None
            rest = stripped[scope_slash + 1:]  # "name/version" or "name@version"
            # Check for v6 (@) vs v5 (/) separator
            at_idx = rest.find("@")
            slash_idx = rest.find("/")
            if at_idx != -1 and (slash_idx == -1 or at_idx < slash_idx):
                # v6: @scope/name@version
                name = stripped[:scope_slash + 1 + at_idx]
                version = rest[at_idx + 1:].split("(")[0]
                return name, version
            elif slash_idx != -1:
                # v5: @scope/name/version
                name = stripped[:scope_slash + 1 + slash_idx]
                version = rest[slash_idx + 1:].split("(")[0]
                return name, version
            return None
        else:
            # Non-scoped: name@version (v6) or name/version (v5)
            at_idx = stripped.find("@")
            slash_idx = stripped.find("/")
            if at_idx != -1 and (slash_idx == -1 or at_idx < slash_idx):
                name = stripped[:at_idx]
                version = stripped[at_idx + 1:].split("(")[0]
                return name, version
            elif slash_idx != -1:
                name = stripped[:slash_idx]
                version = stripped[slash_idx + 1:].split("(")[0]
                return name, version
            return None
    return None


def _pnpm_snapshot_edges(data: dict, direct_names: set[str], local: set[str]) -> list[TreeEdge]:
    """Resolve v9 aliases and peer-specific snapshots before projecting to PURLs."""
    snapshots = data.get("snapshots")
    importers = data.get("importers")
    if not isinstance(snapshots, dict):
        return []

    def targets(info, sections):
        if not isinstance(info, dict):
            return
        for section in sections:
            group = info.get(section)
            if not isinstance(group, dict):
                continue
            for name, ref in group.items():
                if isinstance(ref, dict):
                    ref = ref.get("version")
                if not isinstance(name, str) or not isinstance(ref, str):
                    continue
                if ref.startswith(("link:", "file:", "workspace:")):
                    local.add(name)
                    continue
                key = f"{name}@{ref}"
                if key in snapshots:
                    yield key
                elif ref in snapshots:  # npm alias
                    yield ref

    sections = ("dependencies", "optionalDependencies")
    roots = set()
    if isinstance(importers, dict) and importers:
        for importer in importers.values():
            roots.update(targets(importer, sections + ("devDependencies",)))
    else:
        # Without importer bindings, do not choose arbitrarily between versions.
        by_name = {}
        for key in snapshots:
            parsed = _parse_pnpm_name_version(key) if isinstance(key, str) else None
            if parsed and parsed[0] in direct_names:
                by_name.setdefault(parsed[0], []).append(key)
        roots.update(keys[0] for keys in by_name.values() if len(keys) == 1)
    queue = deque((key, None, 0) for key in sorted(roots))
    expanded = set()
    edges = []
    while queue:
        key, parent, depth = queue.popleft()
        parsed = _parse_pnpm_name_version(key)
        if not parsed or not all(parsed) or ":" in parsed[1]:
            continue
        child = make_purl("npm", *parsed)
        edges.append(TreeEdge(parent_purl=parent, child_purl=child, depth=depth))
        if key not in expanded:
            expanded.add(key)
            queue.extend((dep, child, depth + 1) for dep in targets(snapshots[key], sections))
    return _dedup_edges(edges)


def parse_pnpm_lock(yaml_content: str, direct_names: set[str], *, local: set[str] | None = None) -> list[TreeEdge]:
    """Parse pnpm-lock.yaml into TreeEdge list.

    Supports lockfile v5/v6 (packages with /name/version paths) and
    v9+ (packages with name@version keys, deps in snapshots).
    """
    try:
        import yaml
    except ImportError:
        return []
    try:
        # Newer pnpm may prefix the project lock with a package-manager lock.
        docs = [d for d in yaml.safe_load_all(yaml_content) if isinstance(d, dict)]
    except Exception:
        return []
    if not docs:
        return []
    modern = [d for d in docs if str(d.get("lockfileVersion", "")).split(".")[0] == "9"]
    if modern:
        local = set() if local is None else local
        return _dedup_edges([edge for d in modern for edge in _pnpm_snapshot_edges(d, direct_names, local)])

    data = docs[-1]
    pkg_info: dict[str, tuple[str, list[str]]] = {}
    # v5 format: deps in packages with /name/version paths
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        return []
    for pkg_path, info in packages.items():
        if not isinstance(pkg_path, str) or not isinstance(info, dict):
            continue
        parsed = _parse_pnpm_name_version(pkg_path)
        if not parsed:
            continue
        name, version_str = parsed
        dep_names = list((info.get("dependencies") or {}).keys())
        pkg_info[name] = (version_str, dep_names)
    # BFS from direct deps
    edges: list[TreeEdge] = []
    visited: set[str] = set()
    queue: deque[tuple[str, str | None, int]] = deque()

    for dname in direct_names:
        if dname in pkg_info:
            queue.append((dname, None, 0))

    while queue:
        name, parent_purl, depth = queue.popleft()
        if name in visited:
            continue
        visited.add(name)

        info = pkg_info.get(name)
        if not info:
            continue
        version_str, dep_names = info
        purl = make_purl("npm", name, version_str)
        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))

        for dep in dep_names:
            if dep not in visited:
                queue.append((dep, purl, depth + 1))

    return edges


def parse_yarn_lock(content: str, direct_names: set[str]) -> list[TreeEdge]:
    """Parse yarn.lock into TreeEdge list using line-by-line state machine."""
    # State machine: track current package
    entries: dict[str, tuple[str, list[str]]] = {}  # name → (version, [dep_names])
    current_names: list[str] = []  # package names in current entry
    current_version: str = ""
    current_deps: list[str] = []
    in_deps = False

    for line in content.splitlines():
        stripped = line.rstrip()

        if not stripped or stripped.startswith("#"):
            continue

        # New entry: "name@range": or "name@range, name2@range2":
        if not stripped.startswith(" ") and stripped.endswith(":"):
            # Save previous entry
            for cn in current_names:
                if current_version:
                    entries[cn] = (current_version, current_deps)

            # Parse new entry names
            key = stripped[:-1]  # strip trailing :
            current_names = []
            for part in key.split(","):
                part = part.strip().strip('"')
                # Extract name from "name@range" or "@scope/name@range"
                if "@" in part:
                    if part.startswith("@"):
                        # @scope/name@range
                        at2 = part.index("@", 1)
                        current_names.append(part[:at2])
                    else:
                        current_names.append(part.split("@")[0])
            current_version = ""
            current_deps = []
            in_deps = False
            continue

        # Inside entry
        if stripped.startswith("  "):
            if stripped.strip().startswith("version"):
                # version "4.18.2"
                m = re.match(r'\s*version\s+"([^"]+)"', stripped)
                if m:
                    current_version = m.group(1)
                in_deps = False
            elif stripped.strip() == "dependencies:":
                in_deps = True
            elif in_deps and stripped.strip():
                # dep name in dependencies block
                m = re.match(r'\s+(@?[\w./-]+)\s', stripped)
                if m:
                    current_deps.append(m.group(1))
            else:
                in_deps = False

    # Save last entry
    for cn in current_names:
        if current_version:
            entries[cn] = (current_version, current_deps)

    # BFS from direct deps
    edges: list[TreeEdge] = []
    visited: set[str] = set()
    queue: deque[tuple[str, str | None, int]] = deque()

    for dname in direct_names:
        if dname in entries:
            queue.append((dname, None, 0))

    while queue:
        name, parent_purl, depth = queue.popleft()
        if name in visited:
            continue
        visited.add(name)

        info = entries.get(name)
        if not info:
            continue
        version, dep_names = info
        purl = make_purl("npm", name, version)
        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))

        for dep in dep_names:
            if dep not in visited:
                queue.append((dep, purl, depth + 1))

    return edges


def parse_npm_ls_output(json_content: str) -> list[TreeEdge]:
    """Parse ``npm ls --all --json`` output into TreeEdge list."""
    try:
        data = json.loads(json_content)
    except json.JSONDecodeError:
        return []

    edges: list[TreeEdge] = []

    def _walk(deps: dict, parent_purl: str | None, depth: int) -> None:
        for name, info in deps.items():
            version = info.get("version", "")
            if not version:
                continue
            purl = make_purl("npm", name, version)
            edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))
            if "dependencies" in info:
                _walk(info["dependencies"], purl, depth + 1)

    _walk(data.get("dependencies", {}), None, 0)
    return edges


def _extract_node_tree(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
    package_credentials: PackageCredentialContext | None = None,
) -> list[TreeEdge]:
    """Node dependency tree extraction.

    Strategy chain:
    1a. package-lock.json → parse JSON
    1b. pnpm-lock.yaml → parse YAML
    1c. yarn.lock → parse text
    2. npm ls --all --json (if npm available)
    """
    pkg_json_path = os.path.join(workspace_dir, "package.json")
    if not os.path.isfile(pkg_json_path):
        return []

    try:
        with open(pkg_json_path, encoding="utf-8", errors="replace") as f:
            direct_names = parse_package_json_direct(f.read())
    except OSError:
        return []

    if not direct_names:
        return []

    # 1a: package-lock.json
    lock_path = os.path.join(workspace_dir, "package-lock.json")
    if os.path.isfile(lock_path):
        try:
            with open(lock_path, encoding="utf-8", errors="replace") as f:
                edges = parse_package_lock(f.read(), direct_names)
            if edges:
                logger.info("Node package-lock.json: %d edges", len(edges))
                return edges
        except OSError:
            pass

    # 1b: pnpm-lock.yaml
    pnpm_path = os.path.join(workspace_dir, "pnpm-lock.yaml")
    if os.path.isfile(pnpm_path):
        try:
            with open(pnpm_path, encoding="utf-8", errors="replace") as f:
                local: set[str] = set()
                edges = parse_pnpm_lock(f.read(), direct_names, local=local)
            if local:
                _append_diag(
                    diagnostics, language="node", ecosystem="npm", project_dir=workspace_dir,
                    strategy="pnpm-lock.yaml", success=True, component_count=len(local),
                    partial_reason="本地依赖未按公开包版本匹配",
                    details={"本地依赖数": len(local), "本地依赖": sorted(local)[:50]},
                )
            if edges:
                logger.info("Node pnpm-lock.yaml: %d edges", len(edges))
                return edges
        except OSError:
            pass

    # 1c: yarn.lock
    yarn_path = os.path.join(workspace_dir, "yarn.lock")
    if os.path.isfile(yarn_path):
        try:
            with open(yarn_path, encoding="utf-8", errors="replace") as f:
                edges = parse_yarn_lock(f.read(), direct_names)
            if edges:
                logger.info("Node yarn.lock: %d edges", len(edges))
                return edges
        except OSError:
            pass

    # 2: npm ls fallback
    if shutil.which("npm"):
        if _append_deadline_timeout(
            diagnostics,
            language="node",
            ecosystem="npm",
            project_dir=workspace_dir,
            strategy="npm ls",
            deadline=deadline,
        ):
            return []
        npm_env = None
        try:
            if package_credentials is None:
                package_credentials = _resolve_package_credentials_safe(
                    workspace_dir
                )
            npm_env = build_package_manager_env(
                package_credentials,
                "npm",
                base_env=os.environ.copy(),
            )
            result = subprocess.run(
                ["npm", "ls", "--all", "--json"],
                cwd=workspace_dir,
                capture_output=True, text=True,
                timeout=_deadline_remaining(
                    deadline,
                    _command_timeout("node_dependency_timeout", 300),
                ),
                env=npm_env,
            )
            if result.stdout:
                edges = parse_npm_ls_output(result.stdout)
                if edges:
                    logger.info("Node npm ls: %d edges", len(edges))
                    return edges
            if result.returncode != 0:
                _append_diag(
                    diagnostics,
                    language="node",
                    ecosystem="npm",
                    project_dir=workspace_dir,
                    strategy="npm ls",
                    success=False,
                    error=f"npm ls exited {result.returncode}",
                    stderr_tail=_stderr_tail(result.stderr),
                    partial_reason="command_failed",
                )
        except subprocess.TimeoutExpired:
            _append_diag(
                diagnostics,
                language="node",
                ecosystem="npm",
                project_dir=workspace_dir,
                strategy="npm ls",
                success=False,
                timed_out=True,
                partial_reason="timeout",
            )
            logger.warning("npm ls timed out")
        except Exception as e:
            _append_diag(
                diagnostics,
                language="node",
                ecosystem="npm",
                project_dir=workspace_dir,
                strategy="npm ls",
                success=False,
                error=str(e),
                partial_reason="command_failed",
            )
            logger.warning("npm ls failed: %s", e)
        finally:
            cleanup_package_manager_env(npm_env)

    return []


def _extract_node_tree_multi(workspace_dir: str) -> list[TreeEdge]:
    """Node dependency tree — supports subdirectories (S5)."""
    all_edges: list[TreeEdge] = []
    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    for project_dir in _find_project_dirs(workspace_dir, "node", max_depth=max_depth):
        all_edges.extend(_extract_node_tree(project_dir))
    return _dedup_edges(all_edges)


# ---------------------------------------------------------------------------
# Rust dependency tree parser
# ---------------------------------------------------------------------------

def parse_cargo_toml_direct(content: str, workspace_dir: str | None = None) -> set[str]:
    """Extract direct dependency names from Cargo.toml.

    Supports workspaces: reads [workspace.dependencies] from root Cargo.toml
    and aggregates [dependencies] from each workspace member's Cargo.toml.
    """
    try:
        data = tomllib.loads(content)
    except Exception:
        return set()
    names: set[str] = set()

    # Standard [dependencies], [build-dependencies], [dev-dependencies]
    for section in ("dependencies", "build-dependencies", "dev-dependencies"):
        for name in data.get(section, {}):
            names.add(name)

    # Workspace support: [workspace.dependencies] + member Cargo.tomls
    ws = data.get("workspace", {})
    ws_deps = ws.get("dependencies", {})
    if ws_deps:
        for name in ws_deps:
            names.add(name)

    members = ws.get("members", [])
    if members and workspace_dir:
        import glob as glob_mod
        for member in members:
            # Support glob patterns like "crates/*"
            pattern = os.path.join(workspace_dir, member, "Cargo.toml")
            for member_toml in glob_mod.glob(pattern):
                try:
                    with open(member_toml, encoding="utf-8", errors="replace") as f:
                        mdata = tomllib.loads(f.read())
                    for section in ("dependencies", "build-dependencies", "dev-dependencies"):
                        for name in mdata.get(section, {}):
                            names.add(name)
                except Exception:
                    continue

    return names


def parse_cargo_lock(lock_content: str, direct_names: set[str]) -> list[TreeEdge]:
    """Parse Cargo.lock into TreeEdge list.

    Supports workspace projects: workspace members (no ``source`` field) are
    treated as BFS roots — their external dependencies become direct deps.
    Handles both bare name deps and ``name@version`` deps.
    """
    try:
        data = tomllib.loads(lock_content)
    except Exception as e:
        logger.warning("Failed to parse Cargo.lock: %s", e)
        return []

    packages = data.get("package", [])
    if not packages:
        return []

    # Separate workspace members from external packages
    workspace_members: list[dict] = []
    external_pkgs: list[dict] = []
    for pkg in packages:
        if not pkg.get("name") or not pkg.get("version"):
            continue
        if pkg.get("source"):
            external_pkgs.append(pkg)
        else:
            workspace_members.append(pkg)

    # Build name@version → {info} and name → [versions] lookup (external only)
    pkg_by_key: dict[str, dict] = {}
    name_versions: dict[str, list[str]] = {}

    for pkg in external_pkgs:
        name = pkg["name"]
        version = pkg["version"]
        key = f"{name}@{version}"
        pkg_by_key[key] = pkg
        name_versions.setdefault(name, []).append(version)

    def _resolve_dep(dep: str) -> str | None:
        """Resolve a dependency string to a name@version key."""
        if "@" in dep:
            return dep if dep in pkg_by_key else None
        if " " in dep:
            parts = dep.split(" ", 1)
            key = f"{parts[0]}@{parts[1]}"
            return key if key in pkg_by_key else None
        # Bare name — find version
        versions = name_versions.get(dep, [])
        return f"{dep}@{versions[-1]}" if versions else None

    # Build adjacency (external packages only)
    adj: dict[str, list[str]] = {}
    for pkg in external_pkgs:
        key = f"{pkg['name']}@{pkg['version']}"
        dep_keys: list[str] = []
        for dep in pkg.get("dependencies", []):
            resolved = _resolve_dep(dep)
            if resolved:
                dep_keys.append(resolved)
        adj[key] = dep_keys

    # Collect direct dep names from workspace members' dependencies
    # (workspace members' deps = the project's actual direct dependencies)
    ws_direct_dep_keys: set[str] = set()
    if workspace_members:
        for ws_pkg in workspace_members:
            for dep in ws_pkg.get("dependencies", []):
                resolved = _resolve_dep(dep)
                if resolved:
                    ws_direct_dep_keys.add(resolved)

    # BFS from direct deps
    edges: list[TreeEdge] = []
    visited: set[str] = set()
    queue: deque[tuple[str, str | None, int]] = deque()

    # Seed BFS: workspace member deps (direct) + Cargo.toml direct_names
    for key in ws_direct_dep_keys:
        queue.append((key, None, 0))

    for dname in direct_names:
        versions = name_versions.get(dname, [])
        for v in versions:
            key = f"{dname}@{v}"
            if key not in ws_direct_dep_keys:
                queue.append((key, None, 0))

    while queue:
        key, parent_purl, depth = queue.popleft()
        if key in visited:
            continue
        visited.add(key)

        pkg = pkg_by_key.get(key, {})
        purl = make_purl("cargo", pkg.get("name", ""), pkg.get("version", ""))
        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))

        for dep_key in adj.get(key, []):
            if dep_key not in visited:
                queue.append((dep_key, purl, depth + 1))

    logger.info("Cargo.lock parser: extracted %d edges", len(edges))
    return edges


def parse_cargo_tree_output(output: str) -> list[TreeEdge]:
    """Parse ``cargo tree --prefix depth`` output into TreeEdge list.

    Format: ``<depth_number><name> v<version> [(<path>)]``
    Example: ``0ripgrep v14.1.1 (/tmp/ripgrep)``
             ``1anyhow v1.0.87``
             ``2memchr v2.7.4``
    """
    edges: list[TreeEdge] = []
    stack: list[tuple[int, str]] = []

    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue

        # Parse depth prefix: leading digits
        i = 0
        while i < len(line) and line[i].isdigit():
            i += 1
        if i == 0:
            continue
        depth = int(line[:i])

        # Parse "name vX.Y.Z (path)" after depth prefix
        rest = line[i:].strip()
        # Remove trailing path like (/tmp/ripgrep) or (*) for dedup
        rest = re.sub(r"\s*\(.*?\)\s*$", "", rest)
        parts = rest.split()
        if len(parts) < 2:
            continue
        name = parts[0]
        version = parts[1].lstrip("v")  # "v1.0.87" -> "1.0.87"
        if not version or name.startswith("["):
            continue
        purl = make_purl("cargo", name, version)

        while stack and stack[-1][0] >= depth:
            stack.pop()

        parent_purl = stack[-1][1] if stack else None
        edges.append(TreeEdge(parent_purl=parent_purl, child_purl=purl, depth=depth))
        stack.append((depth, purl))

    return edges


def _extract_rust_tree(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
    package_credentials: PackageCredentialContext | None = None,
) -> list[TreeEdge]:
    """Rust dependency tree extraction.

    Strategy:
    1. Cargo.lock → parse TOML (if available)
    2. cargo tree (if cargo available)
    """
    cargo_toml_path = os.path.join(workspace_dir, "Cargo.toml")
    if not os.path.isfile(cargo_toml_path):
        return []

    direct_names: set[str] = set()
    try:
        with open(cargo_toml_path, encoding="utf-8", errors="replace") as f:
            direct_names = parse_cargo_toml_direct(f.read(), workspace_dir)
    except OSError:
        pass

    # Strategy 1: Cargo.lock
    cargo_lock_path = os.path.join(workspace_dir, "Cargo.lock")
    if os.path.isfile(cargo_lock_path):
        try:
            with open(cargo_lock_path, encoding="utf-8", errors="replace") as f:
                edges = parse_cargo_lock(f.read(), direct_names)
            if edges:
                logger.info("Rust Cargo.lock: %d edges", len(edges))
                return edges
        except OSError:
            pass

    # Strategy 2: cargo tree
    if shutil.which("cargo"):
        if _append_deadline_timeout(
            diagnostics,
            language="rust",
            ecosystem="cargo",
            project_dir=workspace_dir,
            strategy="cargo tree",
            deadline=deadline,
        ):
            return []
        cargo_env = None
        try:
            cmd = ["cargo", "tree", "--prefix", "depth"]
            if not _setting_bool("dependency_graph_online_resolve", True):
                cmd.append("--offline")
            if package_credentials is None:
                package_credentials = _resolve_package_credentials_safe(
                    workspace_dir
                )
            cargo_env = build_package_manager_env(
                package_credentials,
                "cargo",
                base_env=os.environ.copy(),
            )
            result = subprocess.run(
                cmd,
                cwd=workspace_dir,
                capture_output=True, text=True,
                timeout=_deadline_remaining(
                    deadline,
                    _command_timeout("rust_dependency_timeout", 120),
                ),
                env=cargo_env,
            )
            if result.returncode == 0 and result.stdout:
                edges = parse_cargo_tree_output(result.stdout)
                if edges:
                    logger.info("Rust cargo tree: %d edges", len(edges))
                    return edges
            elif result.returncode != 0:
                _append_diag(
                    diagnostics,
                    language="rust",
                    ecosystem="cargo",
                    project_dir=workspace_dir,
                    strategy="cargo tree",
                    success=False,
                    error=f"cargo tree exited {result.returncode}",
                    stderr_tail=_stderr_tail(result.stderr),
                    partial_reason="command_failed",
                )
        except subprocess.TimeoutExpired:
            _append_diag(
                diagnostics,
                language="rust",
                ecosystem="cargo",
                project_dir=workspace_dir,
                strategy="cargo tree",
                success=False,
                timed_out=True,
                partial_reason="timeout",
            )
            logger.warning("cargo tree timed out")
        except Exception as e:
            _append_diag(
                diagnostics,
                language="rust",
                ecosystem="cargo",
                project_dir=workspace_dir,
                strategy="cargo tree",
                success=False,
                error=str(e),
                partial_reason="command_failed",
            )
            logger.warning("cargo tree failed: %s", e)
        finally:
            cleanup_package_manager_env(cargo_env)

    return []


def _extract_rust_tree_multi(workspace_dir: str) -> list[TreeEdge]:
    """Rust dependency tree — supports subdirectories."""
    all_edges: list[TreeEdge] = []
    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    for project_dir in _find_project_dirs(workspace_dir, "rust", max_depth=max_depth):
        all_edges.extend(_extract_rust_tree(project_dir))
    return _dedup_edges(all_edges)


# ---------------------------------------------------------------------------
# DB writer
# ---------------------------------------------------------------------------

def build_dependency_edges(
    sbom_id: int,
    tree_edges: list[TreeEdge],
    db: Session,
    relation_source: str = "resolved_tree",
) -> int:
    """Write TreeEdge list into dependency_edges table.

    Returns the number of edges written.  Silently skips edges whose
    child purl cannot be matched to an sbom_component (orphan).
    Never raises — caller should wrap in try/except for meta-fail.
    """
    if not tree_edges:
        return 0

    components = (
        db.query(SBOMComponent)
        .filter(SBOMComponent.sbom_id == sbom_id)
        .all()
    )
    comp_by_purl: dict[str, SBOMComponent] = {}
    # Pre-build normalized index for fuzzy matching
    norm_index: dict[str, SBOMComponent] = {}
    maven_coord_index: dict[str, SBOMComponent] = {}
    for c in components:
        if c.purl:
            stripped = _strip_purl_qualifiers(c.purl)
            comp_by_purl[c.purl] = c
            comp_by_purl[stripped] = c
            norm_key = _normalize_purl_for_match(stripped)
            norm_index[norm_key] = c
            maven_key = _maven_coord_key(stripped)
            if maven_key and "@" not in stripped:
                maven_coord_index[maven_key] = c

    edge_by_child_purl: dict[str, TreeEdge] = {}
    for edge in tree_edges:
        edge_by_child_purl.setdefault(edge.child_purl, edge)

    def _resolve(
        purl: str,
        metadata_edge: TreeEdge | None = None,
    ) -> SBOMComponent | None:
        component = (
            comp_by_purl.get(purl)
            or comp_by_purl.get(_strip_purl_qualifiers(purl))
            or norm_index.get(_normalize_purl_for_match(purl))
        )
        if component is not None:
            _apply_tree_edge_child_metadata(component, metadata_edge)
            return component

        maven_key = _maven_coord_key(purl)
        if not maven_key:
            return None
        component = maven_coord_index.get(maven_key)
        if component is None:
            return None

        name, version = _parse_purl_name_version(purl)
        if version and not component.version:
            component.name = name
            component.version = version
            component.purl = purl
            comp_by_purl[purl] = component
            comp_by_purl[_strip_purl_qualifiers(purl)] = component
            norm_index[_normalize_purl_for_match(purl)] = component
            _apply_tree_edge_child_metadata(
                component,
                metadata_edge or edge_by_child_purl.get(purl),
            )
        return component

    # --- Pass 1: count orphans to decide if auto-create is needed -----------
    orphan_purls: set[str] = set()
    for edge in tree_edges:
        if _resolve(edge.child_purl, edge) is None:
            orphan_purls.add(edge.child_purl)
        if edge.parent_purl and _resolve(edge.parent_purl) is None:
            orphan_purls.add(edge.parent_purl)

    # Auto-create missing SBOMComponents when Syft didn't find them
    # (e.g. pyproject.toml monorepo: Syft sees npm, pipdeptree finds pypi)
    created_count = 0
    if orphan_purls:
        canonical_orphans: dict[str, set[str]] = {}
        for purl in orphan_purls:
            maven_key = _maven_coord_key(purl)
            if not maven_key:
                canonical_orphans.setdefault(purl, set()).add(purl)
                continue

            _, version = _parse_purl_name_version(purl)
            existing = next(
                (
                    canonical
                    for canonical in canonical_orphans
                    if _maven_coord_key(canonical) == maven_key
                ),
                None,
            )
            if existing is None:
                canonical_orphans[purl] = {purl}
                continue

            _, existing_version = _parse_purl_name_version(existing)
            if version and existing_version:
                canonical_orphans[purl] = {purl}
                continue

            canonical = purl if version and not existing_version else existing
            aliases = canonical_orphans.pop(existing)
            aliases.add(purl)
            canonical_orphans[canonical] = aliases

        for purl, aliases in canonical_orphans.items():
            name, version = _parse_purl_name_version(purl)
            source_edge = edge_by_child_purl.get(purl)
            if source_edge is None:
                source_edge = next(
                    (
                        edge_by_child_purl[alias]
                        for alias in aliases
                        if alias in edge_by_child_purl
                    ),
                    None,
                )
            is_direct = any(
                e.child_purl in aliases and e.parent_purl is None
                for e in tree_edges
            )
            comp = SBOMComponent(
                sbom_id=sbom_id,
                name=name,
                version=version,
                type="library",
                purl=purl,
                is_direct=is_direct,
            )
            _apply_tree_edge_child_metadata(comp, source_edge)
            db.add(comp)
            db.flush()  # get comp.id
            for alias in aliases:
                comp_by_purl[alias] = comp
                comp_by_purl[_strip_purl_qualifiers(alias)] = comp
                norm_index[_normalize_purl_for_match(alias)] = comp
            maven_key = _maven_coord_key(purl)
            if maven_key and not comp.version:
                maven_coord_index[maven_key] = comp
            created_count += 1
        if created_count:
            logger.info(
                "build_dependency_edges: auto-created %d SBOMComponents "
                "for sbom=%d",
                created_count, sbom_id,
            )

    # --- Pass 2: write edges (dedup by parent_purl + child_purl) -----------
    written = 0
    orphan_count = 0
    seen_edges: set[tuple[str | None, str]] = set()

    for edge in tree_edges:
        edge_key = (edge.parent_purl, edge.child_purl)
        if edge_key in seen_edges:
            continue
        seen_edges.add(edge_key)
        child = _resolve(edge.child_purl, edge)
        if child is None:
            orphan_count += 1
            continue

        parent = None
        if edge.parent_purl:
            parent = _resolve(edge.parent_purl)

        db.add(DependencyEdge(
            sbom_id=sbom_id,
            parent_id=parent.id if parent else None,
            child_id=child.id,
            depth=edge.depth,
            rel_type="depends_on",
            relation_source=edge.relation_source or relation_source,
            resolver_warnings=serialize_resolver_warnings(
                edge.child_resolver_warnings
            ),
        ))
        written += 1

    db.flush()

    if orphan_count:
        logger.info(
            "build_dependency_edges: sbom=%d, written=%d, orphans=%d (%.0f%%)",
            sbom_id, written, orphan_count,
            orphan_count / len(tree_edges) * 100 if tree_edges else 0,
        )
    else:
        logger.info(
            "build_dependency_edges: sbom=%d, written=%d edges",
            sbom_id,
            written,
        )

    return written


# ---------------------------------------------------------------------------
# High-level extractor — detects build system(s) and runs the right parser(s)
# ---------------------------------------------------------------------------

def _has_partial_diag(
    diagnostics: list[ExtractorDiagnostic],
    language: str,
    project_dir: str,
) -> bool:
    """Return whether a partial diagnostic already exists for this project."""
    return any(
        d.language == language
        and d.project_dir == project_dir
        and d.partial_reason
        for d in diagnostics
    )


def _node_has_declared_deps(project_dir: str) -> bool:
    pkg_json_path = os.path.join(project_dir, "package.json")
    try:
        with open(pkg_json_path, encoding="utf-8", errors="replace") as f:
            return bool(parse_package_json_direct(f.read()))
    except OSError:
        return False


def _python_has_declared_deps(project_dir: str) -> bool:
    req_path = os.path.join(project_dir, "requirements.txt")
    if os.path.isfile(req_path):
        try:
            with open(req_path, encoding="utf-8", errors="replace") as f:
                return bool(_clean_requirements(f.read()).strip())
        except OSError:
            return False
    return _has_python_deps(project_dir)


def _go_has_declared_deps(project_dir: str) -> bool:
    go_mod_path = os.path.join(project_dir, "go.mod")
    try:
        with open(go_mod_path, encoding="utf-8", errors="replace") as f:
            return bool(parse_gomod_direct(f.read()))
    except OSError:
        return False


def _rust_has_declared_deps(project_dir: str) -> bool:
    cargo_toml_path = os.path.join(project_dir, "Cargo.toml")
    try:
        with open(cargo_toml_path, encoding="utf-8", errors="replace") as f:
            return bool(parse_cargo_toml_direct(f.read(), project_dir))
    except OSError:
        return False


def _append_project_outcome(
    diagnostics: list[ExtractorDiagnostic],
    *,
    language: str,
    ecosystem: str,
    project_dir: str,
    strategy: str,
    edges: list[TreeEdge],
    declared_deps: bool,
) -> None:
    """Append success or empty-project diagnostic for a project extraction."""
    if edges:
        _append_diag(
            diagnostics,
            language=language,
            ecosystem=ecosystem,
            project_dir=project_dir,
            strategy=strategy,
            success=True,
            edge_count=len(edges),
            component_count=len({e.child_purl for e in edges}),
        )
        return
    if _has_partial_diag(diagnostics, language, project_dir):
        return
    _append_diag(
        diagnostics,
        language=language,
        ecosystem=ecosystem,
        project_dir=project_dir,
        strategy=strategy,
        success=False,
        partial_reason=(
            "empty_dependency_graph" if declared_deps
            else "no_dependencies_declared"
        ),
    )


def _extract_java_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    deadline: float | None = None,
) -> list[TreeEdge]:
    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    java_project_dirs = _find_project_dirs(
        workspace_dir,
        "java",
        max_depth=max_depth,
    )
    if not java_project_dirs:
        return []
    root_abs = os.path.abspath(workspace_dir)
    project_dir, skipped_project_dirs, selection_reason = _select_java_project_dir(
        root_abs,
        java_project_dirs,
    )
    if project_dir is None:
        standalone_gradle_dirs = _select_standalone_gradle_project_dirs(
            root_abs,
            java_project_dirs,
        )
        if standalone_gradle_dirs:
            all_edges: list[TreeEdge] = []
            for selected_dir in standalone_gradle_dirs:
                _append_diag(
                    diagnostics,
                    language="java",
                    ecosystem="maven/gradle",
                    project_dir=selected_dir,
                    strategy="java project root selection",
                    success=True,
                    details={
                        "original_workspace_dir": root_abs,
                        "selected_project_dir": selected_dir,
                        "reason": "multiple_standalone_gradle_manifests",
                    },
                )
                if _append_deadline_timeout(
                    diagnostics,
                    language="java",
                    ecosystem="maven/gradle",
                    project_dir=selected_dir,
                    strategy="java dependency tree",
                    deadline=deadline,
                ):
                    continue
                edges = _extract_java_tree(
                    selected_dir,
                    diagnostics=diagnostics,
                    deadline=deadline,
                )
                all_edges.extend(edges)
                _append_project_outcome(
                    diagnostics,
                    language="java",
                    ecosystem="maven/gradle",
                    project_dir=selected_dir,
                    strategy="java dependency tree",
                    edges=edges,
                    declared_deps=True,
                )
            return _dedup_edges(all_edges)

        for skipped_dir in skipped_project_dirs:
            _append_diag(
                diagnostics,
                language="java",
                ecosystem="maven/gradle",
                project_dir=skipped_dir,
                strategy="java dependency tree",
                success=False,
                partial_reason="skipped_nested_java_project_unsupported",
            )
        return []
    if project_dir != root_abs:
        _append_diag(
            diagnostics,
            language="java",
            ecosystem="maven/gradle",
            project_dir=project_dir,
            strategy="java project root selection",
            success=True,
            details={
                "original_workspace_dir": root_abs,
                "selected_project_dir": project_dir,
                "reason": selection_reason,
            },
        )

    _append_deadline_timeout(
        diagnostics,
        language="java",
        ecosystem="maven/gradle",
        project_dir=project_dir,
        strategy="java dependency tree",
        deadline=deadline,
    )

    edges = _extract_java_tree(
        project_dir,
        diagnostics=diagnostics,
        deadline=deadline,
    )
    _append_project_outcome(
        diagnostics,
        language="java",
        ecosystem="maven/gradle",
        project_dir=project_dir,
        strategy="java dependency tree",
        edges=edges,
        declared_deps=True,
    )
    for skipped_dir in skipped_project_dirs:
        if skipped_dir == project_dir:
            continue
        _append_diag(
            diagnostics,
            language="java",
            ecosystem="maven/gradle",
            project_dir=skipped_dir,
            strategy="java dependency tree",
            success=False,
            partial_reason="skipped_nested_java_project_unsupported",
        )
    return edges


def _has_gradle_build_manifest(project_dir: str) -> bool:
    return any(
        os.path.isfile(os.path.join(project_dir, name))
        for name in ("build.gradle", "build.gradle.kts")
    )


def _select_java_project_dir(
    root_abs: str,
    java_project_dirs: list[str],
) -> tuple[str | None, list[str], str | None]:
    if root_abs in java_project_dirs:
        return root_abs, [
            project_dir for project_dir in java_project_dirs if project_dir != root_abs
        ], "root_manifest"
    if len(java_project_dirs) == 1:
        return java_project_dirs[0], [], "single_depth1_manifest"

    root_name = os.path.basename(os.path.normpath(root_abs))
    same_name_matches = [
        project_dir
        for project_dir in java_project_dirs
        if os.path.basename(os.path.normpath(project_dir)) == root_name
    ]
    if len(same_name_matches) == 1:
        selected = same_name_matches[0]
        return selected, [
            project_dir for project_dir in java_project_dirs if project_dir != selected
        ], "same_name_depth1_manifest"

    return None, java_project_dirs, None


def _select_standalone_gradle_project_dirs(
    root_abs: str,
    java_project_dirs: list[str],
) -> list[str]:
    """Select sibling Gradle builds when the uploaded root is only a wrapper."""
    if root_abs in java_project_dirs:
        return []

    standalone_dirs = [
        project_dir
        for project_dir in java_project_dirs
        if _has_gradle_build_manifest(project_dir)
    ]
    if len(standalone_dirs) < 2:
        return []

    for project_dir in standalone_dirs:
        try:
            rel = os.path.relpath(project_dir, root_abs)
        except ValueError:
            return []
        if rel == os.curdir or rel.startswith(os.pardir + os.sep):
            return []
        if os.sep in rel:
            return []

    return sorted(standalone_dirs)


def _extract_python_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    deadline: float | None = None,
) -> list[TreeEdge]:
    all_edges: list[TreeEdge] = []
    max_depth = _setting_int("dependency_graph_project_dir_depth", 3)
    for project_dir in _find_project_dirs(
        workspace_dir, "python", max_depth=max_depth,
    )[:40]:
        if _append_deadline_timeout(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=project_dir,
            strategy="python dependency tree",
            deadline=deadline,
        ):
            continue
        edges = _extract_python_tree_single(
            project_dir,
            diagnostics=diagnostics,
            deadline=deadline,
        )
        all_edges.extend(edges)
        _append_project_outcome(
            diagnostics,
            language="python",
            ecosystem="pypi",
            project_dir=project_dir,
            strategy="python dependency tree",
            edges=edges,
            declared_deps=_python_has_declared_deps(project_dir),
        )
    return _dedup_edges(all_edges)


def _extract_go_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    deadline: float | None = None,
) -> list[TreeEdge]:
    all_edges: list[TreeEdge] = []
    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    for project_dir in _find_project_dirs(
        workspace_dir, "go", max_depth=max_depth,
    ):
        if _append_deadline_timeout(
            diagnostics,
            language="go",
            ecosystem="golang",
            project_dir=project_dir,
            strategy="go dependency tree",
            deadline=deadline,
        ):
            continue
        edges = _extract_go_tree(
            project_dir,
            diagnostics=diagnostics,
            deadline=deadline,
        )
        all_edges.extend(edges)
        _append_project_outcome(
            diagnostics,
            language="go",
            ecosystem="golang",
            project_dir=project_dir,
            strategy="go dependency tree",
            edges=edges,
            declared_deps=_go_has_declared_deps(project_dir),
        )
    return _dedup_edges(all_edges)


def _manifest_roots(path, ecosystem, diagnostics):
    """Static declaration fallback. Never resolve ranges to a guessed release."""
    from pathlib import Path
    from xml.etree import ElementTree as ET

    path = Path(path)
    if path.is_symlink() or not path.is_file():
        return []
    edges = []
    skipped = 0
    try:
        with path.open("rb") as stream:
            raw = stream.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError("manifest too large")
        content = raw.decode("utf-8-sig")
        if ecosystem == "nuget":
            if "<!DOCTYPE" in content or "\x00" in content:
                raise ValueError("unsupported XML declaration")
            root = ET.fromstring(content)
            pairs = [(node.get("Include"), node.get("Version") or node.findtext("{*}Version"))
                     for group in root.findall("{*}ItemGroup") if "Condition" not in group.attrib
                     for node in group.findall("{*}PackageReference") if "Condition" not in node.attrib]
        elif ecosystem == "npm":
            items = json.loads(content)
            pairs = items.get("dependencies", {}).items()
        else:
            items = json.loads(content).get("require", {})
            pairs = items.items()
        for name, version in pairs:
            if not isinstance(name, str) or len(name) > 214 or not re.fullmatch(
                    {"nuget": r"[\w.-]+", "composer": r"[\w.-]+/[\w.-]+",
                     "npm": r"(?:@[\w.-]+/)?[\w.-]+"}[ecosystem], name, re.ASCII):
                continue
            version = version.strip() if isinstance(version, str) else ""
            # A bare NuGet version is a minimum until restore supplies a lock.
            pinned = version.startswith("[") and version.endswith("]")
            if ecosystem == "nuget" and pinned:
                version = version[1:-1]
            count = "{2}" if ecosystem == "npm" else "{2,3}"
            if len(version) > 100 or not re.fullmatch(
                    r"[0-9]+(?:\.[0-9]+)" + count + r"(?:-[\w.-]+)?", version, re.ASCII):
                skipped += 1
                continue
            edges.append(TreeEdge(None, make_purl(ecosystem, name, version), 0,
                                  relation_source="manifest", child_resolved_by="manifest",
                                  child_version_is_dynamic=ecosystem == "nuget" and not pinned,
                                  child_version_source="csproj" if ecosystem == "nuget" else path.name))
    except (OSError, ValueError, AttributeError, RecursionError, ET.ParseError):
        skipped += 1
    _append_diag(diagnostics, language=ecosystem, ecosystem=ecosystem,
                 project_dir=str(path.parent), strategy="manifest declarations",
                 success=bool(edges), edge_count=len(edges),
                 partial_reason="unresolved_manifest" if skipped else None)
    return edges


def _additional_manifest_edges(workspace_dir, diagnostics):
    from pathlib import Path

    edges = []
    for directory in _find_project_dirs(workspace_dir, "declared",
                                        _setting_int("dependency_graph_project_dir_depth", 1)):
        root = Path(directory)
        if not (root / "composer.lock").exists():
            edges.extend(_manifest_roots(root / "composer.json", "composer", diagnostics))
        if (root / "packages.lock.json").exists():
            from backend.services.inventory_evidence import locked_nuget_edges
            edges.extend(locked_nuget_edges(root))
        elif not (root / "obj/project.assets.json").exists():
            for path in sorted(root.glob("*.csproj")):
                edges.extend(_manifest_roots(path, "nuget", diagnostics))
    return edges


def _extract_node_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    deadline: float | None = None,
) -> list[TreeEdge]:
    all_edges: list[TreeEdge] = []
    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    for project_dir in _find_project_dirs(
        workspace_dir, "node", max_depth=max_depth,
    ):
        if _append_deadline_timeout(
            diagnostics,
            language="node",
            ecosystem="npm",
            project_dir=project_dir,
            strategy="node dependency tree",
            deadline=deadline,
        ):
            continue
        edges = _extract_node_tree(
            project_dir,
            diagnostics=diagnostics,
            deadline=deadline,
        )
        if not edges and not any(os.path.lexists(os.path.join(project_dir, lock)) for lock in LOCKFILES):
            edges = _manifest_roots(os.path.join(project_dir, "package.json"), "npm", diagnostics)
        all_edges.extend(edges)
        _append_project_outcome(
            diagnostics,
            language="node",
            ecosystem="npm",
            project_dir=project_dir,
            strategy="node dependency tree",
            edges=edges,
            declared_deps=_node_has_declared_deps(project_dir),
        )
    return _dedup_edges(all_edges)


def _extract_rust_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    deadline: float | None = None,
) -> list[TreeEdge]:
    all_edges: list[TreeEdge] = []
    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    for project_dir in _find_project_dirs(
        workspace_dir, "rust", max_depth=max_depth,
    ):
        if _append_deadline_timeout(
            diagnostics,
            language="rust",
            ecosystem="cargo",
            project_dir=project_dir,
            strategy="rust dependency tree",
            deadline=deadline,
        ):
            continue
        edges = _extract_rust_tree(
            project_dir,
            diagnostics=diagnostics,
            deadline=deadline,
        )
        all_edges.extend(edges)
        _append_project_outcome(
            diagnostics,
            language="rust",
            ecosystem="cargo",
            project_dir=project_dir,
            strategy="rust dependency tree",
            edges=edges,
            declared_deps=_rust_has_declared_deps(project_dir),
        )
    return _dedup_edges(all_edges)


def _mobile_edges_to_tree_edges(mobile_edges: list[Any]) -> list[TreeEdge]:
    """Convert mobile parser dependency edges into graph tree edges."""
    return [
        TreeEdge(
            parent_purl=edge.parent_purl,
            child_purl=edge.child_purl,
            depth=edge.depth,
            relation_source=edge.relation_source,
            child_resolved_by=edge.child_resolved_by,
            child_metadata_confidence=edge.child_metadata_confidence,
            child_version_source=edge.child_version_source,
            child_version_is_dynamic=edge.child_version_is_dynamic,
            child_resolver_warnings=list(edge.child_resolver_warnings),
        )
        for edge in mobile_edges
    ]


def tree_edges_from_mobile_edges(edges: list[Any]) -> list[TreeEdge]:
    """Public wrapper for converting resolver mobile edges to tree edges."""
    return _mobile_edges_to_tree_edges(edges)


def _dedupe_tree_edges(edges: list[TreeEdge]) -> list[TreeEdge]:
    """Deduplicate tree edges using the existing dependency edge identity."""
    return _dedup_edges(edges)


def _mobile_project_dirs(workspace_dir: str, language: str) -> list[str]:
    """Find mobile project directories for a supported mobile language."""
    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    return [
        project_dir
        for project_dir in _find_project_dirs(
            workspace_dir,
            language,
            max_depth=max_depth,
        )
        if _has_lang_markers(project_dir, language)
    ]


def _extract_mobile_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    *,
    language: str,
    ecosystem: str,
    deadline: float | None = None,
) -> list[TreeEdge]:
    all_edges: list[TreeEdge] = []
    for project_dir in _mobile_project_dirs(workspace_dir, language):
        if _append_deadline_timeout(
            diagnostics,
            language=language,
            ecosystem=ecosystem,
            project_dir=project_dir,
            strategy="mobile dependency tree",
            deadline=deadline,
        ):
            continue
        result = parse_mobile_dependencies(project_dir)
        diagnostics.extend(
            diagnostic
            for diagnostic in result.diagnostics
            if diagnostic.language == language
        )
        ecosystems = (
            {"swiftpm", "cocoapods", "carthage"}
            if language == "ios"
            else {"ohpm"}
        )
        mobile_purls = {
            component.purl
            for component in result.components
            if component.purl and component.ecosystem in ecosystems
        }
        all_edges.extend(_mobile_edges_to_tree_edges(
            [
                edge
                for edge in result.edges
                if edge.child_purl in mobile_purls
            ]
        ))
    return _dedupe_tree_edges(all_edges)


def _extract_ios_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    deadline: float | None = None,
) -> list[TreeEdge]:
    """Extract iOS dependency tree edges from mobile manifests."""
    return _extract_mobile_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        language="ios",
        ecosystem="swiftpm",
        deadline=deadline,
    )


def _extract_harmony_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    deadline: float | None = None,
) -> list[TreeEdge]:
    """Extract Harmony dependency tree edges from OHPM manifests."""
    return _extract_mobile_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        language="harmony",
        ecosystem="ohpm",
        deadline=deadline,
    )


def _extract_java_tree(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
) -> list[TreeEdge]:
    """Extract Java dependency tree (Maven or Gradle)."""
    edges: list[TreeEdge] = []
    java_resolver_profile_appended = False

    # Maven: prefer mvnw, fallback to system mvn
    pom_path = os.path.join(workspace_dir, "pom.xml")
    pom_exists = os.path.isfile(pom_path)
    gradle_build_present = any(
        os.path.isfile(os.path.join(workspace_dir, name))
        for name in ("build.gradle", "build.gradle.kts")
    )
    project_type = (
        "maven"
        if pom_exists
        else classify_gradle_project(workspace_dir)
        if gradle_build_present
        else "unknown"
    )

    if not (pom_exists or gradle_build_present):
        return []

    mvn_cmd = None
    for name in ("mvnw", "mvnw.cmd"):
        mvnw = os.path.join(workspace_dir, name)
        if os.path.isfile(mvnw):
            if not os.access(mvnw, os.X_OK):
                try:
                    os.chmod(mvnw, 0o755)
                except OSError:
                    pass
            mvn_cmd = mvnw
            break
    if mvn_cmd is None and shutil.which("mvn"):
        mvn_cmd = "mvn"

    gradle_candidates = (
        gradle_command_candidates(workspace_dir) if gradle_build_present else []
    )

    context = SimpleNamespace(
        enabled=False,
        env=None,
        maven_settings_path=None,
        gradle_init_path=None,
    )
    resolver_context_needed = (
        (pom_exists and mvn_cmd and not _deadline_expired(deadline))
        or (gradle_candidates and not _deadline_expired(deadline))
    )
    if resolver_context_needed:
        package_credentials = _resolve_package_credentials_safe(workspace_dir)
        repo_urls = _maven_registry_urls_from_context(package_credentials)
        if not repo_urls:
            repo_urls = discover_maven_repository_urls(workspace_dir)
        context = _build_java_resolver_context_safe(
            workspace_dir,
            repo_urls=repo_urls,
            package_credentials=package_credentials,
        )

    if project_type != "unknown" and resolver_context_needed:
        _append_java_resolver_profile_diagnostic(
            diagnostics,
            context=context,
            project_type=project_type,
            project_dir=workspace_dir,
        )
        java_resolver_profile_appended = True

    if pom_exists and mvn_cmd:
        maven_deadline_expired = _append_deadline_timeout(
            diagnostics,
            language="java",
            ecosystem="maven",
            project_dir=workspace_dir,
            strategy="mvn dependency:tree",
            deadline=deadline,
        )
        if not maven_deadline_expired:
            try:
                local_repo = _maven_repo_local_from_context(context)
                deleted_last_updated = _cleanup_maven_last_updated(local_repo)
                if deleted_last_updated:
                    _append_diag(
                        diagnostics,
                        language="java",
                        ecosystem="maven",
                        project_dir=workspace_dir,
                        strategy="maven lastUpdated cleanup",
                        success=True,
                        component_count=deleted_last_updated,
                        details={
                            "local_repository": local_repo,
                            "deleted_last_updated": deleted_last_updated,
                        },
                    )

                common_maven_args: list[str] = []
                if not _setting_bool("dependency_graph_online_resolve", True):
                    common_maven_args.append("-o")
                if context.enabled and context.maven_settings_path:
                    common_maven_args.extend(["-s", context.maven_settings_path])

                if _pom_uses_ci_friendly_versions(workspace_dir):
                    install_cmd = [
                        mvn_cmd,
                        "install",
                        "-N",
                        "-B",
                        "-DskipTests",
                        *common_maven_args,
                    ]
                    install_timeout = _deadline_remaining(
                        deadline,
                        _command_timeout("maven_dependency_timeout", 300),
                    )
                    started = time.monotonic()
                    install_result = subprocess.run(
                        install_cmd,
                        cwd=workspace_dir,
                        capture_output=True,
                        text=True,
                        env=context.env,
                        timeout=install_timeout,
                    )
                    install_duration_ms = int(
                        (time.monotonic() - started) * 1000
                    )
                    _append_diag(
                        diagnostics,
                        language="java",
                        ecosystem="maven",
                        project_dir=workspace_dir,
                        strategy="mvn install -N",
                        success=install_result.returncode == 0,
                        error=(
                            f"mvn install -N exited {install_result.returncode}"
                            if install_result.returncode != 0
                            else None
                        ),
                        command=install_cmd,
                        stdout_tail=_stdout_tail(install_result.stdout),
                        stderr_tail=_stderr_tail(install_result.stderr),
                        partial_reason=None,
                        duration_ms=install_duration_ms,
                        details={"optional_prewarm": True},
                    )

                cmd = [mvn_cmd, "dependency:tree", "-B"]
                cmd.extend(common_maven_args)
                timeout = _deadline_remaining(
                    deadline,
                    _command_timeout("maven_dependency_timeout", 300),
                )
                started = time.monotonic()
                result = subprocess.run(
                    cmd, cwd=workspace_dir,
                    capture_output=True, text=True,
                    env=context.env,
                    timeout=timeout,
                )
                duration_ms = int((time.monotonic() - started) * 1000)
                if result.returncode == 0:
                    edges = parse_maven_tree(result.stdout or "")
                    if edges:
                        return edges
                    _append_diag(
                        diagnostics,
                        language="java",
                        ecosystem="maven",
                        project_dir=workspace_dir,
                        strategy="mvn dependency:tree",
                        success=False,
                        command=cmd,
                        stdout_tail=_stdout_tail(result.stdout),
                        stderr_tail=_stderr_tail(result.stderr),
                        partial_reason="no_parseable_edges",
                        duration_ms=duration_ms,
                    )
                elif result.returncode != 0:
                    _append_diag(
                        diagnostics,
                        language="java",
                        ecosystem="maven",
                        project_dir=workspace_dir,
                        strategy="mvn dependency:tree",
                        success=False,
                        error=f"mvn dependency:tree exited {result.returncode}",
                        command=cmd,
                        stdout_tail=_stdout_tail(result.stdout),
                        stderr_tail=_stderr_tail(result.stderr),
                        partial_reason="command_failed",
                        duration_ms=duration_ms,
                    )
            except subprocess.TimeoutExpired as e:
                _append_diag(
                    diagnostics,
                    language="java",
                    ecosystem="maven",
                    project_dir=workspace_dir,
                    strategy="mvn dependency:tree",
                    success=False,
                    timed_out=True,
                    command=e.cmd if isinstance(e.cmd, list) else None,
                    stdout_tail=_stdout_tail(_timeout_output(
                        getattr(e, "stdout", None) or getattr(e, "output", None)
                    )),
                    stderr_tail=_stderr_tail(_timeout_output(
                        getattr(e, "stderr", None)
                    )),
                    partial_reason="timeout",
                    duration_ms=int(e.timeout * 1000) if e.timeout else None,
                )
                logger.warning("mvn dependency:tree timed out")
            except Exception as e:
                _append_diag(
                    diagnostics,
                    language="java",
                    ecosystem="maven",
                    project_dir=workspace_dir,
                    strategy="mvn dependency:tree",
                    success=False,
                    error=str(e),
                    partial_reason="command_failed",
                )
                logger.warning("mvn dependency:tree failed: %s", e)

    if gradle_candidates:
        project_type = classify_gradle_project(workspace_dir)
        if not java_resolver_profile_appended:
            _append_java_resolver_profile_diagnostic(
                diagnostics,
                context=context,
                project_type=project_type,
                project_dir=workspace_dir,
            )
            java_resolver_profile_appended = True
        config_mode = str(
            get_setting("gradle_dependency_configurations", "auto") or "auto"
        )
        configurations = configuration_candidates(config_mode, project_type)
        flavor_configurations: list[str] = []
        if (
            config_mode.strip().lower() in {"auto", "android"}
            and project_type in {"android", "mixed"}
        ):
            flavor_configurations = gradle_flavor_configuration_candidates(
                workspace_dir
            )
            configurations = list(dict.fromkeys([
                *flavor_configurations,
                *configurations,
            ]))
        timeout = _command_timeout("gradle_dependency_timeout", 300)
        online_enabled = _setting_bool("dependency_graph_online_resolve", True)
        diagnostic_list = diagnostics if diagnostics is not None else []

        tasks = gradle_dependency_tasks(workspace_dir, project_type)
        _append_diag(
            diagnostic_list,
            language="java",
            ecosystem="gradle",
            project_dir=workspace_dir,
            strategy="gradle dependency task selection",
            success=True,
            details={
                "project_type": project_type,
                "tasks": tasks,
                "configurations": configurations,
                "flavor_configurations": flavor_configurations,
                "module_limit": get_setting(
                    "gradle_dependency_module_limit",
                    "3",
                ),
                "selection_reason": (
                    "bounded module dependencies first; root dependencies "
                    "used as recall supplement"
                ),
            },
        )

        all_edges: list[TreeEdge] = []
        for candidate in gradle_candidates:
            if (
                candidate.wrapper_path
                and os.path.isfile(candidate.wrapper_path)
                and not os.access(candidate.wrapper_path, os.X_OK)
            ):
                try:
                    os.chmod(candidate.wrapper_path, 0o755)
                except OSError:
                    if candidate.source == "wrapper":
                        continue

            command_env = gradle_env_for_candidate(context.env, candidate)
            command_details = {
                **gradle_candidate_diagnostic(candidate),
                "runtime_env": gradle_runtime_diagnostic(command_env),
            }
            _append_diag(
                diagnostic_list,
                language="java",
                ecosystem="gradle",
                project_dir=workspace_dir,
                strategy="gradle command selection",
                success=True,
                details=command_details,
            )
            for task in tasks:
                gradle_diag_start = len(diagnostic_list)
                if _append_deadline_timeout(
                    diagnostic_list,
                    language="java",
                    ecosystem="gradle",
                    project_dir=workspace_dir,
                    strategy="gradle dependencies",
                    deadline=deadline,
                    task=task,
                ):
                    if diagnostic_list:
                        diagnostic_list[-1].details.update(command_details)
                    break
                all_edges.extend(run_gradle_dependency_candidates(
                    candidate.path,
                    task,
                    workspace_dir,
                    configurations=configurations,
                    parse_output=parse_gradle_tree,
                    diagnostics=diagnostic_list,
                    deadline=deadline,
                    timeout_seconds=timeout,
                    online_enabled=online_enabled,
                    env=command_env,
                ))
                for diag in diagnostic_list[gradle_diag_start:]:
                    if diag.details is None:
                        diag.details = {}
                    diag.details.update(command_details)
                stages = _java_resolver_stages_from_diagnostics(
                    diagnostic_list,
                    gradle_diag_start,
                )
                if stages:
                    _merge_java_resolver_details(
                        diagnostic_list,
                        gradle_diag_start,
                        _java_resolver_details(
                            context,
                            project_type=project_type,
                            stages=stages,
                        ),
                    )
            if all_edges:
                break
        edges = _dedup_edges(all_edges)

    if not edges:
        from backend.services.static_java_parser import parse_static_java_dependencies

        static_diag_start = len(diagnostics or [])
        static_result = parse_static_java_dependencies(workspace_dir)
        if static_result.edges:
            _append_diag(
                diagnostics,
                language="java",
                ecosystem="maven/gradle",
                project_dir=workspace_dir,
                strategy="static_java_fallback",
                success=True,
                edge_count=len(static_result.edges),
                component_count=len(static_result.components),
                partial_reason="static_fallback_used",
            )
        for item in static_result.diagnostics:
            _append_diag(
                diagnostics,
                language="java",
                ecosystem="maven/gradle",
                project_dir=workspace_dir,
                strategy=item.get("stage", "static_java_fallback"),
                success=bool(item.get("success")),
                edge_count=len(static_result.edges),
                component_count=len(static_result.components),
                partial_reason=item.get("partial_reason") or "static_fallback_used",
                details=item,
            )
        if diagnostics is not None:
            stages = _java_resolver_stages_from_diagnostics(
                diagnostics,
                static_diag_start,
            )
            if stages:
                _merge_java_resolver_details(
                    diagnostics,
                    static_diag_start,
                    _java_resolver_details(
                        context,
                        project_type=(
                            classify_gradle_project(workspace_dir)
                            if any(
                                os.path.isfile(os.path.join(workspace_dir, name))
                                for name in ("build.gradle", "build.gradle.kts")
                            )
                            else "maven"
                            if os.path.isfile(os.path.join(workspace_dir, "pom.xml"))
                            else "unknown"
                        ),
                        stages=stages,
                        degraded_to_static=True,
                    ),
                )
        edges = _dedup_edges(static_result.edges)

    return edges


def extract_dependency_tree_with_diagnostics(
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic],
    deadline: float | None = None,
) -> list[TreeEdge]:
    """Extract dependency tree edges with diagnostics.

    Scans root + depth-1 subdirectories for each language (monorepo support).
    Returns merged list of TreeEdge.

    Uses subprocess.run([list]) — never shell=True (CWE-78).
    """
    edges: list[TreeEdge] = []

    # IMPORTANT: Java is not wrapped in multi-dir. Gradle submodules are
    # handled internally by _parse_gradle_submodules.
    edges.extend(_extract_java_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        deadline=deadline,
    ))

    # Python (multi-dir)
    edges.extend(_extract_python_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        deadline=deadline,
    ))

    # Go (multi-dir)
    edges.extend(_extract_go_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        deadline=deadline,
    ))

    # Node (multi-dir)
    edges.extend(_extract_node_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        deadline=deadline,
    ))

    edges.extend(_additional_manifest_edges(workspace_dir, diagnostics))

    # Rust (multi-dir)
    edges.extend(_extract_rust_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        deadline=deadline,
    ))

    # Mobile manifests are parsed statically and can participate in the same
    # dependency_edges graph as build-tool output.
    edges.extend(_extract_ios_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        deadline=deadline,
    ))
    edges.extend(_extract_harmony_tree_with_diagnostics(
        workspace_dir,
        diagnostics,
        deadline=deadline,
    ))

    return _dedupe_tree_edges(edges)


def extract_dependency_tree(workspace_dir: str) -> list[TreeEdge]:
    """Compatibility wrapper returning only dependency tree edges."""
    diagnostics: list[ExtractorDiagnostic] = []
    return extract_dependency_tree_with_diagnostics(workspace_dir, diagnostics)


def _run_gradle_deps(
    gradlew: str,
    task: str,
    workspace_dir: str,
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
) -> list[TreeEdge]:
    """Backward-compatible wrapper for Gradle dependency extraction."""
    raw_configurations = get_setting(
        "gradle_dependency_configurations",
        "runtimeClasspath",
    )
    configurations = [
        item.strip()
        for item in str(raw_configurations).split(",")
        if item.strip()
    ] or ["runtimeClasspath"]
    context = _build_java_resolver_context_safe(workspace_dir)
    return run_gradle_dependency_candidates(
        gradlew,
        task,
        workspace_dir,
        configurations=configurations,
        parse_output=parse_gradle_tree,
        diagnostics=diagnostics,
        deadline=deadline,
        timeout_seconds=_command_timeout("gradle_dependency_timeout", 300),
        online_enabled=_setting_bool("dependency_graph_online_resolve", True),
        env=context.env,
    )


def _parse_gradle_submodules(workspace_dir: str) -> list[str]:
    """Parse settings.gradle for included submodule names."""
    for name in ("settings.gradle", "settings.gradle.kts"):
        path = os.path.join(workspace_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                content = f.read()
            return re.findall(r"""include\s*[('"]([^'"]+)['"]\)?""", content)
        except OSError:
            pass
    return []
