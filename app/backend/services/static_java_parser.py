"""Static Maven/Gradle fallback parser for Java SCA dependency recovery."""

from __future__ import annotations

import glob
import hashlib
import re
import tomllib
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.services.dependency_parser import TreeEdge, make_purl


@dataclass(frozen=True)
class StaticJavaComponent:
    name: str
    version: str
    type: str
    purl: str
    resolved_by: str
    metadata_confidence: str
    version_source: str
    version_is_dynamic: bool = False
    resolver_warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class StaticJavaResult:
    components: list[StaticJavaComponent] = field(default_factory=list)
    edges: list[TreeEdge] = field(default_factory=list)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)


_CONFIGURATIONS = (
    "api",
    "implementation",
    "compileOnly",
    "runtimeOnly",
    "annotationProcessor",
    "kapt",
    "testImplementation",
)
_DEPENDENCY_RE = re.compile(
    rf"""(?:{'|'.join(_CONFIGURATIONS)})\s*(?:\(?\s*)['"]([^:'"]+):([^:'"]+):([^'"]+)['"]"""
)
_PROPERTY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*=\s*(.+)$")
_EXT_RE = re.compile(r"(?:^|\s)([A-Za-z0-9_.-]+)\s*=\s*['\"]([^'\"]+)['\"]")
_DYNAMIC_VERSION_RE = re.compile(
    r"^(?:latest\.(?:integration|release)|latest|release|\+|.*\.\+|[\[(].*,.*[\])])$",
    re.IGNORECASE,
)
_SKIP_DIR_NAMES = frozenset({".git", ".gradle"})


def _has_nul(value: str | None) -> bool:
    return bool(value and "\x00" in value)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _iter_workspace_files(workspace: Path, pattern: str) -> list[Path]:
    workspace_resolved = workspace.resolve()
    files: list[Path] = []
    for path in workspace.rglob(pattern):
        if not path.is_file():
            continue
        try:
            relative_parts = path.resolve().relative_to(workspace_resolved).parts
        except ValueError:
            continue
        if any(part in _SKIP_DIR_NAMES for part in relative_parts[:-1]):
            continue
        files.append(path)
    return sorted(files)


def _is_inside_workspace(workspace: Path, path: Path) -> bool:
    workspace_resolved = workspace.resolve()
    path_resolved = path.resolve()
    return (
        path_resolved == workspace_resolved
        or workspace_resolved in path_resolved.parents
    )


def _resolve_workspace_path(
    workspace: Path,
    current_file: Path,
    raw_path: str,
) -> Path | None:
    if _has_nul(raw_path):
        return None
    raw_path = raw_path.strip().strip("'\"")
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = current_file.parent / candidate
    candidate = candidate.resolve()
    return candidate if _is_inside_workspace(workspace, candidate) else None


def _workspace_file(base: Path, current_file: Path, raw_path: str) -> Path | None:
    if _has_nul(raw_path):
        return None
    raw_path = raw_path.strip()
    file_call = re.fullmatch(r"file\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", raw_path)
    if file_call:
        raw_path = file_call.group(1)
    candidate = _resolve_workspace_path(base, current_file, raw_path)
    if candidate is None:
        return None
    return candidate if candidate.is_file() else None


def _safe_glob(workspace: Path, current_file: Path, raw_pattern: str) -> list[Path]:
    if _has_nul(raw_pattern):
        return []
    raw_pattern = raw_pattern.strip().strip("'\"")
    pattern_path = Path(raw_pattern)
    pattern_parts = pattern_path.parts
    fixed_parts: list[str] = []
    for part in pattern_parts:
        if glob.has_magic(part):
            break
        fixed_parts.append(part)
    if not fixed_parts:
        fixed_base = current_file.parent
    else:
        fixed_base = Path(*fixed_parts)
        if not fixed_base.is_absolute():
            fixed_base = current_file.parent / fixed_base
    if not _is_inside_workspace(workspace, fixed_base):
        return []

    if not pattern_path.is_absolute():
        pattern_path = current_file.parent / pattern_path
    matches: list[Path] = []
    for match in glob.glob(str(pattern_path)):
        candidate = Path(match).resolve()
        if (
            candidate.is_file()
            and candidate.suffix.lower() in {".jar", ".aar"}
            and _is_inside_workspace(workspace, candidate)
        ):
            matches.append(candidate)
    return sorted(matches)


def _collect_gradle_properties(workspace: Path) -> dict[str, str]:
    props: dict[str, str] = {}
    for path in _iter_workspace_files(workspace, "gradle.properties"):
        for line in _read(path).splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = _PROPERTY_RE.match(stripped)
            if match:
                props[match.group(1)] = match.group(2).strip()
    for pattern in ("build.gradle", "build.gradle.kts", "*.gradle"):
        for path in _iter_workspace_files(workspace, pattern):
            text = _read(path)
            for match in _EXT_RE.finditer(text):
                props.setdefault(match.group(1), match.group(2))
    return props


def _toml_string(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("strictly", "prefer", "require"):
            if isinstance(value.get(key), str):
                return value[key]
    return ""


def _collect_version_catalog(workspace: Path) -> dict[str, tuple[str, str, str]]:
    catalog_path = workspace / "gradle" / "libs.versions.toml"
    if not catalog_path.is_file():
        return {}
    data = tomllib.loads(_read(catalog_path))
    versions = data.get("versions", {})
    libraries = data.get("libraries", {})
    aliases: dict[str, tuple[str, str, str]] = {}
    for alias, value in libraries.items():
        if not isinstance(value, dict):
            continue
        module = value.get("module")
        if not module and value.get("group") and value.get("name"):
            module = f"{value['group']}:{value['name']}"
        version: Any = value.get("version")
        if isinstance(version, dict) and version.get("ref"):
            version = versions.get(version["ref"])
        version = _toml_string(version)
        if module and version and ":" in module:
            group, artifact = str(module).split(":", 1)
            aliases[f"libs.{alias.replace('-', '.')}"] = (group, artifact, version)
    return aliases


def _resolve_gradle_version(
    raw: str,
    props: dict[str, str],
) -> tuple[str, str, list[str]]:
    text = raw.strip()
    warnings: list[str] = []

    def prop_value(key: str) -> str | None:
        candidates = [key]
        for prefix in (
            "rootProject.ext.",
            "rootProject.",
            "project.ext.",
            "project.",
            "ext.",
        ):
            if key.startswith(prefix):
                candidates.append(key[len(prefix):])
        for candidate in candidates:
            if candidate in props:
                return props[candidate]
        return None

    prop_match = re.fullmatch(r"\$\{?([A-Za-z0-9_.-]+)\}?", text)
    if prop_match:
        key = prop_match.group(1)
        value = prop_value(key)
        if value is not None:
            return value, "property", warnings
        warnings.append("unresolved_property")
        return "", "unknown", warnings
    for key, value in props.items():
        for ref in (
            key,
            f"rootProject.ext.{key}",
            f"rootProject.{key}",
            f"project.ext.{key}",
            f"project.{key}",
            f"ext.{key}",
        ):
            text = text.replace(f"${{{ref}}}", value)
            text = text.replace(f"${ref}", value)
    if re.search(r"\$\{?[A-Za-z0-9_.-]+\}?", text):
        warnings.append("unresolved_property")
        return "", "unknown", warnings
    return text, "literal", warnings


def _maven_purl(group: str, artifact: str, version: str) -> str:
    if not version:
        return f"pkg:maven/{group}/{artifact}"
    return make_purl("maven", f"{group}/{artifact}", version)


def _component(
    group: str,
    artifact: str,
    version: str,
    source: str,
    resolved_by: str,
    warnings: list[str] | None = None,
) -> StaticJavaComponent:
    warnings = warnings or []
    dynamic = bool(_DYNAMIC_VERSION_RE.match(version))
    confidence = "low" if dynamic or not version or version.startswith("$") else "medium"
    return StaticJavaComponent(
        name=artifact,
        version=version,
        type="library",
        purl=_maven_purl(group, artifact, version),
        resolved_by=resolved_by,
        metadata_confidence=confidence,
        version_source="dynamic" if dynamic else source,
        version_is_dynamic=dynamic,
        resolver_warnings=warnings,
    )


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _children_named(node: ET.Element | None, name: str) -> list[ET.Element]:
    if node is None:
        return []
    return [child for child in list(node) if _strip_ns(child.tag) == name]


def _first_child(node: ET.Element | None, name: str) -> ET.Element | None:
    children = _children_named(node, name)
    return children[0] if children else None


def _xml_text(node: ET.Element | None, path: str) -> str:
    found = node
    for part in path.split("/"):
        found = _first_child(found, part) if found is not None else None
        if found is None:
            break
    return (found.text or "").strip() if found is not None and found.text else ""


def _embedded_pom_coord(artifact_path: Path) -> tuple[str, str, str] | None:
    try:
        with zipfile.ZipFile(artifact_path) as archive:
            pom_names = [
                name
                for name in archive.namelist()
                if name.startswith("META-INF/maven/") and name.endswith("/pom.xml")
            ]
            if not pom_names:
                return None
            root = ET.fromstring(archive.read(pom_names[0]).decode("utf-8", errors="replace"))
    except Exception:
        return None
    parent = _first_child(root, "parent")
    group = _xml_text(root, "groupId") or _xml_text(parent, "groupId")
    artifact = _xml_text(root, "artifactId")
    version = _xml_text(root, "version") or _xml_text(parent, "version")
    return (group, artifact, version) if group and artifact and version else None


def _local_artifact_component(
    artifact_path: Path,
    diagnostics: list[dict[str, Any]],
) -> StaticJavaComponent:
    sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    embedded = _embedded_pom_coord(artifact_path)
    diagnostics.append({
        "resolver": "java",
        "stage": "static_gradle_fallback",
        "success": bool(embedded),
        "partial_reason": (
            "local_artifact_embedded_pom"
            if embedded
            else "local_artifact_filename_fallback"
        ),
        "file": str(artifact_path),
        "sha256": sha256,
    })
    if embedded:
        group, artifact, version = embedded
        return StaticJavaComponent(
            name=artifact,
            version=version,
            type="library",
            purl=_maven_purl(group, artifact, version),
            resolved_by="local_artifact",
            metadata_confidence="medium",
            version_source="embedded_pom",
            resolver_warnings=[],
        )
    return StaticJavaComponent(
        name=artifact_path.stem,
        version="",
        type="library",
        purl=f"pkg:generic/{artifact_path.stem}",
        resolved_by="local_artifact",
        metadata_confidence="low",
        version_source="local_artifact",
        resolver_warnings=[
            f"local_artifact_sha256:{sha256}",
            "local_artifact_no_embedded_pom",
        ],
    )


def _edge_for_component(item: StaticJavaComponent) -> TreeEdge:
    return TreeEdge(
        parent_purl=None,
        child_purl=item.purl,
        depth=0,
        relation_source="static_direct",
        child_resolved_by=item.resolved_by,
        child_metadata_confidence=item.metadata_confidence,
        child_version_source=item.version_source,
        child_version_is_dynamic=item.version_is_dynamic,
        child_resolver_warnings=item.resolver_warnings,
    )


def _dedup_components(
    components: list[StaticJavaComponent],
) -> list[StaticJavaComponent]:
    seen: set[str] = set()
    result: list[StaticJavaComponent] = []
    for item in components:
        if item.purl in seen:
            continue
        seen.add(item.purl)
        result.append(item)
    return result


def _parse_gradle(workspace: Path) -> StaticJavaResult:
    props = _collect_gradle_properties(workspace)
    catalog = _collect_version_catalog(workspace)
    components: list[StaticJavaComponent] = []
    diagnostics: list[dict[str, Any]] = []
    build_files = (
        _iter_workspace_files(workspace, "build.gradle")
        + _iter_workspace_files(workspace, "build.gradle.kts")
    )

    for path in build_files:
        text = _read(path)
        for apply_match in re.finditer(
            r"apply\s+from:\s*((?:file\s*\(\s*)?['\"][^'\"]+['\"]\s*\)?)",
            text,
        ):
            applied = _workspace_file(workspace, path, apply_match.group(1))
            if applied:
                text += "\n" + _read(applied)
            else:
                diagnostics.append({
                    "resolver": "java",
                    "stage": "static_gradle_fallback",
                    "success": False,
                    "partial_reason": "missing_applied_gradle_script",
                    "file": apply_match.group(1),
                })

        for match in _DEPENDENCY_RE.finditer(text):
            group, artifact, raw_version = match.groups()
            version, source, warnings = _resolve_gradle_version(raw_version, props)
            components.append(_component(
                group,
                artifact,
                version,
                source,
                "static_gradle",
                warnings,
            ))

        for alias, (group, artifact, version) in catalog.items():
            if re.search(rf"\b{re.escape(alias)}\b", text):
                components.append(_component(
                    group,
                    artifact,
                    version,
                    "version_catalog",
                    "static_gradle",
                ))

        for bom_match in re.finditer(
            r"(?:platform|enforcedPlatform|mavenBom)\s*\(\s*['\"]([^:'\"]+):([^:'\"]+):([^'\"]+)['\"]",
            text,
        ):
            group, artifact, raw_version = bom_match.groups()
            version, source, warnings = _resolve_gradle_version(raw_version, props)
            components.append(_component(
                group,
                artifact,
                version,
                "bom" if source == "literal" else source,
                "static_gradle",
                warnings,
            ))

        for file_match in re.finditer(
            r"files\s*\(\s*['\"]([^'\"]*(?:\*|\.jar|\.aar)[^'\"]*)['\"]\s*\)",
            text,
        ):
            raw_pattern = file_match.group(1)
            matches = (
                _safe_glob(workspace, path, raw_pattern)
                if "*" in raw_pattern
                else []
            )
            if not matches:
                artifact_path = _workspace_file(workspace, path, raw_pattern)
                matches = [artifact_path] if artifact_path else []
            for artifact_path in matches:
                if artifact_path.suffix.lower() in {".jar", ".aar"}:
                    components.append(_local_artifact_component(
                        artifact_path,
                        diagnostics,
                    ))

        for file_tree in re.finditer(r"fileTree\s*\(\s*dir:\s*['\"]([^'\"]+)['\"]", text):
            libs_dir = (path.parent / file_tree.group(1)).resolve()
            base = workspace.resolve()
            if libs_dir != base and base not in libs_dir.parents:
                continue
            for pattern in ("*.jar", "*.aar"):
                for artifact_path in sorted(libs_dir.glob(pattern)):
                    resolved_artifact_path = artifact_path.resolve()
                    if not _is_inside_workspace(workspace, resolved_artifact_path):
                        continue
                    components.append(_local_artifact_component(
                        resolved_artifact_path,
                        diagnostics,
                    ))

        for project_match in re.finditer(r"project\s*\(\s*['\"](:[^'\"]+)['\"]\s*\)", text):
            module_name = project_match.group(1).lstrip(":").replace(":", "-")
            components.append(StaticJavaComponent(
                name=module_name,
                version="",
                type="library",
                purl=f"pkg:generic/{module_name}",
                resolved_by="static_gradle",
                metadata_confidence="low",
                version_source="project_dependency",
                resolver_warnings=["missing_project_dependency"],
            ))
            diagnostics.append({
                "resolver": "java",
                "stage": "static_gradle_fallback",
                "success": False,
                "partial_reason": "missing_project_dependency",
                "module": project_match.group(1),
            })

    components = _dedup_components(components)
    edges = [_edge_for_component(item) for item in components]
    if components:
        diagnostics.append({
            "resolver": "java",
            "stage": "static_gradle_fallback",
            "success": True,
            "direct_dependencies": len(components),
            "versioned": len([item for item in components if item.version]),
            "versionless": len([item for item in components if not item.version]),
            "dynamic_versions": len([item for item in components if item.version_is_dynamic]),
            "local_artifacts": len([
                item for item in components if item.resolved_by == "local_artifact"
            ]),
        })
    return StaticJavaResult(components=components, edges=edges, diagnostics=diagnostics)


def _resolve_maven_property(value: str, props: dict[str, str]) -> tuple[str, str]:
    if not value:
        return "", "missing"
    text = value
    replaced = False
    for match in re.finditer(r"\$\{([^}]+)\}", value):
        key = match.group(1)
        if key in props:
            text = text.replace(match.group(0), props[key])
            replaced = True
    if replaced:
        return text, "property"
    if re.fullmatch(r"\$\{[^}]+}", value):
        return value, "unknown"
    return value, "literal"


def _parse_pom_root(pom: Path) -> ET.Element | None:
    try:
        return ET.fromstring(_read(pom))
    except ET.ParseError:
        return None


def _pom_identity(root: ET.Element) -> dict[str, str]:
    parent = _first_child(root, "parent")
    return {
        "project.groupId": _xml_text(root, "groupId") or _xml_text(parent, "groupId"),
        "project.artifactId": _xml_text(root, "artifactId"),
        "project.version": _xml_text(root, "version") or _xml_text(parent, "version"),
    }


def _collect_pom_properties(root: ET.Element) -> dict[str, str]:
    props = _pom_identity(root)
    props["pom.groupId"] = props["project.groupId"]
    props["pom.artifactId"] = props["project.artifactId"]
    props["pom.version"] = props["project.version"]
    props_node = _first_child(root, "properties")
    props.update({
        _strip_ns(child.tag): (child.text or "").strip()
        for child in (list(props_node) if props_node is not None else [])
    })
    return props


def _load_parent_props(
    pom: Path,
    root: ET.Element,
    workspace: Path,
    depth: int = 0,
) -> dict[str, str]:
    if depth >= 3:
        return {}
    parent = _first_child(root, "parent")
    if parent is None:
        return {}
    relative = _xml_text(parent, "relativePath") or "../pom.xml"
    parent_path = _resolve_workspace_path(workspace, pom, relative)
    if parent_path is None:
        return {}
    if not parent_path.is_file():
        return {}
    parent_root = _parse_pom_root(parent_path)
    if parent_root is None:
        return {}
    props = _load_parent_props(parent_path, parent_root, workspace, depth + 1)
    props.update(_collect_pom_properties(parent_root))
    return props


def _load_parent_managed_deps(
    pom: Path,
    root: ET.Element,
    workspace: Path,
    depth: int = 0,
) -> dict[tuple[str, str], tuple[str, str]]:
    if depth >= 3:
        return {}
    parent = _first_child(root, "parent")
    if parent is None:
        return {}
    relative = _xml_text(parent, "relativePath") or "../pom.xml"
    parent_path = _resolve_workspace_path(workspace, pom, relative)
    if parent_path is None or not parent_path.is_file():
        return {}
    parent_root = _parse_pom_root(parent_path)
    if parent_root is None:
        return {}
    parent_props = _load_parent_props(
        parent_path,
        parent_root,
        workspace,
        depth + 1,
    )
    parent_props.update(_collect_pom_properties(parent_root))
    managed = _load_parent_managed_deps(
        parent_path,
        parent_root,
        workspace,
        depth + 1,
    )
    managed.update(_collect_managed_deps(
        parent_root,
        parent_props,
        parent_path,
        workspace,
        depth + 1,
    ))
    return managed


def _find_local_pom_by_coords(
    workspace: Path,
    group: str,
    artifact: str,
    version: str,
) -> tuple[Path, ET.Element] | None:
    for candidate in _iter_workspace_files(workspace, "pom.xml"):
        root = _parse_pom_root(candidate)
        if root is None:
            continue
        props = _load_parent_props(candidate, root, workspace)
        props.update(_collect_pom_properties(root))
        candidate_group, _ = _resolve_maven_property(
            _xml_text(root, "groupId") or props.get("project.groupId", ""),
            props,
        )
        candidate_artifact, _ = _resolve_maven_property(
            _xml_text(root, "artifactId"),
            props,
        )
        candidate_version, _ = _resolve_maven_property(
            _xml_text(root, "version") or props.get("project.version", ""),
            props,
        )
        if (
            candidate_group == group
            and candidate_artifact == artifact
            and candidate_version == version
        ):
            return candidate, root
    return None


def _collect_managed_deps(
    root: ET.Element,
    props: dict[str, str],
    pom: Path,
    workspace: Path,
    depth: int = 0,
) -> dict[tuple[str, str], tuple[str, str]]:
    if depth >= 3:
        return {}
    managed: dict[tuple[str, str], tuple[str, str]] = {}
    dependency_management = _first_child(root, "dependencyManagement")
    managed_deps = _first_child(dependency_management, "dependencies")
    for dep in _children_named(managed_deps, "dependency"):
        group, _ = _resolve_maven_property(_xml_text(dep, "groupId"), props)
        artifact, _ = _resolve_maven_property(_xml_text(dep, "artifactId"), props)
        dep_type = _xml_text(dep, "type")
        scope = _xml_text(dep, "scope")
        version, source = _resolve_maven_property(_xml_text(dep, "version"), props)
        if dep_type == "pom" and scope == "import":
            bom_path: Path | None = None
            bom_root: ET.Element | None = None
            relative = _xml_text(dep, "relativePath")
            if relative:
                bom_path = _resolve_workspace_path(workspace, pom, relative)
                bom_root = (
                    _parse_pom_root(bom_path)
                    if bom_path is not None and bom_path.is_file()
                    else None
                )
            if bom_root is None and group and artifact and version:
                found = _find_local_pom_by_coords(
                    workspace,
                    group,
                    artifact,
                    version,
                )
                if found:
                    bom_path, bom_root = found
            if bom_root is not None and bom_path is not None:
                bom_props = props | _collect_pom_properties(bom_root)
                managed.update(_collect_managed_deps(
                    bom_root,
                    bom_props,
                    bom_path,
                    workspace,
                    depth + 1,
                ))
            continue
        if group and artifact and version:
            managed[(group, artifact)] = (
                version,
                "dependency_management" if source in {"literal", "property"} else source,
            )
    return managed


def _active_default_profile_dependency_containers(root: ET.Element) -> list[ET.Element]:
    containers: list[ET.Element] = []
    profiles = _first_child(root, "profiles")
    for profile in _children_named(profiles, "profile"):
        activation = _first_child(profile, "activation")
        if _xml_text(activation, "activeByDefault").lower() == "true":
            deps = _first_child(profile, "dependencies")
            if deps is not None:
                containers.append(deps)
    return containers


def _parse_maven(workspace: Path) -> StaticJavaResult:
    components: list[StaticJavaComponent] = []
    diagnostics: list[dict[str, Any]] = []
    for pom in _iter_workspace_files(workspace, "pom.xml"):
        root = _parse_pom_root(pom)
        if root is None:
            diagnostics.append({
                "resolver": "java",
                "stage": "static_maven_fallback",
                "success": False,
                "partial_reason": "pom_parse_failed",
                "file": str(pom),
            })
            continue
        props = _load_parent_props(pom, root, workspace)
        props.update(_collect_pom_properties(root))
        managed = _load_parent_managed_deps(pom, root, workspace)
        managed.update(_collect_managed_deps(root, props, pom, workspace))
        dependency_containers: list[ET.Element] = []
        root_dependencies = _first_child(root, "dependencies")
        if root_dependencies is not None:
            dependency_containers.append(root_dependencies)
        dependency_containers.extend(_active_default_profile_dependency_containers(root))

        for container in dependency_containers:
            for dep in _children_named(container, "dependency"):
                group, _ = _resolve_maven_property(_xml_text(dep, "groupId"), props)
                artifact, _ = _resolve_maven_property(_xml_text(dep, "artifactId"), props)
                version, source = _resolve_maven_property(_xml_text(dep, "version"), props)
                if not version and (group, artifact) in managed:
                    version, source = managed[(group, artifact)]
                if not group or not artifact:
                    continue
                warnings = [] if version else ["missing_version"]
                # Check after dependencyManagement. An explicit unresolved version
                # must not silently inherit a different managed version.
                if "${" in version:
                    version, source, warnings = "", "unknown", ["unresolved_property"]
                components.append(_component(
                    group,
                    artifact,
                    version,
                    source,
                    "static_maven",
                    warnings,
                ))

    components = _dedup_components(components)
    edges = [_edge_for_component(item) for item in components]
    if components:
        diagnostics.append({
            "resolver": "java",
            "stage": "static_maven_fallback",
            "success": True,
            "direct_dependencies": len(components),
            "versioned": len([item for item in components if item.version]),
            "versionless": len([item for item in components if not item.version]),
            "dynamic_versions": len([item for item in components if item.version_is_dynamic]),
        })
    return StaticJavaResult(components=components, edges=edges, diagnostics=diagnostics)


def parse_static_java_dependencies(workspace_dir: str) -> StaticJavaResult:
    workspace = Path(workspace_dir)
    gradle = _parse_gradle(workspace)
    maven = _parse_maven(workspace)
    components = _dedup_components(gradle.components + maven.components)
    return StaticJavaResult(
        components=components,
        edges=[_edge_for_component(item) for item in components],
        diagnostics=gradle.diagnostics + maven.diagnostics,
    )
