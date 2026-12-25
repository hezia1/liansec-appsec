"""Mobile dependency manifest parsers for iOS and Harmony ecosystems."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import quote

import json5
import yaml

from backend.services.dependency_graph_types import ExtractorDiagnostic

_MAX_MANIFEST_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class MobileSBOMComponent:
    """A mobile dependency component synthesized from lockfiles."""

    name: str
    version: str | None
    purl: str | None
    ecosystem: str
    package_type: str = "library"
    scope: str = "required"
    licenses: list[str] = field(default_factory=list)
    bom_ref: str | None = None
    properties: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class MobileDependencyEdge:
    """A dependency relationship discovered from a mobile manifest."""

    parent_purl: str | None
    child_purl: str
    depth: int
    relation_source: str
    child_resolved_by: str
    child_metadata_confidence: str
    child_version_source: str
    child_version_is_dynamic: bool = False
    child_resolver_warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class MobileSBOMResult:
    """Combined mobile dependency parse result."""

    components: list[MobileSBOMComponent] = field(default_factory=list)
    edges: list[MobileDependencyEdge] = field(default_factory=list)
    diagnostics: list[ExtractorDiagnostic] = field(default_factory=list)


def parse_mobile_dependencies(project_dir: str | Path) -> MobileSBOMResult:
    """Parse supported mobile dependency manifests."""

    root = Path(project_dir)
    from backend.services.mobile_hvigor_parser import parse_hvigor_profile

    partials = [
        _parse_swiftpm(root),
        _parse_cocoapods(root),
        _parse_carthage(root),
        _parse_ohpm(root),
        parse_hvigor_profile(root),
    ]
    components: list[MobileSBOMComponent] = []
    edges: list[MobileDependencyEdge] = []
    diagnostics: list[ExtractorDiagnostic] = []
    for partial in partials:
        components.extend(partial.components)
        edges.extend(partial.edges)
        diagnostics.extend(partial.diagnostics)

    return MobileSBOMResult(
        components=_dedupe_components(components),
        edges=_dedupe_edges(edges),
        diagnostics=diagnostics,
    )


def _parse_ohpm(root: Path) -> MobileSBOMResult:
    manifest_path = root / "oh-package.json5"
    lock_path = root / "oh-package-lock.json5"
    if not lock_path.is_file():
        if not manifest_path.is_file():
            return MobileSBOMResult()
        return _parse_ohpm_manifest_fallback(root, manifest_path)

    try:
        manifest = (
            _load_json5(manifest_path) if manifest_path.is_file() else {}
        )
        lock = _load_json5(lock_path)
        lockfile_version = lock.get("lockfileVersion")
        if lockfile_version != 3:
            return MobileSBOMResult(
                diagnostics=[
                    _diagnostic(
                        root=root,
                        language="harmony",
                        ecosystem="ohpm",
                        strategy="oh_package_lock",
                        success=False,
                        component_count=0,
                        edge_count=0,
                        partial_reason="unsupported_lockfile_version",
                        details={"lockfile_version": lockfile_version},
                    )
                ]
            )

        packages = (
            lock.get("packages")
            if isinstance(lock.get("packages"), dict)
            else {}
        )
        package_metadata_by_name = _ohpm_package_metadata_by_name(root)
        root_package = (
            packages.get("") if isinstance(packages.get(""), dict) else {}
        )
        components_by_name: dict[str, list[MobileSBOMComponent]] = {}
        components_by_name_version: dict[
            tuple[str, str], MobileSBOMComponent
        ] = {}
        components_by_package_key: dict[str, MobileSBOMComponent] = {}
        components_by_purl: dict[str, MobileSBOMComponent] = {}
        package_purls_by_key: dict[str, str] = {}
        local_seen = False

        for package_key, package_info in packages.items():
            if package_key == "" or not isinstance(package_info, dict):
                continue
            name = str(
                package_info.get("name")
                or _ohpm_name_from_package_key(package_key)
            )
            name = name.strip()
            if not name:
                continue

            raw_version = package_info.get("version")
            version = (
                str(raw_version).strip()
                if raw_version is not None
                else None
            )
            local_package = _is_ohpm_local_package(package_info)
            warnings = ["local_harmony_package"] if local_package else []
            if local_package:
                local_seen = True
                component_version = None
                purl = _ohpm_local_purl(name)
                confidence = "low"
                version_source = "local_path"
            else:
                component_version = version
                if not component_version:
                    continue
                purl = _ohpm_package_purl(name, component_version)
                confidence = (
                    "high" if package_info.get("integrity") else "medium"
                )
                version_source = "oh_package_lock"

            package_metadata = package_metadata_by_name.get(name, {})
            licenses = _licenses_from_value(
                package_info.get("license")
                or package_info.get("licenses")
                or package_metadata.get("license")
                or package_metadata.get("licenses")
            )
            license_source = None
            if package_info.get("license") or package_info.get("licenses"):
                license_source = "ohpm_lock_metadata"
            elif licenses:
                license_source = "ohpm_package_metadata"
            component = MobileSBOMComponent(
                name=name,
                version=component_version,
                purl=purl,
                ecosystem="ohpm",
                licenses=licenses,
                properties=_component_properties(
                    resolved_by="ohpm_lock",
                    metadata_confidence=confidence,
                    version_source=version_source,
                    mobile_ecosystem="ohpm",
                    resolver_warnings=warnings,
                    license_source=license_source,
                    license_confidence="high" if licenses else None,
                ),
            )
            components_by_name.setdefault(name, []).append(component)
            if component_version is not None:
                components_by_name_version[(name, component_version)] = (
                    component
                )
            components_by_package_key[str(package_key)] = component
            components_by_purl[purl] = component
            package_purls_by_key[str(package_key)] = purl

        edges: list[MobileDependencyEdge] = []
        for package_key, package_info in packages.items():
            if package_key == "" or not isinstance(package_info, dict):
                continue
            parent_purl = package_purls_by_key.get(str(package_key))
            if parent_purl is None:
                continue
            package_deps = _dependency_items(package_info.get("dependencies"))
            for child_name, child_spec in package_deps:
                child = _resolve_ohpm_dependency(
                    child_name=child_name,
                    child_spec=child_spec,
                    components_by_package_key=components_by_package_key,
                    components_by_name=components_by_name,
                    components_by_name_version=components_by_name_version,
                )
                if child is not None:
                    edges.append(_ohpm_edge(parent_purl, child, depth=1))

        direct_deps = dict(_dependency_items(manifest.get("dependencies")))
        direct_deps.update(_dependency_items(root_package.get("dependencies")))
        for child_name, child_spec in direct_deps.items():
            child = _resolve_ohpm_dependency(
                child_name=child_name,
                child_spec=child_spec,
                components_by_package_key=components_by_package_key,
                components_by_name=components_by_name,
                components_by_name_version=components_by_name_version,
            )
            if child is not None:
                edges.append(_ohpm_edge(None, child, depth=0))

        components = list(components_by_purl.values())
        diagnostics = [
            _diagnostic(
                root=root,
                language="harmony",
                ecosystem="ohpm",
                strategy="oh_package_lock",
                success=bool(components),
                component_count=len(components),
                edge_count=len(edges),
                partial_reason="syft_harmony_support_unverified",
            )
        ]
        if local_seen:
            diagnostics.append(
                _diagnostic(
                    root=root,
                    language="harmony",
                    ecosystem="ohpm",
                    strategy="oh_package_lock",
                    success=bool(components),
                    component_count=len(components),
                    edge_count=len(edges),
                    partial_reason="local_harmony_package",
                )
            )
        return MobileSBOMResult(
            components=components,
            edges=edges,
            diagnostics=diagnostics,
        )
    except Exception as exc:
        return MobileSBOMResult(
            diagnostics=[
                _diagnostic(
                    root=root,
                    language="harmony",
                    ecosystem="ohpm",
                    strategy="oh_package_lock",
                    success=False,
                    component_count=0,
                    edge_count=0,
                    error=str(exc),
                    partial_reason="parse_error",
                )
            ]
        )


def _parse_ohpm_manifest_fallback(
    root: Path,
    manifest_path: Path,
) -> MobileSBOMResult:
    try:
        manifest = _load_json5(manifest_path)
    except Exception as exc:
        return MobileSBOMResult(
            diagnostics=[
                _diagnostic(
                    root=root,
                    language="harmony",
                    ecosystem="ohpm",
                    strategy="oh_package_json5",
                    success=False,
                    component_count=0,
                    edge_count=0,
                    error=str(exc),
                    partial_reason="parse_error",
                )
            ]
        )

    dependency_items = _ohpm_manifest_dependency_items(manifest)
    if not dependency_items:
        return MobileSBOMResult(
            diagnostics=[
                _diagnostic(
                    root=root,
                    language="harmony",
                    ecosystem="ohpm",
                    strategy="oh_package_json5",
                    success=False,
                    component_count=0,
                    edge_count=0,
                    partial_reason="direct_deps_missing",
                    details={
                        "dependency_sections": _ohpm_dependency_section_counts(
                            manifest
                        )
                    },
                )
            ]
        )

    components: list[MobileSBOMComponent] = []
    edges: list[MobileDependencyEdge] = []
    for name, spec, scope in dependency_items:
        local_package = _is_ohpm_local_spec(spec)
        if local_package:
            local_meta = _load_ohpm_local_manifest(root, spec)
            version = local_meta.get("version") if local_meta else None
            purl = _ohpm_local_purl(name)
            confidence = "low"
            version_source = "oh_package_manifest" if version else "local_path"
            warnings = ["oh_package_lock_missing", "local_harmony_package"]
            licenses = _licenses_from_value(
                (local_meta or {}).get("license")
                or (local_meta or {}).get("licenses")
            )
        else:
            licenses = []
            version = _ohpm_spec_version(spec)
            if version is None:
                purl = _ohpm_unresolved_purl(name)
                confidence = "low"
                version_source = "unknown"
                warnings = ["oh_package_lock_missing", "version_unresolved"]
            else:
                purl = _ohpm_package_purl(name, version)
                confidence = "medium"
                version_source = "oh_package_manifest"
                warnings = ["oh_package_lock_missing"]

        component = MobileSBOMComponent(
            name=name,
            version=version,
            purl=purl,
            ecosystem="ohpm",
            scope=scope,
            licenses=licenses,
            properties=_component_properties(
                resolved_by="ohpm_manifest",
                metadata_confidence=confidence,
                version_source=version_source,
                mobile_ecosystem="ohpm",
                resolver_warnings=warnings,
                license_source=(
                    "oh_package_manifest" if licenses else None
                ),
                license_confidence="medium" if licenses else None,
            ),
        )
        components.append(component)
        edges.append(
            MobileDependencyEdge(
                parent_purl=None,
                child_purl=purl,
                depth=0,
                relation_source="ohpm_manifest",
                child_resolved_by="ohpm_manifest",
                child_metadata_confidence=confidence,
                child_version_source=version_source,
                child_version_is_dynamic=version is None and not local_package,
                child_resolver_warnings=warnings,
            )
        )

    return MobileSBOMResult(
        components=components,
        edges=edges,
        diagnostics=[
            _diagnostic(
                root=root,
                language="harmony",
                ecosystem="ohpm",
                strategy="oh_package_json5",
                success=True,
                component_count=len(components),
                edge_count=len(edges),
                partial_reason="oh_package_lock_missing_static_fallback_used",
                details={
                    "dependency_sections": _ohpm_dependency_section_counts(
                        manifest
                    )
                },
            )
        ],
    )


def _ohpm_package_purl(name: str, version: str) -> str:
    package_name = _safe_purl_part(name)
    package_version = _safe_purl_part(version)
    return f"pkg:generic/ohpm/{package_name}@{package_version}"


def _ohpm_unresolved_purl(name: str) -> str:
    return f"pkg:generic/ohpm/{_safe_purl_part(name)}"


def _ohpm_local_purl(name: str) -> str:
    return f"pkg:generic/ohpm-local/{_safe_purl_part(name)}"


def _load_json5(path: Path) -> dict[str, Any]:
    loaded = json5.loads(_read_text(path))
    if not isinstance(loaded, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return loaded


def _licenses_from_value(value: Any) -> list[str]:
    licenses: list[str] = []

    def add(candidate: Any) -> None:
        text = str(candidate or "").strip()
        if not text or text.lower() in {"unknown", "noassertion"}:
            return
        if text not in licenses:
            licenses.append(text)

    if isinstance(value, str):
        add(value)
    elif isinstance(value, dict):
        for key in ("type", "id", "name", "license"):
            if key in value:
                add(value.get(key))
    elif isinstance(value, list):
        for item in value:
            for license_id in _licenses_from_value(item):
                add(license_id)
    return licenses


def _is_ohpm_local_package(package_info: dict[str, Any]) -> bool:
    registry_type = str(package_info.get("registryType") or "").strip().lower()
    resolved = str(package_info.get("resolved") or "").strip()
    version = str(package_info.get("version") or "").strip()
    return (
        registry_type == "local"
        or resolved.startswith("file:")
        or version.startswith("file:")
    )


def _is_ohpm_local_spec(spec: str) -> bool:
    cleaned = spec.strip().lower()
    return cleaned.startswith(("file:", "./", "../"))


def _load_ohpm_local_manifest(root: Path, spec: str) -> dict[str, Any] | None:
    cleaned = spec.strip()
    if cleaned.startswith("file:"):
        cleaned = cleaned[5:]
    if not cleaned or cleaned.startswith(("http://", "https://")):
        return None
    package_root = (root / cleaned).resolve()
    root_resolved = root.resolve()
    workspace_resolved = root_resolved.parent
    try:
        package_root.relative_to(root_resolved)
    except ValueError:
        try:
            package_root.relative_to(workspace_resolved)
        except ValueError:
            return None
    manifest = package_root / "oh-package.json5"
    if not manifest.is_file():
        return None
    try:
        return _load_json5(manifest)
    except Exception:
        return None


def _ohpm_package_metadata_by_name(root: Path) -> dict[str, dict[str, Any]]:
    metadata: dict[str, dict[str, Any]] = {}
    for base in (root / "oh_modules", root / "oh_modules" / ".ohpm"):
        if not base.is_dir():
            continue
        for manifest in base.rglob("oh-package.json5"):
            try:
                item = _load_json5(manifest)
            except Exception:
                continue
            name = str(item.get("name") or "").strip()
            if name and name not in metadata:
                metadata[name] = item
    return metadata


def _ohpm_manifest_dependency_items(
    manifest: dict[str, Any],
) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    for section, scope in (
        ("dependencies", "required"),
        ("dynamicDependencies", "required"),
        ("devDependencies", "optional"),
        ("peerDependencies", "optional"),
    ):
        for name, spec in _dependency_items(manifest.get(section)):
            items.append((name, spec, scope))
    return items


def _ohpm_dependency_section_counts(
    manifest: dict[str, Any],
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for section in (
        "dependencies",
        "dynamicDependencies",
        "devDependencies",
        "peerDependencies",
    ):
        section_items = _dependency_items(manifest.get(section))
        if section_items:
            counts[section] = len(section_items)
    return counts


def _ohpm_name_from_package_key(package_key: str) -> str:
    if package_key.startswith("@"):
        scope, _, remainder = package_key[1:].partition("/")
        package_name, _, _ = remainder.rpartition("@")
        if scope and package_name:
            return f"@{scope}/{package_name}"
    name, _, _ = package_key.partition("@")
    return name


def _dependency_items(dependencies: Any) -> list[tuple[str, str]]:
    if not isinstance(dependencies, dict):
        return []
    items: list[tuple[str, str]] = []
    for name, spec in dependencies.items():
        child_name = str(name).strip()
        if child_name:
            items.append((child_name, str(spec or "").strip()))
    return items


def _resolve_ohpm_dependency(
    *,
    child_name: str,
    child_spec: str,
    components_by_package_key: dict[str, MobileSBOMComponent],
    components_by_name: dict[str, list[MobileSBOMComponent]],
    components_by_name_version: dict[tuple[str, str], MobileSBOMComponent],
) -> MobileSBOMComponent | None:
    exact_key = f"{child_name}@{child_spec}"
    child = components_by_package_key.get(exact_key)
    if child is not None:
        return child

    normalised_version = _ohpm_spec_version(child_spec)
    if normalised_version is not None:
        child = components_by_name_version.get(
            (child_name, normalised_version)
        )
        if child is not None:
            return child

    candidates = components_by_name.get(child_name, [])
    if len(candidates) == 1:
        return candidates[0]
    return None


def _ohpm_spec_version(spec: str) -> str | None:
    cleaned = spec.strip()
    if cleaned.startswith(("^", "~", "=")):
        cleaned = cleaned[1:].strip()
    if re.fullmatch(r"\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?", cleaned):
        return cleaned
    return None


def _ohpm_edge(
    parent_purl: str | None,
    child: MobileSBOMComponent,
    *,
    depth: int,
) -> MobileDependencyEdge:
    warnings = _component_warnings(child)
    return MobileDependencyEdge(
        parent_purl=parent_purl,
        child_purl=child.purl or "",
        depth=depth,
        relation_source="ohpm_lock",
        child_resolved_by="ohpm_lock",
        child_metadata_confidence=_component_confidence(child),
        child_version_source=child.properties["liansec:version_source"],
        child_resolver_warnings=warnings,
    )


def _read_text(path: Path) -> str:
    with path.open("rb") as handle:
        data = handle.read(_MAX_MANIFEST_BYTES + 1)
    if len(data) > _MAX_MANIFEST_BYTES:
        raise ValueError(f"{path.name} exceeds 2MB parser limit")
    return data.decode("utf-8")


def _safe_purl_part(value: str) -> str:
    return quote(value.strip(), safe="./_-")


def _component_properties(
    *,
    resolved_by: str,
    metadata_confidence: str,
    version_source: str,
    mobile_ecosystem: str,
    resolver_warnings: list[str] | None = None,
    license_source: str | None = None,
    license_confidence: str | None = None,
    license_resolver_warning: str | None = None,
) -> dict[str, str]:
    properties = {
        "liansec:resolved_by": resolved_by,
        "liansec:metadata_confidence": metadata_confidence,
        "liansec:version_source": version_source,
        "liansec:mobile_ecosystem": mobile_ecosystem,
    }
    if resolver_warnings:
        properties["liansec:resolver_warnings"] = ",".join(resolver_warnings)
    if license_source:
        properties["liansec:license_source"] = license_source
    if license_confidence:
        properties["liansec:license_confidence"] = license_confidence
    if license_resolver_warning:
        properties["liansec:license_resolver_warning"] = (
            license_resolver_warning
        )
    return properties


def _diagnostic(
    *,
    root: Path,
    ecosystem: str,
    strategy: str,
    success: bool,
    component_count: int,
    edge_count: int,
    error: str | None = None,
    partial_reason: str | None = None,
    details: dict[str, Any] | None = None,
    language: str = "ios",
) -> ExtractorDiagnostic:
    return ExtractorDiagnostic(
        language=language,
        ecosystem=ecosystem,
        project_dir=str(root),
        strategy=strategy,
        success=success,
        edge_count=edge_count,
        component_count=component_count,
        error=error,
        partial_reason=partial_reason,
        details=details or {},
    )


def _dedupe_components(
    components: list[MobileSBOMComponent],
) -> list[MobileSBOMComponent]:
    by_purl: dict[str, MobileSBOMComponent] = {}
    for component in components:
        if component.purl is None:
            continue
        existing = by_purl.get(component.purl)
        if existing is None:
            by_purl[component.purl] = component
            continue
        component_rank = _confidence_rank(_component_confidence(component))
        existing_rank = _confidence_rank(_component_confidence(existing))
        if (
            existing.version is None
            and component.version is not None
            and component_rank >= existing_rank
        ):
            by_purl[component.purl] = component
        elif component_rank > existing_rank:
            by_purl[component.purl] = component
    return list(by_purl.values())


def _dedupe_edges(
    edges: list[MobileDependencyEdge],
) -> list[MobileDependencyEdge]:
    by_key: dict[tuple[str | None, str, str], MobileDependencyEdge] = {}
    for edge in edges:
        key = (edge.parent_purl, edge.child_purl, edge.relation_source)
        existing = by_key.get(key)
        if existing is None or _confidence_rank(
            edge.child_metadata_confidence
        ) > _confidence_rank(
            existing.child_metadata_confidence
        ):
            by_key[key] = edge
    return list(by_key.values())


def _confidence_rank(confidence: str) -> int:
    return {"low": 1, "medium": 2, "high": 3}.get(confidence, 0)


def _component_confidence(component: MobileSBOMComponent) -> str:
    return component.properties.get("liansec:metadata_confidence", "")


def _component_warnings(component: MobileSBOMComponent) -> list[str]:
    warnings = component.properties.get("liansec:resolver_warnings", "")
    if not warnings:
        return []
    return [warning for warning in warnings.split(",") if warning]


def _parse_swiftpm(root: Path) -> MobileSBOMResult:
    resolved_path = root / "Package.resolved"
    package_swift_path = root / "Package.swift"
    if not resolved_path.is_file() and not package_swift_path.is_file():
        return MobileSBOMResult()

    try:
        package_swift = _read_optional_text(package_swift_path)
        direct_urls = _swiftpm_direct_urls(package_swift)
        local_packages = _swiftpm_local_path_components(package_swift)
        resolved = (
            json.loads(_read_text(resolved_path))
            if resolved_path.is_file()
            else {}
        )
        pins = (
            resolved.get("pins")
            or resolved.get("object", {}).get("pins")
            or []
        )
        components: list[MobileSBOMComponent] = []
        edges: list[MobileDependencyEdge] = []
        partial_reason = "flat_lockfile" if pins and not direct_urls else None
        direct_match_seen = False

        for pin in pins:
            name = str(pin.get("identity") or pin.get("package") or "").strip()
            if not name:
                continue
            location = str(
                pin.get("location") or pin.get("repositoryURL") or ""
            ).strip()
            state = (
                pin.get("state") if isinstance(pin.get("state"), dict) else {}
            )
            version = state.get("version")
            revision = state.get("revision")
            version_value = str(version or revision or "").strip()
            if not version_value:
                continue

            revision_only = version is None and revision is not None
            direct = (
                _normalise_repo_url(location) in direct_urls
                if location
                else False
            )
            direct_match_seen = direct_match_seen or direct
            confidence = (
                "low" if revision_only else "high" if direct else "medium"
            )
            version_source = "revision" if revision_only else "literal"
            warnings = ["revision_only_dependency"] if revision_only else []
            if revision_only:
                partial_reason = "revision_only_dependency"

            purl_name = _safe_purl_part(name)
            purl_version = _safe_purl_part(version_value)
            purl = f"pkg:swift/{purl_name}@{purl_version}"
            components.append(
                MobileSBOMComponent(
                    name=name,
                    version=version_value,
                    purl=purl,
                    ecosystem="swiftpm",
                    properties=_component_properties(
                        resolved_by="swiftpm_lock",
                        metadata_confidence=confidence,
                        version_source=version_source,
                        mobile_ecosystem="swiftpm",
                        resolver_warnings=warnings,
                    ),
                )
            )
            edges.append(
                MobileDependencyEdge(
                    parent_purl=None,
                    child_purl=purl,
                    depth=0,
                    relation_source="swiftpm_lock",
                    child_resolved_by="swiftpm_lock",
                    child_metadata_confidence=confidence,
                    child_version_source=version_source,
                    child_resolver_warnings=warnings,
                )
            )

        if (
            pins
            and direct_urls
            and not direct_match_seen
            and partial_reason is None
        ):
            partial_reason = "flat_lockfile"

        for component in local_packages:
            components.append(component)
            edges.append(
                MobileDependencyEdge(
                    parent_purl=None,
                    child_purl=component.purl or "",
                    depth=0,
                    relation_source="swiftpm_manifest",
                    child_resolved_by="swiftpm_manifest",
                    child_metadata_confidence="low",
                    child_version_source="local_path",
                    child_resolver_warnings=["local_swift_package"],
                )
            )
            partial_reason = "local_swift_package"

        return MobileSBOMResult(
            components=components,
            edges=edges,
            diagnostics=[
                _diagnostic(
                    root=root,
                    ecosystem="swiftpm",
                    strategy="package_resolved",
                    success=True,
                    component_count=len(components),
                    edge_count=len(edges),
                    partial_reason=partial_reason,
                )
            ],
        )
    except Exception as exc:
        return MobileSBOMResult(
            diagnostics=[
                _diagnostic(
                    root=root,
                    ecosystem="swiftpm",
                    strategy="package_resolved",
                    success=False,
                    component_count=0,
                    edge_count=0,
                    error=str(exc),
                )
            ]
        )


def _read_optional_text(path: Path) -> str:
    if not path.is_file():
        return ""
    return _read_text(path)


def _swiftpm_direct_urls(package_swift: str) -> set[str]:
    urls = [
        match.group(1)
        for args in _swiftpm_package_args(package_swift)
        if (
            match := re.search(r"\burl:\s*\"([^\"]+)\"", args)
        )
    ]
    return {_normalise_repo_url(url) for url in urls}


def _swiftpm_local_path_components(
    package_swift: str,
) -> list[MobileSBOMComponent]:
    components: list[MobileSBOMComponent] = []
    for args in _swiftpm_package_args(package_swift):
        path_match = re.search(r"\bpath:\s*\"([^\"]+)\"", args)
        if not path_match:
            continue

        raw_path = path_match.group(1).strip()
        if not raw_path:
            continue
        name_match = re.search(r"\bname:\s*\"([^\"]+)\"", args)
        name = (
            name_match.group(1).strip()
            if name_match
            else Path(raw_path.rstrip("/")).name
        )
        if not name:
            continue
        components.append(
            MobileSBOMComponent(
                name=name,
                version=None,
                purl=f"pkg:generic/swiftpm-local/{_safe_purl_part(name)}",
                ecosystem="swiftpm",
                properties=_component_properties(
                    resolved_by="swiftpm_manifest",
                    metadata_confidence="low",
                    version_source="local_path",
                    mobile_ecosystem="swiftpm",
                    resolver_warnings=["local_swift_package"],
                ),
            )
        )
    return components


def _swiftpm_package_args(package_swift: str) -> list[str]:
    return [
        match.group(1)
        for match in re.finditer(
            r"\.package\s*\((.*?)\)",
            package_swift,
            flags=re.DOTALL,
        )
    ]


def _normalise_repo_url(url: str) -> str:
    normalised = url.strip().lower()
    if normalised.endswith(".git"):
        normalised = normalised[:-4]
    return normalised.rstrip("/")


def _parse_cocoapods(root: Path) -> MobileSBOMResult:
    lock_path = root / "Podfile.lock"
    if not lock_path.is_file():
        return _parse_cocoapods_manifest_fallback(root)

    try:
        lock = yaml.safe_load(_read_text(lock_path)) or {}
        podspecs_by_name = _parse_podspecs(
            _iter_podspec_paths(root, include_generated=True)
        )
        pods = lock.get("PODS") or []
        dependencies = lock.get("DEPENDENCIES") or []
        components_by_name: dict[str, MobileSBOMComponent] = {}
        edges: list[MobileDependencyEdge] = []
        partial_reason = None

        for entry in pods:
            if isinstance(entry, str):
                component = _cocoapods_component(entry, lock_path, [])
                if component:
                    component = _apply_podspec_license_metadata(
                        component,
                        podspecs_by_name.get(component.name),
                    )
                    components_by_name[component.name] = component
            elif isinstance(entry, dict):
                for parent_spec, child_specs in entry.items():
                    component = _cocoapods_component(
                        str(parent_spec),
                        lock_path,
                        ["cocoapods_subspec_or_nested_dependency"],
                    )
                    if not component:
                        continue
                    component = _apply_podspec_license_metadata(
                        component,
                        podspecs_by_name.get(component.name),
                    )
                    components_by_name[component.name] = component
                    partial_reason = "cocoapods_subspec_or_nested_dependency"
                    for child_spec in child_specs or []:
                        child_name, _ = _parse_cocoapods_spec(str(child_spec))
                        child_component = components_by_name.get(child_name)
                        if child_component is None:
                            child_component = _cocoapods_component(
                                str(child_spec),
                                lock_path,
                                [],
                            )
                            if child_component is None:
                                continue
                            child_component = _apply_podspec_license_metadata(
                                child_component,
                                podspecs_by_name.get(child_component.name),
                            )
                            components_by_name[
                                child_component.name
                            ] = child_component
                        child_confidence = _component_confidence(
                            child_component
                        )
                        child_version_source = child_component.properties[
                            "liansec:version_source"
                        ]
                        edges.append(
                            MobileDependencyEdge(
                                parent_purl=component.purl,
                                child_purl=child_component.purl,
                                depth=1,
                                relation_source="cocoapods_lock",
                                child_resolved_by="cocoapods_lock",
                                child_metadata_confidence=child_confidence,
                                child_version_source=child_version_source,
                            )
                        )

        for dependency in dependencies:
            dependency_name, _ = _parse_cocoapods_spec(str(dependency))
            component = components_by_name.get(dependency_name)
            if component is None:
                continue
            edges.append(
                MobileDependencyEdge(
                    parent_purl=None,
                    child_purl=component.purl,
                    depth=0,
                    relation_source="cocoapods_lock",
                    child_resolved_by="cocoapods_lock",
                    child_metadata_confidence=_component_confidence(component),
                    child_version_source=component.properties[
                        "liansec:version_source"
                    ],
                )
            )

        components = list(components_by_name.values())
        return MobileSBOMResult(
            components=components,
            edges=edges,
            diagnostics=[
                _diagnostic(
                    root=root,
                    ecosystem="cocoapods",
                    strategy="podfile_lock",
                    success=True,
                    component_count=len(components),
                    edge_count=len(edges),
                    partial_reason=partial_reason,
                )
            ],
        )
    except Exception as exc:
        return MobileSBOMResult(
            diagnostics=[
                _diagnostic(
                    root=root,
                    ecosystem="cocoapods",
                    strategy="podfile_lock",
                    success=False,
                    component_count=0,
                    edge_count=0,
                    error=str(exc),
                )
            ]
        )


def _parse_cocoapods_manifest_fallback(root: Path) -> MobileSBOMResult:
    """Parse CocoaPods manifests when Podfile.lock is missing.

    This is intentionally conservative: it creates inventory and direct-edge
    evidence from Podfile/podspec declarations, while marking every component
    as manifest-derived because exact resolver output is unavailable.
    """
    podfile_path = root / "Podfile"
    podspec_paths = _iter_podspec_paths(root)
    if not podfile_path.is_file() and not podspec_paths:
        return MobileSBOMResult()

    try:
        components_by_name: dict[str, MobileSBOMComponent] = {}
        edges: list[MobileDependencyEdge] = []
        podspecs_by_name = _parse_podspecs(podspec_paths)
        root_resolved = root.resolve()

        if podfile_path.is_file():
            podfile_text = _read_text(podfile_path)
            for declaration in _podfile_declarations(podfile_text):
                spec_meta = None
                if declaration["path"]:
                    podspec_path = _resolve_podfile_podspec_path(
                        root,
                        root_resolved,
                        declaration["path"],
                    )
                    if podspec_path is not None:
                        spec_meta = _parse_podspec_file(podspec_path)
                if spec_meta is None:
                    spec_meta = podspecs_by_name.get(declaration["name"])
                component = _cocoapods_manifest_component(
                    declaration["name"],
                    declaration["version"]
                    or (spec_meta or {}).get("version"),
                    version_source=(
                        "podfile_manifest"
                        if declaration["version"]
                        else "podspec_manifest"
                        if spec_meta and spec_meta.get("version")
                        else "unknown"
                    ),
                    licenses=(spec_meta or {}).get("licenses") or [],
                    license_source=(
                        "podspec_metadata"
                        if (spec_meta or {}).get("licenses")
                        else None
                    ),
                    license_confidence=(
                        "high" if (spec_meta or {}).get("licenses") else None
                    ),
                )
                _merge_component_by_name(components_by_name, component)
                _append_manifest_root_edge(edges, component)
                if spec_meta:
                    _append_podspec_dependencies(
                        edges,
                        components_by_name,
                        component,
                        spec_meta.get("dependencies", []),
                    )

            for name in _podfile_podspec_function_names(podfile_text):
                spec_meta = podspecs_by_name.get(name)
                component = _cocoapods_manifest_component(
                    name,
                    (spec_meta or {}).get("version"),
                    version_source=(
                        "podspec_manifest"
                        if spec_meta and spec_meta.get("version")
                        else "unknown"
                    ),
                    licenses=(spec_meta or {}).get("licenses") or [],
                    license_source=(
                        "podspec_metadata"
                        if (spec_meta or {}).get("licenses")
                        else None
                    ),
                    license_confidence=(
                        "high" if (spec_meta or {}).get("licenses") else None
                    ),
                )
                _merge_component_by_name(components_by_name, component)
                _append_manifest_root_edge(edges, component)
                if spec_meta:
                    _append_podspec_dependencies(
                        edges,
                        components_by_name,
                        component,
                        spec_meta.get("dependencies", []),
                    )

        for spec_meta in podspecs_by_name.values():
            component = _cocoapods_manifest_component(
                spec_meta["name"],
                spec_meta.get("version"),
                version_source=(
                    "podspec_manifest"
                    if spec_meta.get("version")
                    else "unknown"
                ),
                licenses=spec_meta.get("licenses") or [],
                license_source=(
                    "podspec_metadata" if spec_meta.get("licenses") else None
                ),
                license_confidence=(
                    "high" if spec_meta.get("licenses") else None
                ),
            )
            _merge_component_by_name(components_by_name, component)
            _append_podspec_dependencies(
                edges,
                components_by_name,
                component,
                spec_meta.get("dependencies", []),
            )

        components = list(components_by_name.values())
        return MobileSBOMResult(
            components=components,
            edges=_dedupe_edges(edges),
            diagnostics=[
                _diagnostic(
                    root=root,
                    ecosystem="cocoapods",
                    strategy="podfile_static_fallback",
                    success=bool(components),
                    component_count=len(components),
                    edge_count=len(edges),
                    partial_reason=(
                        "podfile_lock_missing_static_fallback_used"
                        if components
                        else "podfile_lock_missing_no_parseable_dependencies"
                    ),
                )
            ],
        )
    except Exception as exc:
        return MobileSBOMResult(
            diagnostics=[
                _diagnostic(
                    root=root,
                    ecosystem="cocoapods",
                    strategy="podfile_static_fallback",
                    success=False,
                    component_count=0,
                    edge_count=0,
                    error=str(exc),
                    partial_reason="parse_error",
                )
            ]
        )


def _cocoapods_component(
    spec: str,
    lock_path: Path,
    warnings: list[str],
) -> MobileSBOMComponent | None:
    name, version = _parse_cocoapods_spec(spec)
    if not name:
        return None
    purl_version = version or "unknown"
    confidence = "high" if not warnings else "medium"
    version_source = "podfile_lock" if version else "unknown"
    safe_name = _safe_purl_part(name)
    safe_version = _safe_purl_part(purl_version)
    purl = f"pkg:cocoapods/{safe_name}@{safe_version}"
    return MobileSBOMComponent(
        name=name,
        version=version,
        purl=purl,
        ecosystem="cocoapods",
        properties=_component_properties(
            resolved_by="cocoapods_lock",
            metadata_confidence=confidence,
            version_source=version_source,
            mobile_ecosystem="cocoapods",
            resolver_warnings=warnings,
        ),
    )


def _cocoapods_manifest_component(
    name: str,
    version: str | None,
    *,
    version_source: str,
    licenses: list[str] | None = None,
    license_source: str | None = None,
    license_confidence: str | None = None,
) -> MobileSBOMComponent:
    warnings = ["podfile_lock_missing"]
    if not version:
        warnings.append("version_unresolved")
    confidence = "medium" if version else "low"
    purl_version = version or "unknown"
    safe_name = _safe_purl_part(name)
    safe_version = _safe_purl_part(purl_version)
    return MobileSBOMComponent(
        name=name,
        version=version,
        purl=f"pkg:cocoapods/{safe_name}@{safe_version}",
        ecosystem="cocoapods",
        licenses=licenses or [],
        properties=_component_properties(
            resolved_by="cocoapods_manifest",
            metadata_confidence=confidence,
            version_source=version_source,
            mobile_ecosystem="cocoapods",
            resolver_warnings=warnings,
            license_source=license_source,
            license_confidence=license_confidence,
        ),
    )


def _apply_podspec_license_metadata(
    component: MobileSBOMComponent,
    spec_meta: dict[str, Any] | None,
) -> MobileSBOMComponent:
    licenses = (spec_meta or {}).get("licenses") or []
    if not licenses:
        return component
    properties = dict(component.properties)
    properties["liansec:license_source"] = "podspec_metadata"
    properties["liansec:license_confidence"] = "high"
    return replace(component, licenses=list(licenses), properties=properties)


def _merge_component_by_name(
    components_by_name: dict[str, MobileSBOMComponent],
    component: MobileSBOMComponent,
) -> MobileSBOMComponent:
    existing = components_by_name.get(component.name)
    if existing is None:
        components_by_name[component.name] = component
        return component
    if existing.version is None and component.version is not None:
        components_by_name[component.name] = component
        return component
    return existing


def _append_manifest_root_edge(
    edges: list[MobileDependencyEdge],
    component: MobileSBOMComponent,
) -> None:
    edges.append(_cocoapods_manifest_edge(None, component, depth=0))


def _append_podspec_dependencies(
    edges: list[MobileDependencyEdge],
    components_by_name: dict[str, MobileSBOMComponent],
    parent: MobileSBOMComponent,
    dependencies: list[tuple[str, str | None]],
) -> None:
    for child_name, child_version in dependencies:
        child_version_source = (
            "podspec_constraint" if child_version else "unknown"
        )
        child = _cocoapods_manifest_component(
            child_name,
            child_version,
            version_source=child_version_source,
        )
        child = _merge_component_by_name(components_by_name, child)
        edges.append(_cocoapods_manifest_edge(parent.purl, child, depth=1))


def _cocoapods_manifest_edge(
    parent_purl: str | None,
    child: MobileSBOMComponent,
    *,
    depth: int,
) -> MobileDependencyEdge:
    return MobileDependencyEdge(
        parent_purl=parent_purl,
        child_purl=child.purl or "",
        depth=depth,
        relation_source="cocoapods_manifest",
        child_resolved_by="cocoapods_manifest",
        child_metadata_confidence=_component_confidence(child),
        child_version_source=child.properties["liansec:version_source"],
        child_resolver_warnings=_component_warnings(child),
    )


def _iter_podspec_paths(
    root: Path,
    *,
    include_generated: bool = False,
) -> list[Path]:
    paths: list[Path] = []
    skip = {
        ".build",
        ".git",
        ".gradle",
        "build",
        "Carthage",
        "DerivedData",
        "node_modules",
        "Pods",
    }
    patterns = ("*.podspec", "*.podspec.json")
    for pattern in patterns:
        for path in root.rglob(pattern):
            if _skip_podspec_path(path, skip, include_generated):
                continue
            paths.append(path)
    return sorted(paths)


def _skip_podspec_path(
    path: Path,
    skip: set[str],
    include_generated: bool,
) -> bool:
    parts = path.parts
    if include_generated and "Pods" in parts and "Local Podspecs" in parts:
        return False
    return any(part in skip or part.startswith(".") for part in parts)


def _parse_podspecs(paths: list[Path]) -> dict[str, dict[str, Any]]:
    parsed: dict[str, dict[str, Any]] = {}
    for path in paths:
        item = _parse_podspec_file(path)
        if not item:
            continue
        parsed[item["name"]] = item
    return parsed


def _resolve_podfile_podspec_path(
    root: Path,
    root_resolved: Path,
    declaration_path: str | None,
) -> Path | None:
    if not declaration_path:
        return None
    path = (root / declaration_path).resolve()
    try:
        path.relative_to(root_resolved)
    except ValueError:
        return None
    return path


def _parse_podspec_file(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    if path.name.endswith(".podspec.json"):
        return _parse_podspec_json_file(path)
    text = _strip_ruby_comments(_read_text(path))
    name_match = re.search(r"\b\w+\.name\s*=\s*['\"]([^'\"]+)['\"]", text)
    if not name_match:
        return None
    version_match = re.search(
        r"\b\w+\.version\s*=\s*['\"]([^'\"]+)['\"]",
        text,
    )
    dependencies: list[tuple[str, str | None]] = []
    for match in re.finditer(
        r"\b\w+\.dependency\s+['\"]([^'\"]+)['\"]"
        r"(?:\s*,\s*['\"]([^'\"]+)['\"])?",
        text,
    ):
        dep_name = match.group(1).split("/", 1)[0].strip()
        dep_version = _manifest_version_from_constraint(match.group(2) or "")
        if dep_name:
            dependencies.append((dep_name, dep_version))
    return {
        "name": name_match.group(1).strip(),
        "version": (
            version_match.group(1).strip() if version_match else None
        ),
        "licenses": _podspec_licenses(text),
        "dependencies": dependencies,
        "path": str(path),
    }


def _parse_podspec_json_file(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(_read_text(path))
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    name = str(data.get("name") or "").strip()
    if not name:
        return None
    dependencies: list[tuple[str, str | None]] = []
    raw_dependencies = data.get("dependencies")
    if isinstance(raw_dependencies, dict):
        for dep_name, dep_constraint in raw_dependencies.items():
            child_name = str(dep_name).split("/", 1)[0].strip()
            dep_version = _manifest_version_from_constraint(
                str(dep_constraint or "")
            )
            if child_name:
                dependencies.append((child_name, dep_version))
    return {
        "name": name,
        "version": str(data.get("version") or "").strip() or None,
        "licenses": _licenses_from_value(
            data.get("license") or data.get("licenses")
        ),
        "dependencies": dependencies,
        "path": str(path),
    }


def _podspec_licenses(text: str) -> list[str]:
    direct_match = re.search(
        r"\b\w+\.license\s*=\s*['\"]([^'\"]+)['\"]",
        text,
    )
    if direct_match:
        return _licenses_from_value(direct_match.group(1))

    hash_match = re.search(
        r"\b\w+\.license\s*=\s*\{(?P<body>.*?)\}",
        text,
        flags=re.DOTALL,
    )
    if not hash_match:
        return []
    body = hash_match.group("body")
    type_match = re.search(
        r"(?::type|type:)\s*(?:=>\s*)?['\"]([^'\"]+)['\"]",
        body,
    )
    if type_match:
        return _licenses_from_value(type_match.group(1))
    return []


def _strip_ruby_comments(text: str) -> str:
    return "\n".join(
        line
        for line in text.splitlines()
        if not line.lstrip().startswith("#")
    )


def _podfile_declarations(text: str) -> list[dict[str, str | None]]:
    declarations: list[dict[str, str | None]] = []
    for line in _strip_ruby_comments(text).splitlines():
        match = re.match(r"\s*pod\s+['\"]([^'\"]+)['\"](.*)$", line)
        if not match:
            continue
        raw_name = match.group(1)
        if "#{" in raw_name:
            continue
        name = raw_name.split("/", 1)[0].strip()
        rest = match.group(2) or ""
        version = None
        version_match = re.search(r",\s*['\"]([^'\"]+)['\"]", rest)
        if version_match and "#{" not in version_match.group(1):
            version = _manifest_version_from_constraint(version_match.group(1))
        path = None
        path_match = re.search(r":path\s*=>\s*['\"]([^'\"]+)['\"]", rest)
        if path_match and "#{" not in path_match.group(1):
            path = path_match.group(1).strip()
        if name:
            declarations.append({
                "name": name,
                "version": version,
                "path": path,
            })
    return declarations


def _podfile_podspec_function_names(text: str) -> list[str]:
    names: list[str] = []
    for line in _strip_ruby_comments(text).splitlines():
        match = re.match(
            r"\s*\w*podspec\s*\(\s*['\"]([^'\"]+)['\"]",
            line,
            flags=re.IGNORECASE,
        )
        if match:
            names.append(match.group(1).strip())
    return names


def _manifest_version_from_constraint(value: str) -> str | None:
    cleaned = value.strip()
    cleaned = re.sub(r"^(?:~>|>=|<=|>|<|=|\^|~)\s*", "", cleaned)
    if re.fullmatch(r"\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.-]+)?", cleaned):
        return cleaned
    return None


def _parse_cocoapods_spec(spec: str) -> tuple[str, str | None]:
    match = re.match(
        r"\s*([^\s(]+)(?:\s*\((?:[=~><,\s]*)?([^)]+)\))?",
        spec,
    )
    if not match:
        return spec.strip(), None
    name = match.group(1).split("/", 1)[0].strip()
    version = match.group(2).strip() if match.group(2) else None
    return name, version


def _parse_carthage(root: Path) -> MobileSBOMResult:
    resolved_path = root / "Cartfile.resolved"
    if not resolved_path.is_file():
        return MobileSBOMResult()

    try:
        cartfile = _read_optional_text(root / "Cartfile")
        direct_sources = _carthage_direct_sources(cartfile)
        components: list[MobileSBOMComponent] = []
        edges: list[MobileDependencyEdge] = []
        has_flat_pin = False

        for line in _read_text(resolved_path).splitlines():
            parsed = _parse_carthage_line(line)
            if parsed is None:
                continue
            source_type, source, version = parsed
            name = _carthage_name(source)
            direct = _normalise_carthage_source(source) in direct_sources
            purl = _carthage_purl(source_type, source, name, version)
            warnings = [] if direct else ["flat_lockfile"]
            confidence = "medium" if direct else "low"
            has_flat_pin = has_flat_pin or not direct
            components.append(
                MobileSBOMComponent(
                    name=name,
                    version=version,
                    purl=purl,
                    ecosystem="carthage",
                    properties=_component_properties(
                        resolved_by="carthage_resolved",
                        metadata_confidence=confidence,
                        version_source="cartfile_resolved",
                        mobile_ecosystem="carthage",
                        resolver_warnings=warnings,
                    ),
                )
            )
            if direct:
                edges.append(
                    MobileDependencyEdge(
                        parent_purl=None,
                        child_purl=purl,
                        depth=0,
                        relation_source="carthage_resolved",
                        child_resolved_by="carthage_resolved",
                        child_metadata_confidence=confidence,
                        child_version_source="cartfile_resolved",
                        child_resolver_warnings=warnings,
                    )
                )

        return MobileSBOMResult(
            components=components,
            edges=edges,
            diagnostics=[
                _diagnostic(
                    root=root,
                    ecosystem="carthage",
                    strategy="cartfile_resolved",
                    success=True,
                    component_count=len(components),
                    edge_count=len(edges),
                    partial_reason="flat_lockfile" if has_flat_pin else None,
                )
            ],
        )
    except Exception as exc:
        return MobileSBOMResult(
            diagnostics=[
                _diagnostic(
                    root=root,
                    ecosystem="carthage",
                    strategy="cartfile_resolved",
                    success=False,
                    component_count=0,
                    edge_count=0,
                    error=str(exc),
                )
            ]
        )


def _carthage_direct_sources(cartfile: str) -> set[str]:
    sources: set[str] = set()
    for line in cartfile.splitlines():
        parsed = _parse_carthage_line(line)
        if parsed is None:
            continue
        _, source, _ = parsed
        sources.add(_normalise_carthage_source(source))
    return sources


def _parse_carthage_line(line: str) -> tuple[str, str, str] | None:
    match = re.match(
        r'\s*(github|git|binary)\s+"([^"]+)"\s+"?([^"\s]+)"?',
        line,
    )
    if not match:
        return None
    return match.group(1), match.group(2), match.group(3)


def _normalise_carthage_source(source: str) -> str:
    return _normalise_repo_url(source)


def _carthage_name(source: str) -> str:
    stripped = source.strip().removesuffix(".git").rstrip("/")
    if "github.com/" in stripped:
        return stripped.split("github.com/", 1)[1]
    return stripped


def _carthage_purl(
    source_type: str,
    source: str,
    name: str,
    version: str,
) -> str:
    version_part = _safe_purl_part(version)
    if source_type == "github" or "github.com/" in source.lower():
        return f"pkg:github/{_safe_purl_part(name)}@{version_part}"
    return f"pkg:generic/carthage/{_safe_purl_part(name)}@{version_part}"
