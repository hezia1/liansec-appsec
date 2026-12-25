"""Mobile CycloneDX SBOM augmentation helpers."""

from __future__ import annotations

import os
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any

from backend.services.mobile_dependency_parser import (
    MobileDependencyEdge,
    MobileSBOMComponent,
    MobileSBOMResult,
)

_MOBILE_MARKERS = (
    "Package.resolved",
    "Podfile.lock",
    "Podfile",
    "Cartfile.resolved",
    "oh-package-lock.json5",
    "oh-package.json5",
)
_MOBILE_SKIP_DIRS = frozenset({
    ".build",
    ".git",
    ".gradle",
    "__pycache__",
    "build",
    "Carthage",
    "DerivedData",
    "dist",
    "node_modules",
    "Pods",
    "target",
    "vendor",
})


def _bom_ref_for(component: MobileSBOMComponent) -> str:
    if component.bom_ref:
        return component.bom_ref
    if component.purl:
        return component.purl
    version = component.version or "unknown"
    return f"liansec:mobile:{component.ecosystem}:{component.name}:{version}"


def _property_list(component: MobileSBOMComponent) -> list[dict[str, str]]:
    return [
        {"name": key, "value": value}
        for key, value in sorted(component.properties.items())
    ]


def _top_level_metadata(component: MobileSBOMComponent) -> dict[str, Any]:
    resolver_warnings = component.properties.get("liansec:resolver_warnings")
    if resolver_warnings:
        warnings: str | list[str] = [
            item for item in resolver_warnings.split(",") if item
        ]
    else:
        warnings = ""
    return {
        "resolved_by": component.properties.get("liansec:resolved_by"),
        "metadata_confidence": component.properties.get(
            "liansec:metadata_confidence"
        ),
        "version_source": component.properties.get("liansec:version_source"),
        "resolver_warnings": warnings,
    }


def mobile_component_to_cyclonedx(
    component: MobileSBOMComponent,
) -> dict[str, Any]:
    """Convert a mobile parser component into a CycloneDX component dict."""
    item: dict[str, Any] = {
        "type": component.package_type,
        "bom-ref": _bom_ref_for(component),
        "name": component.name,
        "scope": component.scope,
        "properties": _property_list(component),
        **_top_level_metadata(component),
    }
    if component.version:
        item["version"] = component.version
    if component.purl:
        item["purl"] = component.purl
    if component.licenses:
        item["licenses"] = [
            {"license": {"id": license_id}}
            for license_id in component.licenses
        ]
    return {
        key: value
        for key, value in item.items()
        if value not in (None, "", [], {})
    }


def _component_ecosystem(component: dict[str, Any]) -> str:
    purl = str(component.get("purl") or "")
    if purl.startswith("pkg:"):
        return purl[4:].split("/", 1)[0] or "unknown"
    for prop in component.get("properties") or []:
        if prop.get("name") == "liansec:mobile_ecosystem":
            return str(prop.get("value") or "unknown")
    return "unknown"


def _component_key(
    component: dict[str, Any],
) -> tuple[str | None, str, str, str | None]:
    purl = component.get("purl")
    return (
        str(purl) if purl else None,
        _component_ecosystem(component),
        str(component.get("name") or "").lower(),
        str(component["version"]) if component.get("version") else None,
    )


_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
_UNRESOLVED_VERSION_SOURCES = {"version_unresolved", "manifest_static"}


def _component_rank(component: MobileSBOMComponent) -> int:
    confidence = component.properties.get("liansec:metadata_confidence", "")
    resolved_by = component.properties.get("liansec:resolved_by", "")
    confidence_rank = _CONFIDENCE_RANK.get(confidence.lower(), 0)
    resolver_bonus = 3 if "resolver" in resolved_by.lower() else 0
    return confidence_rank + resolver_bonus


def _is_unresolved_component(component: MobileSBOMComponent) -> bool:
    version_source = component.properties.get("liansec:version_source", "")
    return (
        not component.version
        or version_source in _UNRESOLVED_VERSION_SOURCES
    )


def _mobile_component_identity(
    component: MobileSBOMComponent,
) -> tuple[str, str, str] | tuple[str, str, str, str]:
    base = (component.ecosystem, component.name.lower())
    if _is_unresolved_component(component):
        return ("unresolved", *base)
    return ("concrete", *base, component.version or "")


def _resolve_purl(purl: str | None, purl_remap: dict[str, str]) -> str | None:
    if purl is None:
        return None
    current = purl
    seen = set()
    while current in purl_remap and current not in seen:
        seen.add(current)
        current = purl_remap[current]
    return current


def merge_mobile_results(results: list[MobileSBOMResult]) -> MobileSBOMResult:
    """Merge parser results with resolver evidence taking precedence."""
    components: list[MobileSBOMComponent | None] = []
    edges_in_order: list[MobileDependencyEdge] = []
    diagnostics = []
    selected: dict[
        tuple[str, str, str] | tuple[str, str, str, str],
        tuple[int, MobileSBOMComponent],
    ] = {}
    unresolved_by_name: dict[tuple[str, str], tuple[str, str, str]] = {}
    concrete_by_name: dict[
        tuple[str, str],
        set[tuple[str, str, str, str]],
    ] = {}
    purl_remap: dict[str, str] = {}

    def replace_component(
        identity: tuple[str, str, str] | tuple[str, str, str, str],
        component: MobileSBOMComponent,
    ) -> None:
        old_index, old_component = selected[identity]
        components[old_index] = component
        selected[identity] = (old_index, component)
        if old_component.purl and component.purl:
            purl_remap[old_component.purl] = component.purl

    def skip_component(
        component: MobileSBOMComponent,
        replacement: MobileSBOMComponent,
    ) -> None:
        if component.purl and replacement.purl:
            purl_remap[component.purl] = replacement.purl

    for result in results:
        diagnostics.extend(result.diagnostics)
        for component in result.components:
            identity = _mobile_component_identity(component)
            base = (component.ecosystem, component.name.lower())
            rank = _component_rank(component)

            if identity in selected:
                _old_index, existing = selected[identity]
                if rank > _component_rank(existing):
                    replace_component(identity, component)
                else:
                    skip_component(component, existing)
                continue

            if identity[0] == "unresolved":
                concrete_identities = concrete_by_name.get(base, set())
                concrete_matches = [
                    selected[concrete_identity][1]
                    for concrete_identity in concrete_identities
                    if concrete_identity in selected
                ]
                if concrete_matches:
                    best_concrete = max(
                        concrete_matches,
                        key=_component_rank,
                    )
                    if _component_rank(best_concrete) >= rank:
                        skip_component(component, best_concrete)
                        continue

                components.append(component)
                selected[identity] = (len(components) - 1, component)
                unresolved_by_name[base] = identity
                continue

            components.append(component)
            selected[identity] = (len(components) - 1, component)
            concrete_by_name.setdefault(base, set()).add(identity)

            unresolved_identity = unresolved_by_name.get(base)
            if unresolved_identity and unresolved_identity in selected:
                unresolved_index, unresolved = selected[unresolved_identity]
                if rank > _component_rank(unresolved):
                    components[unresolved_index] = None
                    del selected[unresolved_identity]
                    del unresolved_by_name[base]
                    if unresolved.purl and component.purl:
                        purl_remap[unresolved.purl] = component.purl

        for edge in result.edges:
            edges_in_order.append(edge)

    merged_components = [
        component for component in components if component is not None
    ]
    component_purls = {
        component.purl for component in merged_components if component.purl
    }
    edges: list[MobileDependencyEdge] = []
    seen_edges: set[tuple[str | None, str, int, str]] = set()
    for edge in edges_in_order:
        parent_purl = _resolve_purl(edge.parent_purl, purl_remap)
        child_purl = _resolve_purl(edge.child_purl, purl_remap)
        if not child_purl or child_purl not in component_purls:
            continue
        rewritten = replace(
            edge,
            parent_purl=parent_purl,
            child_purl=child_purl,
        )
        key = (
            rewritten.parent_purl,
            rewritten.child_purl,
            rewritten.depth,
            rewritten.relation_source,
        )
        if key in seen_edges:
            continue
        seen_edges.add(key)
        edges.append(rewritten)

    return MobileSBOMResult(
        components=merged_components,
        edges=edges,
        diagnostics=diagnostics,
    )


def _has_mobile_markers(project_dir: str | Path) -> bool:
    root = Path(project_dir)
    return any((root / marker).is_file() for marker in _MOBILE_MARKERS)


def _skip_mobile_scan_dir(path: Path) -> bool:
    if path.name.startswith("."):
        return True
    if path.name in _MOBILE_SKIP_DIRS:
        return True
    return path.name == "Build" and path.parent.name == "Carthage"


def _find_mobile_project_dirs(
    workspace_dir: str | Path,
    max_depth: int,
) -> list[str]:
    root = Path(workspace_dir).resolve()
    found: list[str] = []
    seen: set[Path] = set()
    queue: list[tuple[Path, int]] = [(root, 0)]

    while queue:
        current, depth = queue.pop(0)
        if current in seen:
            continue
        seen.add(current)

        if _has_mobile_markers(current):
            found.append(str(current))

        if depth >= max_depth:
            continue
        try:
            children = sorted(
                child
                for child in current.iterdir()
                if child.is_dir() and not _skip_mobile_scan_dir(child)
            )
        except OSError:
            continue
        queue.extend((child, depth + 1) for child in children)

    return found


def parse_mobile_dependency_projects(workspace_dir: str) -> MobileSBOMResult:
    """Parse mobile dependency manifests from workspace and child projects."""
    from backend.services.dependency_parser import (  # noqa: PLC0415
        _setting_int,
    )
    from backend.services.mobile_dependency_parser import (  # noqa: PLC0415
        parse_mobile_dependencies,
    )

    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    candidates = _find_mobile_project_dirs(workspace_dir, max_depth=max_depth)
    results: list[MobileSBOMResult] = []
    seen: set[str] = set()
    for project_dir in candidates:
        normalized = os.path.abspath(str(project_dir))
        if normalized in seen:
            continue
        seen.add(normalized)
        results.append(parse_mobile_dependencies(normalized))

    return merge_mobile_results(results)


def _ensure_component_list(sbom: dict[str, Any]) -> list[dict[str, Any]]:
    components = sbom.get("components")
    if not isinstance(components, list):
        components = []
    return list(components)


def _ensure_dependency_list(sbom: dict[str, Any]) -> list[dict[str, Any]]:
    dependencies = sbom.get("dependencies")
    if not isinstance(dependencies, list):
        dependencies = []
    return list(dependencies)


def _dependency_entry(ref: str, dependencies: list[dict[str, Any]]) -> dict:
    for dependency in dependencies:
        if dependency.get("ref") == ref:
            depends_on = dependency.get("dependsOn")
            if not isinstance(depends_on, list):
                dependency["dependsOn"] = []
            return dependency
    dependency = {"ref": ref, "dependsOn": []}
    dependencies.append(dependency)
    return dependency


def merge_mobile_sbom(
    base_sbom: dict[str, Any],
    mobile: MobileSBOMResult,
    registry_probe: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Merge mobile components and edges into a CycloneDX SBOM copy."""
    merged = deepcopy(base_sbom)
    components = _ensure_component_list(merged)
    dependencies = _ensure_dependency_list(merged)

    seen_components = {_component_key(component) for component in components}
    merged_component_count = 0
    for mobile_component in mobile.components:
        component = mobile_component_to_cyclonedx(mobile_component)
        key = _component_key(component)
        if key in seen_components:
            continue
        seen_components.add(key)
        components.append(component)
        merged_component_count += 1

    for edge in mobile.edges:
        if not edge.child_purl:
            continue
        if edge.parent_purl is None:
            _dependency_entry(edge.child_purl, dependencies)
            continue
        dependency = _dependency_entry(edge.parent_purl, dependencies)
        depends_on = dependency["dependsOn"]
        if edge.child_purl not in depends_on:
            depends_on.append(edge.child_purl)

    merged["components"] = components
    if dependencies:
        merged["dependencies"] = dependencies
    elif "dependencies" in merged:
        merged["dependencies"] = []

    return (
        merged,
        build_mobile_sbom_diagnostic(
            mobile,
            merged_component_count=merged_component_count,
            registry_probe=registry_probe,
        ),
    )


def build_mobile_sbom_diagnostic(
    mobile: MobileSBOMResult,
    merged_component_count: int,
    registry_probe: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a compact diagnostic envelope for mobile SBOM augmentation."""
    ecosystems: dict[str, int] = {}
    partial_reasons: list[str] = []
    missing_license_by_ecosystem: dict[str, int] = {}
    known_license_count = 0

    for component in mobile.components:
        ecosystems[component.ecosystem] = (
            ecosystems.get(component.ecosystem, 0) + 1
        )
        if component.licenses:
            known_license_count += 1
        else:
            missing_license_by_ecosystem[component.ecosystem] = (
                missing_license_by_ecosystem.get(component.ecosystem, 0) + 1
            )

    for diagnostic in mobile.diagnostics:
        reason = diagnostic.partial_reason
        if reason and reason not in partial_reasons:
            partial_reasons.append(reason)

    if (
        ecosystems.get("ohpm")
        and "grype_ohpm_matching_unavailable" not in partial_reasons
    ):
        partial_reasons.append("grype_ohpm_matching_unavailable")

    if not mobile.components:
        status = "unavailable"
    elif partial_reasons:
        status = "partial"
    else:
        status = "complete"

    diagnostic = {
        "status": status,
        "component_count": len(mobile.components),
        "edge_count": len(mobile.edges),
        "ecosystems": ecosystems,
        "merged_component_count": merged_component_count,
        "partial_reasons": partial_reasons,
        "license": {
            "known_count": known_license_count,
            "missing_count": sum(missing_license_by_ecosystem.values()),
            "missing_by_ecosystem": missing_license_by_ecosystem,
        },
    }
    if registry_probe is not None:
        diagnostic["registry_probe"] = registry_probe
    return diagnostic
