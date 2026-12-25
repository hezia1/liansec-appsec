"""Harmony Hvigor project metadata parser."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import quote

import json5

from backend.services.dependency_graph_types import ExtractorDiagnostic
from backend.services.mobile_dependency_parser import (
    MobileDependencyEdge,
    MobileSBOMComponent,
    MobileSBOMResult,
)

_MAX_MANIFEST_BYTES = 2 * 1024 * 1024


def parse_hvigor_profile(project_dir: str | Path) -> MobileSBOMResult:
    """Parse Harmony build-profile.json5 module declarations."""

    root = Path(project_dir)
    profile_path = root / "build-profile.json5"
    if not profile_path.is_file():
        return MobileSBOMResult()

    try:
        profile = json5.loads(_read_text(profile_path))
        if not isinstance(profile, dict):
            raise ValueError(f"{profile_path.name} must contain a JSON object")
    except Exception as exc:
        return MobileSBOMResult(
            diagnostics=[
                _diagnostic(
                    root=root,
                    success=False,
                    component_count=0,
                    edge_count=0,
                    error=str(exc),
                    partial_reason="parse_error",
                )
            ]
        )

    modules = profile.get("modules") if isinstance(profile, dict) else None
    components: list[MobileSBOMComponent] = []
    edges: list[MobileDependencyEdge] = []
    if isinstance(modules, list):
        for module in modules:
            name = _module_name(module)
            if not name:
                continue

            purl = _hvigor_local_purl(name)
            component = MobileSBOMComponent(
                name=name,
                version=None,
                purl=purl,
                ecosystem="hvigor",
                properties={
                    "liansec:resolved_by": "hvigor_build_profile",
                    "liansec:metadata_confidence": "medium",
                    "liansec:version_source": "local_module",
                    "liansec:mobile_ecosystem": "hvigor",
                },
            )
            components.append(component)
            edges.append(
                MobileDependencyEdge(
                    parent_purl=None,
                    child_purl=purl,
                    depth=0,
                    relation_source="hvigor_build_profile",
                    child_resolved_by="hvigor_build_profile",
                    child_metadata_confidence="medium",
                    child_version_source="local_module",
                )
            )

    return MobileSBOMResult(
        components=components,
        edges=edges,
        diagnostics=[
            _diagnostic(
                root=root,
                success=True,
                component_count=len(components),
                edge_count=len(edges),
            )
        ],
    )


def _read_text(path: Path) -> str:
    with path.open("rb") as handle:
        data = handle.read(_MAX_MANIFEST_BYTES + 1)
    if len(data) > _MAX_MANIFEST_BYTES:
        raise ValueError(f"{path.name} exceeds 2MB parser limit")
    return data.decode("utf-8")


def _module_name(module: Any) -> str | None:
    if not isinstance(module, dict):
        return None
    name = str(module.get("name") or "").strip()
    return name or None


def _hvigor_local_purl(name: str) -> str:
    return f"pkg:generic/hvigor-local/{quote(name, safe='')}@local"


def _diagnostic(
    *,
    root: Path,
    success: bool,
    component_count: int,
    edge_count: int,
    error: str | None = None,
    partial_reason: str | None = None,
) -> ExtractorDiagnostic:
    return ExtractorDiagnostic(
        language="harmony",
        ecosystem="hvigor",
        project_dir=str(root),
        strategy="hvigor_build_profile",
        success=success,
        component_count=component_count,
        edge_count=edge_count,
        error=error,
        partial_reason=partial_reason,
    )
