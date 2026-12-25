"""Diagnostic-aware dependency graph extraction wrapper."""

import logging
import time

from backend.core.config import get_bool_setting as _setting_bool
from backend.core.config import get_setting
from backend.services.dependency_graph_types import (
    DependencyGraphResult,
    ExtractorDiagnostic,
    GraphComponent,
)
from backend.services.dependency_parser import (
    extract_dependency_tree_with_diagnostics,
    find_dependency_project_dirs,
)

logger = logging.getLogger(__name__)


def _setting_int(key: str, default: int) -> int:
    """Read an integer setting with a safe fallback."""
    try:
        return int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        return default


def _graph_component_from_purl(purl: str, edge=None) -> GraphComponent:
    """Create a graph component from a package URL."""
    stripped = purl.split("?")[0].split("#")[0]
    _, _, remainder = stripped.partition("/")
    if "@" in remainder:
        name, _, version = remainder.rpartition("@")
    else:
        name, version = remainder, ""
    return GraphComponent(
        purl=purl,
        name=name,
        version=version,
        resolved_by=getattr(edge, "child_resolved_by", None),
        metadata_confidence=getattr(edge, "child_metadata_confidence", None),
        version_source=getattr(edge, "child_version_source", None),
        version_is_dynamic=bool(
            getattr(edge, "child_version_is_dynamic", False)
        ),
        resolver_warnings=list(
            getattr(edge, "child_resolver_warnings", []) or []
        ),
    )


def _components_from_edges(edges: list) -> list[GraphComponent]:
    """Create components from child purls in dependency edges."""
    seen: set[str] = set()
    components: list[GraphComponent] = []
    for edge in edges:
        purl = getattr(edge, "child_purl", None)
        if not purl or purl in seen:
            continue
        seen.add(purl)
        components.append(_graph_component_from_purl(purl, edge))
    return components


def extract_dependency_graph(workspace_dir: str) -> DependencyGraphResult:
    """Extract a dependency graph with diagnostics and synthetic components."""
    diagnostics: list[ExtractorDiagnostic] = []

    if not _setting_bool("dependency_graph_enabled", True):
        diagnostics.append(ExtractorDiagnostic(
            language="all",
            ecosystem="all",
            project_dir=workspace_dir,
            strategy="dependency_graph",
            success=False,
            edge_count=0,
            component_count=0,
            partial_reason="skipped_disabled_by_setting",
        ))
        return DependencyGraphResult(diagnostics=diagnostics)

    max_depth = _setting_int("dependency_graph_project_dir_depth", 1)
    project_dirs = find_dependency_project_dirs(
        workspace_dir,
        max_depth=max_depth,
    )
    if not project_dirs:
        diagnostics.append(ExtractorDiagnostic(
            language="all",
            ecosystem="all",
            project_dir=workspace_dir,
            strategy="marker_scan",
            success=False,
            edge_count=0,
            component_count=0,
            partial_reason="no_dependency_project_detected",
        ))
        return DependencyGraphResult(diagnostics=diagnostics)

    max_total = _setting_int("dependency_graph_timeout_max_total", 900)
    deadline = time.monotonic() + max_total if max_total > 0 else None
    try:
        edges = extract_dependency_tree_with_diagnostics(
            workspace_dir,
            diagnostics,
            deadline=deadline,
        )
    except Exception as exc:
        logger.warning("dependency graph extractor failed: %s", exc)
        diagnostics.append(ExtractorDiagnostic(
            language="all",
            ecosystem="all",
            project_dir=workspace_dir,
            strategy="dependency_graph",
            success=False,
            edge_count=0,
            component_count=0,
            error=str(exc),
            partial_reason="extractor_exception",
        ))
        return DependencyGraphResult(diagnostics=diagnostics)

    components = _components_from_edges(edges)
    return DependencyGraphResult(
        edges=edges,
        components=components,
        diagnostics=diagnostics,
    )
