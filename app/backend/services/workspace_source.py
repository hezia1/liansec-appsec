"""Helpers for distinguishing uploaded source workspaces from dirty cache."""

from contextlib import contextmanager
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Iterator

GRAPH_DIR_NAME = ".code-review-graph"
SOURCE_UPLOAD_MARKER = ".liansec_source_upload.json"

_SOURCE_MARKER_FILES = {
    "build.gradle",
    "settings.gradle",
    "pom.xml",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "Cargo.toml",
}
_SOURCE_EXTENSIONS = {
    ".java",
    ".kt",
    ".py",
    ".go",
    ".rs",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".xml",
    ".yml",
    ".yaml",
    ".properties",
}
_IGNORED_SOURCE_DIRS = {
    GRAPH_DIR_NAME,
    "output",
    "__MACOSX",
    "__pycache__",
    ".idea",
    ".vscode",
    ".settings",
}


@contextmanager
def preserve_graph_dir(workspace: str) -> Iterator[bool]:
    """Temporarily move a workspace graph aside and restore it afterward."""
    preserved_parent: str | None = None
    graph_dir = os.path.join(workspace, GRAPH_DIR_NAME)
    try:
        if os.path.isdir(graph_dir):
            preserved_parent = tempfile.mkdtemp(prefix="liansec-graph-preserve-")
            shutil.move(
                graph_dir,
                os.path.join(preserved_parent, GRAPH_DIR_NAME),
            )
            yield True
        else:
            yield False
    finally:
        if preserved_parent:
            preserved_graph = os.path.join(preserved_parent, GRAPH_DIR_NAME)
            try:
                if os.path.isdir(preserved_graph):
                    os.makedirs(workspace, exist_ok=True)
                    restored_graph = os.path.join(workspace, GRAPH_DIR_NAME)
                    if os.path.exists(restored_graph):
                        shutil.rmtree(preserved_graph, ignore_errors=True)
                    else:
                        shutil.move(preserved_graph, restored_graph)
            finally:
                shutil.rmtree(preserved_parent, ignore_errors=True)


def write_source_upload_marker(
    workspace: str,
    *,
    filename: str,
    size_bytes: int,
) -> None:
    """Mark a workspace as explicitly user-uploaded source."""
    marker = {
        "filename": filename,
        "size_bytes": size_bytes,
        "uploaded_at": datetime.now(UTC).isoformat(),
    }
    path = os.path.join(workspace, SOURCE_UPLOAD_MARKER)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(marker, f, sort_keys=True)


def is_uploaded_source_workspace(workspace: str | None) -> bool:
    """Return True for a local upload workspace that is safe to scan as source."""
    if not workspace or not os.path.isdir(workspace):
        return False
    if os.path.isfile(os.path.join(workspace, SOURCE_UPLOAD_MARKER)):
        return True
    if os.path.isdir(os.path.join(workspace, ".git")):
        return False

    marker_hits = 0
    source_hits = 0
    root = Path(workspace)
    for current_root, dirs, files in os.walk(workspace):
        dirs[:] = [d for d in dirs if d not in _IGNORED_SOURCE_DIRS]
        for name in files:
            if name in _SOURCE_MARKER_FILES:
                marker_hits += 1
            if Path(name).suffix in _SOURCE_EXTENSIONS:
                source_hits += 1
            if marker_hits >= 1 and source_hits >= 3:
                return True
        try:
            if len(Path(current_root).relative_to(root).parts) >= 4:
                dirs[:] = []
        except ValueError:
            dirs[:] = []
    return marker_hits >= 1 and source_hits >= 3


def can_use_local_workspace_fallback(workspace: str | None) -> bool:
    """Allow fallback only to a git checkout or an explicit/valid source upload."""
    if not workspace or not os.path.isdir(workspace):
        return False
    if os.path.isdir(os.path.join(workspace, ".git")):
        return True
    return is_uploaded_source_workspace(workspace)
