"""Source subdirectory validation and effective workspace metadata."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

SKIPPED_SOURCE_SUBDIR_SEGMENTS = frozenset(
    {
        "node_modules",
        "__pycache__",
        ".git",
        ".venv",
        "venv",
        "dist",
        "build",
    }
)


class SourceSubdirError(ValueError):
    """Raised when source_subdir is unsafe or not usable."""


@dataclass(frozen=True)
class SourceScope:
    source_root: str
    effective_root: str
    source_subdir: str | None
    effective_source_label: str


def normalize_source_subdir(value: str | None) -> str | None:
    text = (value or "").strip().replace("\\", "/")
    if not text:
        return None
    if "\x00" in text:
        raise SourceSubdirError("source_subdir contains NUL byte")
    if text.startswith("/") or _looks_like_windows_absolute(text):
        raise SourceSubdirError("source_subdir must be a relative path")

    parts = [part for part in text.split("/") if part not in {"", "."}]
    if not parts:
        return None
    if any(part == ".." for part in parts):
        raise SourceSubdirError("source_subdir must not contain traversal")
    if any(part in SKIPPED_SOURCE_SUBDIR_SEGMENTS for part in parts):
        raise SourceSubdirError("source_subdir must not target skipped scanner paths")
    return "/".join(parts)


def validate_source_subdir_allowed_for_source_type(
    source_type: str,
    source_subdir: str | None,
) -> None:
    if normalize_source_subdir(source_subdir) and source_type not in {"url", "archive"}:
        raise SourceSubdirError(
            "source_subdir is only supported for Git/URL and archive sources"
        )


def resolve_effective_workspace(
    source_root: str,
    source_subdir: str | None,
    *,
    source_label: str | None = None,
) -> SourceScope:
    normalized = normalize_source_subdir(source_subdir)
    root = Path(source_root).resolve()
    if not normalized:
        return SourceScope(
            source_root=str(root),
            effective_root=str(root),
            source_subdir=None,
            effective_source_label=source_label or str(root),
        )

    candidate = (root / normalized).resolve()
    try:
        common = os.path.commonpath([str(root), str(candidate)])
    except ValueError as exc:
        raise SourceSubdirError("source_subdir resolves outside source root") from exc
    if common != str(root):
        raise SourceSubdirError("source_subdir resolves outside source root")
    if not candidate.exists():
        raise SourceSubdirError(f"source_subdir does not exist: {normalized}")
    if not candidate.is_dir():
        raise SourceSubdirError(f"source_subdir is not a directory: {normalized}")

    base_label = source_label or "source root"
    return SourceScope(
        source_root=str(root),
        effective_root=str(candidate),
        source_subdir=normalized,
        effective_source_label=f"{base_label}:{normalized}",
    )


def _looks_like_windows_absolute(value: str) -> bool:
    return (
        len(value) >= 3
        and value[1] == ":"
        and value[2] == "/"
        and value[0].isalpha()
    )
