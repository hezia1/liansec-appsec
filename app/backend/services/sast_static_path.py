"""Checks attached to a source path without executing application code."""

from dataclasses import dataclass


@dataclass(frozen=True)
class PathCheck:
    description: str
    resolved_calls: tuple[tuple[str, int], ...] = ()
    complete: bool = False
    boundary: bool = False


def read_path_source(root, name, sources):
    if name not in sources:
        sources[name] = None
        path = root / name
        try:
            if path.is_relative_to(root) and path.resolve() == path and path.stat().st_size <= 256 * 1024:
                sources[name] = path.read_text(encoding="utf-8-sig")
        except (OSError, ValueError, RuntimeError):
            pass
    return sources[name]
