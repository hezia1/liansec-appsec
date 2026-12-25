"""Dependency graph extraction result types."""

import json
from dataclasses import dataclass, field
from typing import Any

from backend.core.redact import redact_json_leaves, redact_text

_DETAILS_MAX_BYTES = 8192
_DETAILS_MAX_DEPTH = 4
_DETAILS_MAX_ITEMS = 50
_DETAILS_MAX_STRING = 1000


def _sanitize_details(details: dict[str, Any]) -> dict[str, Any]:
    redacted = redact_json_leaves(details)
    sanitized = _sanitize_detail_value(redacted, depth=0)
    if not isinstance(sanitized, dict):
        return {}

    size = len(json.dumps(sanitized, default=str, sort_keys=True))
    if size <= _DETAILS_MAX_BYTES:
        return sanitized
    return {"truncated": True, "size_bytes": size}


def _sanitize_detail_value(value: Any, *, depth: int) -> Any:
    if depth >= _DETAILS_MAX_DEPTH:
        return _truncate_string(redact_text(str(value)))
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _truncate_string(redact_text(value))
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _DETAILS_MAX_ITEMS:
                sanitized["truncated"] = True
                break
            sanitized[_truncate_string(redact_text(str(key)))] = _sanitize_detail_value(
                item,
                depth=depth + 1,
            )
        return sanitized
    if isinstance(value, (list, tuple)):
        items = [
            _sanitize_detail_value(item, depth=depth + 1)
            for item in value[:_DETAILS_MAX_ITEMS]
        ]
        if len(value) > _DETAILS_MAX_ITEMS:
            items.append({"truncated": True})
        return items
    return _truncate_string(redact_text(str(value)))


def _truncate_string(value: str) -> str:
    if len(value) <= _DETAILS_MAX_STRING:
        return value
    return value[:_DETAILS_MAX_STRING] + "...[truncated]"


@dataclass(frozen=True)
class GraphComponent:
    """Component synthesized from dependency graph edges."""

    purl: str
    name: str
    version: str
    type: str = "library"
    source: str = "dependency_graph"
    resolved_by: str | None = None
    metadata_confidence: str | None = None
    version_source: str | None = None
    version_is_dynamic: bool = False
    resolver_warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ExtractorDiagnostic:
    """One extractor attempt diagnostic."""

    language: str
    ecosystem: str
    project_dir: str
    strategy: str
    success: bool
    edge_count: int
    component_count: int
    timed_out: bool = False
    error: str | None = None
    command: list[str] | None = None
    stdout_tail: str | None = None
    stderr_tail: str | None = None
    partial_reason: str | None = None
    duration_ms: int | None = None
    configuration: str | None = None
    task: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", _sanitize_details(self.details))


@dataclass(frozen=True)
class DependencyGraphResult:
    """Dependency graph edges, synthesized components, and diagnostics."""

    edges: list[Any] = field(default_factory=list)
    components: list[GraphComponent] = field(default_factory=list)
    diagnostics: list[ExtractorDiagnostic] = field(default_factory=list)
