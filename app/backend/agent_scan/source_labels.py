"""Redacted source display labels for Agent Scan."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse


def build_effective_source_label(
    *,
    source_type: str,
    source_value: str | None,
    git_ref: str | None = None,
    source_subdir: str | None = None,
) -> str:
    if source_type == "url":
        base = _build_url_source_label(source_value)
    elif source_type == "archive":
        base = f"archive:{Path(source_value or 'upload').name}"
    elif source_type == "source_code":
        base = "pasted source"
    elif source_type in {"mcp_address", "mcp_config"}:
        base = source_type.replace("_", " ")
    else:
        base = "source"

    if git_ref:
        base = f"{base}@{git_ref}"
    if source_subdir:
        base = f"{base}:{source_subdir}"
    return base


def _build_url_source_label(source_value: str | None) -> str:
    text = (source_value or "").strip()
    scp_label = _build_scp_style_git_label(text)
    if scp_label:
        return scp_label

    parsed = urlparse(text)
    if parsed.hostname:
        host = parsed.hostname
        path = (parsed.path or "").lstrip("/")
        return f"{host}/{path}" if path else host

    schemeless_label = _build_schemeless_url_label(text)
    if schemeless_label:
        return schemeless_label
    return "repository"


def _build_scp_style_git_label(value: str) -> str | None:
    if not value or "://" in value:
        return None

    remote = value.rsplit("@", 1)[-1]
    if ":" not in remote:
        return None

    host, path = remote.split(":", 1)
    host = host.strip().strip("[]")
    path = path.strip().lstrip("/")
    if not _is_safe_host(host) or not path:
        return None
    return f"{host}/{path}"


def _build_schemeless_url_label(value: str) -> str | None:
    remote = value.rsplit("@", 1)[-1].replace("\\", "/")
    if "/" not in remote:
        return None

    host, path = remote.split("/", 1)
    host = host.strip().strip("[]")
    path = path.strip().lstrip("/")
    if not _is_safe_host(host) or not path:
        return None
    return f"{host}/{path}"


def _is_safe_host(value: str) -> bool:
    return bool(value) and "/" not in value and "\\" not in value and "@" not in value
