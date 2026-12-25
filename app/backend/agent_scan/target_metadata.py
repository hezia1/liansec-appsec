"""Agent Scan target metadata normalization and task snapshots."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime
from types import SimpleNamespace
from typing import Any

_UNSET = object()


def _jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


def _normalize_identity_part(
    value: str | None,
    default: str,
    *,
    allow_colon: bool = False,
) -> str:
    raw = (value or default).strip().lower()
    pattern = r"[^a-z0-9:]+" if allow_colon else r"[^a-z0-9]+"
    normalized = re.sub(pattern, "-", raw).strip("-:")
    return normalized or default


def build_identity_key(
    target_type: str,
    provider: str = "manual",
    owner_scope: str = "global",
    origin_name: str | None = None,
) -> str:
    """Build a stable identity key for target correlation."""
    return ":".join(
        [
            "agent-scan",
            _normalize_identity_part(target_type, "target"),
            _normalize_identity_part(provider, "manual"),
            _normalize_identity_part(
                owner_scope,
                "global",
                allow_colon=True,
            ),
            _normalize_identity_part(origin_name, "unnamed"),
        ]
    )


def normalize_target_metadata(
    *,
    name: str | None = None,
    owner_scope: str | None = None,
    target_type: str,
    source_type: str,
    source_value: str,
    git_ref: str | None = None,
    source_subdir: str | None | object = _UNSET,
    effective_source_label: str | None | object = _UNSET,
    start_cmd: str | None = None,
    credential_profile_id: int | None = None,
    secret_bindings: dict[str, str] | None = None,
    mcp_config_template: dict[str, Any] | None = None,
    mcp_config_redacted: dict[str, Any] | None = None,
    existing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return JSON-safe metadata with target identity and runtime bindings."""
    metadata = copy.deepcopy(existing or {})
    source_hash = hashlib.sha256(source_value.encode()).hexdigest()
    identity_key = build_identity_key(target_type, source_type, source_value)
    existing_identity = metadata.get("identity") or {}
    existing_source = metadata.get("source_binding") or {}
    existing_runtime = metadata.get("runtime") or {}
    existing_external_ref = existing_identity.get("external_ref")
    if not isinstance(existing_external_ref, dict):
        existing_external_ref = {}
    provider = existing_external_ref.get("provider") or "manual"
    origin_name = (
        existing_source.get("origin_name")
        or name
        or existing_identity.get("display_name")
        or source_type
    )
    external_ref = {
        "provider": provider,
        "external_id": existing_external_ref.get("external_id"),
        "webhook_source": existing_external_ref.get("webhook_source"),
    }
    resolved_owner_scope = owner_scope or metadata.get("owner_scope") or "global"
    identity_key = build_identity_key(
        target_type=target_type,
        provider=provider,
        owner_scope=resolved_owner_scope,
        origin_name=origin_name,
    )
    metadata["identity"] = {
        "identity_key": identity_key,
        "display_name": name or existing_identity.get("display_name"),
        "external_ref": external_ref,
        "target_type": target_type,
        "source_type": source_type,
    }
    metadata["source_binding"] = {
        "source_type": source_type,
        "source_hash": source_hash,
        "origin_name": origin_name,
        "version_label": git_ref or existing_source.get("version_label"),
        "git_ref": git_ref or existing_source.get("git_ref"),
        "source_subdir": (
            existing_source.get("source_subdir")
            if source_subdir is _UNSET
            else source_subdir
        ),
        "effective_source_label": (
            existing_source.get("effective_source_label")
            if effective_source_label is _UNSET
            else effective_source_label
        ),
        "last_imported_at": (
            existing_source.get("last_imported_at")
            or datetime.utcnow().isoformat()
        ),
    }
    if source_type == "archive" and "type_evidence" in existing_source:
        metadata["source_binding"]["type_evidence"] = existing_source["type_evidence"]
    runtime = {
        "env_template": existing_runtime.get("env_template") or {},
        "start_cmd": start_cmd,
        "start_cmd_candidates": (
            existing_runtime.get("start_cmd_candidates")
            or ([start_cmd] if start_cmd else [])
        ),
    }
    if existing_runtime.get("env_keys") is not None:
        runtime["env_keys"] = existing_runtime["env_keys"]
    if existing_runtime.get("attached_mcp_config") is not None:
        runtime["attached_mcp_config"] = existing_runtime[
            "attached_mcp_config"
        ]
    metadata["runtime"] = runtime
    if credential_profile_id is not None:
        metadata["credential_profile_id"] = credential_profile_id
    if secret_bindings is not None:
        metadata["secret_bindings"] = secret_bindings
    if mcp_config_template is not None:
        metadata["mcp_config_template"] = mcp_config_template
    if mcp_config_redacted is not None:
        metadata["mcp_config_redacted"] = mcp_config_redacted
    return _jsonable(metadata)


def target_snapshot(target) -> dict[str, Any]:
    """Freeze the mutable target fields into a task scan_config snapshot."""
    metadata = copy.deepcopy(target.metadata_json or {})
    identity = metadata.get("identity") or {}
    runtime = metadata.get("runtime") or {}
    source_binding = metadata.get("source_binding") or {}
    template = metadata.get("mcp_config_template") or {}
    server_names = []
    if isinstance(template, dict):
        servers = template.get("mcpServers") or {}
        if isinstance(servers, dict):
            server_names = list(servers.keys())

    return _jsonable(
        {
            "id": target.id,
            "name": target.name,
            "target_type": target.target_type,
            "source_type": target.source_type,
            "source_value": target.source_value,
            "git_ref": source_binding.get("git_ref"),
            "source_subdir": source_binding.get("source_subdir"),
            "effective_source_label": source_binding.get(
                "effective_source_label"
            ),
            "source_hash": target.source_hash,
            "credential_profile_id": metadata.get("credential_profile_id"),
            "start_cmd": target.start_cmd,
            "start_cmd_candidates": (
                runtime.get("start_cmd_candidates") or []
            ),
            "identity_key": (
                identity.get("identity_key")
                or identity.get("key")
            ),
            "mcp_server_names": server_names,
            "metadata_json": metadata,
        }
    )


def target_view_from_snapshot(task, target):
    """Return read-only target fields frozen on the task when available."""
    scan_config = task.scan_config if isinstance(task.scan_config, dict) else {}
    snapshot = scan_config.get("target_snapshot")
    if not isinstance(snapshot, dict):
        return target

    metadata_json = snapshot.get("metadata_json")
    if not isinstance(metadata_json, dict):
        target_metadata = getattr(target, "metadata_json", None)
        metadata_json = target_metadata if isinstance(target_metadata, dict) else {}

    return SimpleNamespace(
        id=snapshot.get("id", getattr(target, "id", None)),
        name=snapshot.get("name", getattr(target, "name", None)),
        target_type=snapshot.get(
            "target_type",
            getattr(target, "target_type", None),
        ),
        source_type=snapshot.get(
            "source_type",
            getattr(target, "source_type", None),
        ),
        source_value=snapshot.get(
            "source_value",
            getattr(target, "source_value", None),
        ),
        git_ref=snapshot.get(
            "git_ref",
            (metadata_json.get("source_binding") or {}).get("git_ref"),
        ),
        source_subdir=snapshot.get(
            "source_subdir",
            (metadata_json.get("source_binding") or {}).get("source_subdir"),
        ),
        effective_source_label=snapshot.get(
            "effective_source_label",
            (metadata_json.get("source_binding") or {}).get(
                "effective_source_label"
            ),
        ),
        source_hash=snapshot.get(
            "source_hash",
            getattr(target, "source_hash", None),
        ),
        start_cmd=snapshot.get("start_cmd", getattr(target, "start_cmd", None)),
        metadata_json=metadata_json,
        created_by=getattr(target, "created_by", None),
    )
