"""Archive-attached MCP runtime metadata helpers."""

from __future__ import annotations

import json
from typing import Any

from backend.agent_scan.archive_inspector import redact_archive_mcp_config
from backend.agent_scan.mcp_import import import_mcp_config


def preview_detected_mcp_config(
    config: dict[str, Any] | None,
    *,
    allow_private_http: bool = False,
) -> dict[str, Any] | None:
    if not config:
        return None

    from backend.agent_scan.mcp_import import import_mcp_config_preview

    try:
        preview = import_mcp_config_preview(
            config,
            allow_private_http=allow_private_http,
        )
    except ValueError as exc:
        return {
            "status": "invalid",
            "redacted_config": redact_archive_mcp_config(config),
            "server_names": [],
            "allowed_hosts": [],
            "missing_secret_keys": [],
            "error": str(exc),
        }

    missing = preview["missing_bindings"]
    return {
        "status": "needs_secret_binding" if missing else "ready",
        "redacted_config": redact_archive_mcp_config(preview["template"]),
        "server_names": preview["server_names"],
        "allowed_hosts": preview["allowed_hosts"],
        "missing_secret_keys": missing,
    }


def build_attached_mcp_runtime(
    db,
    config: dict[str, Any],
    user,
    *,
    mode: str,
    provided_bindings: dict[str, str] | None = None,
    allow_private_http: bool = False,
) -> dict[str, Any]:
    if mode not in {"detected", "manual"}:
        raise ValueError("attached MCP config mode must be detected or manual")

    provided_bindings = provided_bindings or {}
    preview = (
        preview_detected_mcp_config(
            config,
            allow_private_http=allow_private_http,
        )
        or {"missing_secret_keys": []}
    )
    if preview.get("status") == "invalid":
        raise ValueError(str(preview.get("error") or "Invalid MCP config"))

    unresolved = [
        name
        for name in preview.get("missing_secret_keys", [])
        if name not in provided_bindings
    ]
    if unresolved:
        raise ValueError(
            "Missing MCP secret bindings: " + ", ".join(sorted(unresolved))
        )

    imported = import_mcp_config(
        db,
        json.dumps(config),
        user,
        provided_bindings=provided_bindings,
        commit=False,
        allow_private_http=allow_private_http,
    )
    return {
        "mode": mode,
        "template": imported["template"],
        "redacted_config": imported["redacted_config"],
        "credential_profile_id": imported["credential_profile_id"],
        "secret_bindings": imported["secret_bindings"],
        "allowed_hosts": imported["allowed_hosts"],
        "server_names": imported["server_names"],
        "missing_bindings": [],
    }


def put_attached_mcp_runtime(
    metadata: dict[str, Any],
    runtime: dict[str, Any] | None,
) -> dict[str, Any]:
    next_metadata = dict(metadata or {})
    runtime_meta = dict(next_metadata.get("runtime") or {})
    if runtime is None:
        runtime_meta.pop("attached_mcp_config", None)
    else:
        runtime_meta["attached_mcp_config"] = runtime
    next_metadata["runtime"] = runtime_meta
    return next_metadata
