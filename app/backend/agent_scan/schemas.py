"""Pydantic schemas for agent scan API."""

from pydantic import BaseModel, Field, model_validator
from typing import Any


class _PathExcludeRequestMixin(BaseModel):
    path_excludes_enabled_raw: Any | None = Field(default=None, exclude=True)

    @model_validator(mode="before")
    @classmethod
    def _capture_path_excludes_enabled_raw(cls, data: Any) -> Any:
        if isinstance(data, dict) and "path_excludes_enabled" in data:
            payload = dict(data)
            payload["path_excludes_enabled_raw"] = data.get("path_excludes_enabled")
            return payload
        return data


class CreateTargetRequest(BaseModel):
    name: str
    target_type: str  # skill | mcp | plugin | ai_agent
    source_type: str  # url | archive | source_code | mcp_address | mcp_config
    source_value: str
    git_ref: str | None = None
    source_subdir: str | None = None
    # Optional MCP server startup command override.
    start_cmd: str | None = None
    credential_profile_id: int | None = None
    secret_bindings: dict[str, str] | None = None
    attached_mcp_config_json: dict[str, Any] | None = None
    attached_secret_bindings: dict[str, str] | None = None
    attached_config_mode: str | None = None


class CreateTaskRequest(_PathExcludeRequestMixin):
    target_id: int
    project_id: int | None = Field(default=None, gt=0)
    scan_mode: str = "rules_and_ai"  # rules_only | ai_only | rules_and_ai
    execution_mode: str | None = "auto"
    force_rescan: bool | None = False
    scan_config: dict[str, Any] | None = None
    path_excludes_enabled: bool | None = None
    path_exclude_patterns: list[str] | None = None
    risk_profile_enabled: bool | None = None
    risk_profile_mode: str | None = None
    risk_profile_prompt: str | None = None


class TargetPatchRequest(BaseModel):
    name: str | None = None
    source_type: str | None = None
    source_value: str | None = None
    git_ref: str | None = None
    source_subdir: str | None = None
    start_cmd: str | None = None
    credential_profile_id: int | None = None
    secret_bindings: dict[str, str] | None = None
    mcp_config_json: dict[str, Any] | None = None
    uploaded_archive_path: str | None = None
    attached_mcp_config_json: dict[str, Any] | None = None
    attached_secret_bindings: dict[str, str] | None = None
    attached_config_mode: str | None = None
    metadata_json: dict[str, Any] | None = None


class RerunTaskRequest(_PathExcludeRequestMixin):
    target_patch: TargetPatchRequest | None = None
    scan_mode: str | None = None
    execution_mode: str | None = "auto"
    force_rescan: bool | None = False
    scan_config: dict[str, Any] | None = None
    path_excludes_enabled: bool | None = None
    path_exclude_patterns: list[str] | None = None
    risk_profile_enabled: bool | None = None
    risk_profile_mode: str | None = None
    risk_profile_prompt: str | None = None


class HubNotificationRequest(BaseModel):
    provider: str
    external_id: str
    webhook_source: str | None = None


class SandboxStartRequest(BaseModel):
    # Legacy field: "claude-code" / "cline" / null (auto-detect)
    agent: str | None = None
    platform: str | None = None
    sandbox_runtime_profile_id: str | None = None
    timeout: int = Field(default=300, ge=1, le=600)


class McpConfigImportRequest(BaseModel):
    config_json: str


class McpConfigImportResponse(BaseModel):
    template: dict[str, Any]
    redacted_config: dict[str, Any]
    credential_profile_id: int
    secret_bindings: dict[str, str]
    missing_bindings: list[str] = Field(default_factory=list)
    allowed_hosts: list[str]
    server_names: list[str]


class ArchiveInspectRequest(BaseModel):
    archive_path: str


class ArchiveInspectResponse(BaseModel):
    ok: bool
    source_hash: str
    origin_name: str | None = None
    mcp_config_redacted: dict[str, Any] | None = None
    has_mcp_config: bool = False
    detected_mcp_config: dict[str, Any] | None = None
    start_cmd_candidates: list[str] = Field(default_factory=list)
    env_keys: list[str] = Field(default_factory=list)


# Note: No response schemas defined — endpoints return raw dicts,
# matching the existing codebase pattern (see backend/api/scans.py).
