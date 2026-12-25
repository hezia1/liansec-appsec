"""Sandbox runtime profile parsing and credential-safe environment setup."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse

from backend.core.config import get_setting


SUPPORTED_CLIENTS = {
    "claude-code",
    "codex",
    "gemini",
    "cline",
    "openclaw",
    "hermes",
}
SUPPORTED_PROVIDERS = {
    "anthropic",
    "openai",
    "google",
    "openrouter",
    "compatible",
    "local",
}
SUPPORTED_AUTH_MODES = {"api_key", "oauth", "none", "local"}
SUPPORTED_WIRE_APIS = {
    "anthropic",
    "openai-responses",
    "openai-chat",
    "google-genai",
    "native",
}
APPROVED_ENV_REFS = {
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "CLINE_API_KEY",
    "OPENCLAW_API_KEY",
    "HERMES_API_KEY",
}
SECRET_BINDING_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
DANGEROUS_SECRET_BINDING_ENVS = {
    "PATH",
    "HOME",
    "PYTHONPATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "SHELL",
    "BASH_ENV",
    "ENV",
}
_SECRET_LOOKING_RE = re.compile(
    r"(?i)^("
    r"sk-[a-z0-9][a-z0-9._-]{8,}|"
    r"[a-z0-9_-]*(token|secret|key)[a-z0-9_-]*[:=].+"
    r")"
)


class SandboxRuntimeProfileError(ValueError):
    """Raised when sandbox runtime profile configuration is invalid."""


class SandboxRuntimeCredentialError(SandboxRuntimeProfileError):
    """Raised when a runtime profile credential cannot be resolved."""


@dataclass(frozen=True)
class SandboxRuntimeProfile:
    id: str
    name: str
    client: str
    provider: str
    model: str
    base_url: str
    auth_mode: str
    api_key_secret_ref: str
    wire_api: str
    enabled: bool = True
    default_for: list[str] = field(default_factory=list)
    secret_bindings: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class RuntimeEnv:
    env: dict[str, str]
    public_env: dict[str, str]
    config: dict[str, Any]
    config_files: dict[str, str]
    allowed_domains: list[str] = field(default_factory=list)
    secret_env_keys: list[str] = field(default_factory=list)
    auth_mode: str = ""


def parse_runtime_profiles(
    value: str | list[dict[str, Any]] | None,
) -> list[SandboxRuntimeProfile]:
    """Parse and validate sandbox runtime profile JSON."""
    return _parse_profiles(value)


def validate_runtime_profiles_json(
    value: str | list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Validate setting JSON and return normalized profile dictionaries."""
    return [profile_public_dict(profile) for profile in _parse_profiles(value)]


def default_claude_profile_from_settings(
    settings: dict[str, Any] | None = None,
    auth_type: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> SandboxRuntimeProfile:
    """Build the implicit Claude Code profile used by legacy installs."""
    auth_mode = auth_type
    if auth_mode is None:
        if settings is not None and "claude_auth_type" in settings:
            auth_mode = settings.get("claude_auth_type")
        else:
            auth_mode = get_setting("claude_auth_type", "oauth")
    auth_mode = str(auth_mode or "oauth")
    if auth_mode not in {"api_key", "oauth"}:
        auth_mode = "oauth"

    resolved_model = model
    if resolved_model is None:
        if settings is not None and "claude_model" in settings:
            resolved_model = settings.get("claude_model")
        else:
            resolved_model = get_setting("claude_model", "claude-sonnet-4-6")

    resolved_base_url = base_url
    if resolved_base_url is None:
        if settings is not None and "claude_base_url" in settings:
            resolved_base_url = settings.get("claude_base_url")
        else:
            resolved_base_url = get_setting("claude_base_url", "")
    resolved_base_url = resolved_base_url or "https://api.anthropic.com"

    secret_ref = (
        "setting:claude_api_key"
        if auth_mode == "api_key"
        else "setting:claude_oauth_token"
    )
    env_key = (
        "ANTHROPIC_API_KEY"
        if auth_mode == "api_key"
        else "CLAUDE_CODE_OAUTH_TOKEN"
    )
    return SandboxRuntimeProfile(
        id="claude-default",
        name="Claude Default",
        client="claude-code",
        provider="anthropic",
        model=str(resolved_model or "claude-sonnet-4-6"),
        base_url=str(resolved_base_url),
        auth_mode=auth_mode,
        api_key_secret_ref=secret_ref,
        wire_api="anthropic",
        enabled=True,
        default_for=["skill", "mcp", "plugin:claude-code"],
        secret_bindings={env_key: secret_ref},
    )


def resolve_runtime_profile(
    profiles_value: (
        str | list[dict[str, Any]] | list[SandboxRuntimeProfile] | None
    ),
    target_type: str,
    platform: str,
    requested_profile_id: str | None,
) -> SandboxRuntimeProfile:
    """Resolve the enabled runtime profile for a sandbox platform."""
    normalized_platform = _normalize_client(platform)
    profiles = _parse_profiles(profiles_value)
    enabled_profiles = [
        profile
        for profile in profiles
        if profile.enabled
    ]

    if requested_profile_id:
        for profile in enabled_profiles:
            if (
                profile.id == requested_profile_id
                and profile.client == normalized_platform
            ):
                return profile
        if (
            normalized_platform == "claude-code"
            and requested_profile_id == "claude-default"
            and not any(profile.id == "claude-default" for profile in profiles)
        ):
            return default_claude_profile_from_settings()
        raise SandboxRuntimeProfileError(
            f"No enabled sandbox runtime profile for {normalized_platform}"
        )

    normalized_target_type = target_type.strip().lower()
    default_key = (
        normalized_target_type
        if normalized_target_type in {"skill", "mcp"}
        else f"plugin:{normalized_platform}"
    )
    for profile in enabled_profiles:
        if profile.client != normalized_platform:
            continue
        if default_key in profile.default_for:
            return profile

    if normalized_platform == "claude-code":
        return default_claude_profile_from_settings()

    raise SandboxRuntimeProfileError(
        f"No enabled sandbox runtime profile for {normalized_platform}"
    )


def runtime_env_for_profile(
    profile: SandboxRuntimeProfile,
    secret_resolver: Callable[[str], str],
) -> RuntimeEnv:
    """Resolve profile secrets into runtime env and config file payloads."""
    from backend.core.ai_runtime import ai_state
    state = ai_state()
    if not state["external_enabled"] or state["mode"] != "external":
        raise SandboxRuntimeProfileError("AI_NOT_CONFIGURED: model execution is disabled")
    env: dict[str, str] = {}
    bindings = dict(profile.secret_bindings)
    if profile.api_key_secret_ref:
        bindings.setdefault(
            _credential_env_key(profile),
            profile.api_key_secret_ref,
        )

    for env_key, secret_ref in bindings.items():
        _validate_secret_binding_env_name(env_key)
        _validate_secret_ref(secret_ref)
        value = secret_resolver(secret_ref)
        if not value:
            raise SandboxRuntimeCredentialError(
                "Missing sandbox runtime credential for "
                f"secret ref {secret_ref}"
            )
        env[env_key] = value

    if profile.client == "claude-code":
        if profile.model:
            env["CLAUDE_MODEL"] = profile.model
            env["ANTHROPIC_MODEL"] = profile.model
        if profile.base_url:
            env["ANTHROPIC_BASE_URL"] = profile.base_url

    config = _runtime_config(profile)
    return RuntimeEnv(
        env=env,
        public_env={key: _mask_value(value) for key, value in env.items()},
        config=config,
        config_files=_config_files_for_profile(profile, config),
        allowed_domains=_allowed_domains_for_profile(profile),
        secret_env_keys=list(bindings),
        auth_mode=profile.auth_mode,
    )


def profile_public_dict(profile: SandboxRuntimeProfile) -> dict[str, Any]:
    """Return a public, credential-reference-only representation."""
    return {
        "id": profile.id,
        "name": profile.name,
        "client": profile.client,
        "provider": profile.provider,
        "model": profile.model,
        "base_url": profile.base_url,
        "auth_mode": profile.auth_mode,
        "api_key_secret_ref": profile.api_key_secret_ref,
        "wire_api": profile.wire_api,
        "enabled": profile.enabled,
        "default_for": list(profile.default_for),
        "secret_bindings": dict(profile.secret_bindings),
    }


def _parse_profiles(
    value: str | list[dict[str, Any]] | list[SandboxRuntimeProfile] | None,
) -> list[SandboxRuntimeProfile]:
    if value in (None, ""):
        raw_profiles: Any = []
    elif isinstance(value, str):
        try:
            raw_profiles = json.loads(value)
        except json.JSONDecodeError as exc:
            raise SandboxRuntimeProfileError(
                f"Invalid sandbox_runtime_profiles JSON: {exc}"
            ) from exc
    else:
        raw_profiles = value

    if not isinstance(raw_profiles, list):
        raise SandboxRuntimeProfileError(
            "sandbox runtime profiles must be a JSON array"
        )

    profiles: list[SandboxRuntimeProfile] = []
    seen_ids: set[str] = set()
    for raw in raw_profiles:
        if isinstance(raw, SandboxRuntimeProfile):
            profile = raw
        else:
            if not isinstance(raw, dict):
                raise SandboxRuntimeProfileError(
                    "sandbox runtime profile entries must be objects"
                )
            profile = _profile_from_dict(raw)

        if profile.id in seen_ids:
            raise SandboxRuntimeProfileError(
                f"Duplicate sandbox runtime profile id: {profile.id}"
            )
        seen_ids.add(profile.id)
        profiles.append(profile)
    return profiles


def _profile_from_dict(raw: dict[str, Any]) -> SandboxRuntimeProfile:
    raw = dict(raw)
    profile_id = _required_string(raw, "id")
    client = _normalize_client(_required_string(raw, "client"))
    provider = _required_string(raw, "provider")
    auth_mode = _required_string(raw, "auth_mode")
    wire_api = _required_string(raw, "wire_api")

    _validate_choice("client", client, SUPPORTED_CLIENTS)
    _validate_choice("provider", provider, SUPPORTED_PROVIDERS)
    _validate_choice("auth_mode", auth_mode, SUPPORTED_AUTH_MODES)
    _validate_choice("wire_api", wire_api, SUPPORTED_WIRE_APIS)

    api_key_secret_ref = _optional_string(raw, "api_key_secret_ref")
    _validate_secret_ref(api_key_secret_ref)

    if "secret_bindings" in raw:
        secret_bindings = raw["secret_bindings"]
    else:
        secret_bindings = {}
    if not isinstance(secret_bindings, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in secret_bindings.items()
    ):
        raise SandboxRuntimeProfileError(
            "secret_bindings must be an object of strings"
        )
    for secret_ref in secret_bindings.values():
        _validate_secret_ref(secret_ref)
    for env_key in secret_bindings:
        _validate_secret_binding_env_name(env_key)
    _reject_raw_secret_fields(raw)

    default_for = raw.get("default_for") or []
    if not isinstance(default_for, list) or not all(
        isinstance(v, str) for v in default_for
    ):
        raise SandboxRuntimeProfileError(
            "default_for must be an array of strings"
        )
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise SandboxRuntimeProfileError(
            "sandbox runtime profile enabled must be a boolean"
        )

    return SandboxRuntimeProfile(
        id=profile_id,
        name=str(raw.get("name") or profile_id),
        client=client,
        provider=provider,
        model=_optional_string(raw, "model"),
        base_url=_optional_string(raw, "base_url"),
        auth_mode=auth_mode,
        api_key_secret_ref=api_key_secret_ref,
        wire_api=wire_api,
        enabled=enabled,
        default_for=[_normalize_default_for(v) for v in default_for],
        secret_bindings=dict(secret_bindings),
    )


def _runtime_config(profile: SandboxRuntimeProfile) -> dict[str, Any]:
    return {
        "provider": profile.provider,
        "wire_api": profile.wire_api,
        "model": profile.model,
        "base_url": profile.base_url,
    }


def _config_files_for_profile(
    profile: SandboxRuntimeProfile,
    config: dict[str, Any],
) -> dict[str, str]:
    if profile.client == "gemini":
        gemini_config = {
            "selectedAuthType": profile.auth_mode,
            "model": profile.model,
            "baseUrl": profile.base_url,
        }
        return {
            "/home/sandbox/.gemini/settings.json": json.dumps(
                gemini_config,
                indent=2,
            )
        }
    if profile.client == "codex":
        toml = [
            f'model = "{_toml_escape(profile.model)}"',
            'model_provider = "sandbox"',
            "",
            "[model_providers.sandbox]",
            'name = "sandbox"',
            f'base_url = "{_toml_escape(profile.base_url)}"',
            'env_key = "OPENAI_API_KEY"',
        ]
        return {"/home/sandbox/.codex/config.toml": "\n".join(toml) + "\n"}
    if profile.client == "cline":
        cline_config = {
            "provider": profile.provider,
            "model": profile.model,
            "baseUrl": profile.base_url,
            "wireApi": profile.wire_api,
        }
        return {
            "/home/sandbox/.cline/config.json": json.dumps(
                cline_config,
                indent=2,
            )
        }
    if profile.client == "openclaw":
        openclaw_config = {
            "gateway": {
                "provider": profile.provider,
                "model": profile.model,
                "baseUrl": profile.base_url,
            }
        }
        return {
            "/home/sandbox/.openclaw/config.json": json.dumps(
                openclaw_config,
                indent=2,
            )
        }
    if profile.client == "hermes":
        yaml = "\n".join(
            [
                f"provider: {profile.provider}",
                f"model: {profile.model}",
                f"base_url: {profile.base_url}",
            ]
        )
        return {"/home/sandbox/.hermes/config.yaml": yaml + "\n"}
    return {}


def _credential_env_key(profile: SandboxRuntimeProfile) -> str:
    if profile.client in {"codex", "cline", "openclaw", "hermes"}:
        return "OPENAI_API_KEY"
    if (
        profile.client == "gemini"
        or profile.provider == "google"
        or profile.wire_api == "google-genai"
    ):
        return "GEMINI_API_KEY"
    if profile.client == "claude-code" or profile.provider == "anthropic":
        if profile.auth_mode == "oauth":
            return "CLAUDE_CODE_OAUTH_TOKEN"
        return "ANTHROPIC_API_KEY"
    return "OPENAI_API_KEY"


def _validate_secret_ref(value: str) -> None:
    if not value:
        return
    if value.startswith("vault:"):
        raise SandboxRuntimeProfileError(
            "vault secret refs are not allowed in global profiles"
        )
    if value.startswith("setting:"):
        if len(value) == len("setting:"):
            raise SandboxRuntimeProfileError(
                "secret ref must include a setting key"
            )
        return
    if value.startswith("env:"):
        env_key = value.removeprefix("env:")
        if env_key not in APPROVED_ENV_REFS:
            raise SandboxRuntimeProfileError(
                f"secret ref must use an admin-approved env key: {env_key}"
            )
        return
    raise SandboxRuntimeProfileError(
        "credentials must be stored as a secret ref"
    )


def _validate_secret_binding_env_name(env_key: str) -> None:
    if not SECRET_BINDING_ENV_RE.match(env_key):
        raise SandboxRuntimeProfileError(
            "secret_bindings destination env name must match "
            "^[A-Z][A-Z0-9_]*$"
        )
    if env_key in DANGEROUS_SECRET_BINDING_ENVS:
        raise SandboxRuntimeProfileError(
            f"secret_bindings dangerous env name is not allowed: {env_key}"
        )


def _reject_raw_secret_fields(raw: dict[str, Any]) -> None:
    for key, value in raw.items():
        if key.endswith("_ref") or key == "secret_bindings":
            continue
        if key in {"api_key", "oauth_token", "token", "secret"}:
            raise SandboxRuntimeProfileError(
                "credentials must be stored as a secret ref"
            )
        if isinstance(value, str) and _SECRET_LOOKING_RE.match(value):
            raise SandboxRuntimeProfileError(
                "credentials must be stored as a secret ref"
            )


def _required_string(raw: dict[str, Any], key: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SandboxRuntimeProfileError(
            f"sandbox runtime profile {key} is required"
        )
    return value.strip()


def _optional_string(raw: dict[str, Any], key: str) -> str:
    value = raw.get(key, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SandboxRuntimeProfileError(
            f"sandbox runtime profile {key} must be a string"
        )
    return value.strip()


def _validate_choice(key: str, value: str, choices: set[str]) -> None:
    if value not in choices:
        raise SandboxRuntimeProfileError(
            f"Unsupported sandbox runtime profile {key}: {value}"
        )


def _normalize_client(client: str) -> str:
    normalized = client.strip().lower()
    if normalized == "claude":
        return "claude-code"
    return normalized


def _normalize_default_for(default_for: str) -> str:
    normalized = default_for.strip().lower()
    if normalized in {"skill", "mcp"}:
        return normalized
    if normalized.startswith("plugin:"):
        client = _normalize_client(normalized.removeprefix("plugin:"))
        return f"plugin:{client}"
    return _normalize_client(normalized)


def _allowed_domains_for_profile(profile: SandboxRuntimeProfile) -> list[str]:
    if not profile.base_url:
        return []
    parsed = urlparse(profile.base_url)
    if not parsed.hostname:
        return []
    return [parsed.hostname]


def _mask_value(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "****"
    return "****" + value[-4:]


def _toml_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')
