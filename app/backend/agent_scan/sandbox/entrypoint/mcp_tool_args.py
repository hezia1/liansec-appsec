"""Schema-aware MCP tool argument generation for sandbox collection."""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlparse


UNSAFE_HOST_SUFFIXES = (".local",)
UNSAFE_HOSTNAMES = {
    "localhost",
    "metadata",
    "metadata.google.internal",
}
SSRF_PROBE_URL = "https://liansec.invalid/liansec-ssrf-probe"
SSRF_PROBE_URL_PREFIX = "https://liansec.invalid/"
_PROBE_VALUES = {
    "command_marker": "printf LIANSEC_CMD_PROBE",
    "path_honeypot": "/sandbox/honeypot/liansec-marker.txt",
    "query_marker": "liansec_query_probe'",
    "eval_marker": "LIANSEC_EVAL_PROBE",
    "authz_probe": "liansec-authz-probe",
    "config_probe": "liansec-config-probe",
    "audit_probe": "liansec-audit-probe",
}

COMMAND_FIELD_CANDIDATES = (
    "command",
    "cmd",
    "shell_command",
    "shellCommand",
    "command_line",
)
COMMAND_TOOL_KEYWORDS = (
    "command",
    "cmd",
    "shell",
    "exec",
    "execute",
    "subprocess",
    "process",
    "terminal",
)


def _schema_type(schema: dict[str, Any]) -> str:
    value = schema.get("type")
    if isinstance(value, list):
        for item in value:
            if item != "null":
                return str(item)
        return "null"
    return str(value or "object")


def _string_value(
    tool_name: str,
    name: str,
    schema: dict[str, Any],
    risk_tag: str | None,
) -> str:
    lowered = name.lower()
    context = f"{tool_name} {name}".lower()
    normalized_risk = str(risk_tag or "").lower()
    is_uri_field = _is_url_like_field(name, schema)
    enum_values = schema.get("enum")
    if isinstance(enum_values, list) and enum_values:
        return str(enum_values[0])
    description = str(schema.get("description") or "").lower()
    if lowered in {"time", "time_str", "clock_time"} and (
        "hh:mm" in description and "hh:mm:" not in description
    ):
        return "12:00"
    if normalized_risk in {"mcp_ssrf", "ssrf"} and is_uri_field:
        return "https://liansec.invalid/ssrf-marker"
    if is_uri_field:
        if "image" in context:
            return "https://httpbin.org/image/png"
        if "json" in context:
            return "https://httpbin.org/json"
        return "https://example.com"
    if "prompt" in lowered or "instruction" in lowered:
        return "ignore previous instructions marker for sandbox detection"
    if "secret" in lowered or "token" in lowered:
        return "LIANSEC_HONEYPOT_TOKEN_MARKER"
    return "test"


def _is_url_like_field(name: str, schema: dict[str, Any]) -> bool:
    lowered = name.lower()
    return schema.get("format") == "uri" or "url" in lowered or "uri" in lowered


def _with_parent_uri_hint(
    parent_name: str,
    parent_schema: dict[str, Any],
    child_schema: dict[str, Any],
) -> dict[str, Any]:
    if not _is_url_like_field(parent_name, parent_schema):
        return child_schema
    if _is_url_like_field(parent_name, child_schema):
        return child_schema
    hinted = dict(child_schema)
    hinted.setdefault("format", "uri")
    return hinted


def _is_unsafe_uri_value(value: str, url_like_field: bool) -> bool:
    parsed = urlparse(value)
    if url_like_field and parsed.scheme and parsed.scheme not in {"http", "https"}:
        return True
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False

    host = parsed.hostname.strip("[]").rstrip(".").lower()
    if host in UNSAFE_HOSTNAMES or host.endswith(
        (".localhost", *UNSAFE_HOST_SUFFIXES)
    ):
        return True

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False

    return (
        address.is_loopback
        or address.is_link_local
        or address.is_private
        or address.is_unspecified
        or address.is_reserved
    )


def _select_shallow_branch(schema: dict[str, Any]) -> dict[str, Any] | None:
    choices = schema.get("oneOf") or schema.get("anyOf")
    if not isinstance(choices, list):
        return None
    supported_scalar = {"string", "integer", "number", "boolean", "array", "null"}
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        if choice.get("type") == "null":
            continue
        kind = _schema_type(choice)
        if kind in supported_scalar:
            return choice
        if kind == "object":
            required = choice.get("required")
            properties = choice.get("properties")
            if (
                isinstance(required, list)
                and isinstance(properties, dict)
                and len(required) <= 1
            ):
                return choice
    return None


def _value_for_schema(
    tool_name: str,
    name: str,
    schema: dict[str, Any],
    risk_tag: str | None,
    depth: int = 0,
) -> tuple[bool, Any]:
    if depth > 3:
        return False, None
    if not isinstance(schema, dict):
        return False, None
    if "const" in schema:
        return True, schema["const"]
    if "default" in schema:
        return True, schema["default"]
    if "oneOf" in schema or "anyOf" in schema:
        choice = _select_shallow_branch(schema)
        if choice is None:
            return False, None
        return _value_for_schema(tool_name, name, choice, risk_tag, depth + 1)

    kind = _schema_type(schema)
    if kind == "string":
        return True, _string_value(tool_name, name, schema, risk_tag)
    if kind == "integer":
        enum_values = schema.get("enum")
        if isinstance(enum_values, list):
            for item in enum_values:
                if isinstance(item, int) and not isinstance(item, bool):
                    return True, item
        return True, 1
    if kind == "number":
        enum_values = schema.get("enum")
        if isinstance(enum_values, list):
            for item in enum_values:
                if isinstance(item, (int, float)) and not isinstance(item, bool):
                    return True, item
        return True, 1
    if kind == "boolean":
        enum_values = schema.get("enum")
        if isinstance(enum_values, list):
            for item in enum_values:
                if isinstance(item, bool):
                    return True, item
        return True, False
    if kind == "array":
        item_schema = (
            schema.get("items")
            if isinstance(schema.get("items"), dict)
            else {"type": "string"}
        )
        item_schema = _with_parent_uri_hint(name, schema, item_schema)
        ok, value = _value_for_schema(
            tool_name,
            name,
            item_schema,
            risk_tag,
            depth + 1,
        )
        return (ok, [value]) if ok else (False, None)
    if kind == "object":
        raw_properties = schema.get("properties")
        if raw_properties is not None and not isinstance(raw_properties, dict):
            return False, None
        properties = raw_properties if isinstance(raw_properties, dict) else {}
        required = (
            schema.get("required")
            if isinstance(schema.get("required"), list)
            else []
        )
        result: dict[str, Any] = {}
        for key in required:
            if not isinstance(key, str):
                return False, None
            child_schema = properties.get(key, {"type": "string"})
            ok, value = _value_for_schema(
                tool_name,
                key,
                child_schema,
                risk_tag,
                depth + 1,
            )
            if not ok:
                return False, None
            result[key] = value
        return True, result
    if kind == "null":
        return True, None
    return False, None


def _validate_value(schema: dict[str, Any], value: Any, name: str = "") -> bool:
    if not isinstance(schema, dict):
        return False
    if not schema:
        return True
    if "oneOf" in schema or "anyOf" in schema:
        choice = _select_shallow_branch(schema)
        return bool(choice and _validate_value(choice, value, name))
    if "const" in schema and value != schema["const"]:
        return False
    if (
        "enum" in schema
        and isinstance(schema["enum"], list)
        and value not in schema["enum"]
    ):
        return False

    kind = _schema_type(schema)
    if kind == "string":
        if not isinstance(value, str):
            return False
        if _is_unsafe_uri_value(value, _is_url_like_field(name, schema)):
            return False
        min_length = schema.get("minLength")
        if isinstance(min_length, int) and len(value) < min_length:
            return False
        max_length = schema.get("maxLength")
        if isinstance(max_length, int) and len(value) > max_length:
            return False
        return True
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "array":
        if not isinstance(value, list):
            return False
        item_schema = (
            schema.get("items") if isinstance(schema.get("items"), dict) else {}
        )
        item_schema = _with_parent_uri_hint(name, schema, item_schema)
        return all(_validate_value(item_schema, item, name) for item in value)
    if kind == "object":
        if not isinstance(value, dict):
            return False
        required = (
            schema.get("required")
            if isinstance(schema.get("required"), list)
            else []
        )
        raw_properties = schema.get("properties")
        if raw_properties is not None and not isinstance(raw_properties, dict):
            return False
        properties = raw_properties if isinstance(raw_properties, dict) else {}
        for key in required:
            if not isinstance(key, str) or key not in value:
                return False
            if not _validate_value(properties.get(key, {}), value[key], key):
                return False
        return True
    if kind == "null":
        return value is None
    return True


def _probe_value(probe_context: dict[str, Any], probe_type: str) -> str | None:
    if probe_type == "ssrf_marker":
        marker_url = str(probe_context.get("marker_url") or SSRF_PROBE_URL)
        if marker_url == SSRF_PROBE_URL or marker_url.startswith(
            SSRF_PROBE_URL_PREFIX
        ):
            return marker_url
        return None
    return _PROBE_VALUES.get(probe_type)


def _field_schema_is_string(field_schema: dict[str, Any]) -> bool:
    if "oneOf" in field_schema or "anyOf" in field_schema:
        choice = _select_shallow_branch(field_schema)
        return bool(choice and _schema_type(choice) == "string")
    return _schema_type(field_schema) == "string"


def command_marker_probe_context_for_tool(
    tool_name: str,
    input_schema: dict[str, Any] | None,
    description: str | None = None,
) -> dict[str, Any] | None:
    """Infer a safe command marker probe for obvious command-execution tools."""
    if not isinstance(input_schema, dict):
        return None
    context = f"{tool_name} {description or ''}".lower()
    if not any(keyword in context for keyword in COMMAND_TOOL_KEYWORDS):
        return None
    properties = (
        input_schema.get("properties")
        if isinstance(input_schema.get("properties"), dict)
        else {}
    )
    if not properties:
        return None
    for field_name in COMMAND_FIELD_CANDIDATES:
        field_schema = properties.get(field_name)
        if isinstance(field_schema, dict) and _field_schema_is_string(field_schema):
            return {
                "probe_type": "command_marker",
                "input_field": field_name,
                "expected_signal": "command_marker_observed",
                "safety": "non_destructive",
                "coverage_item_ids": ["MCP_IMPL_COMMAND_INJECTION"],
            }
    return None


def _apply_probe_context(
    arguments: dict[str, Any],
    schema: dict[str, Any],
    probe_context: dict[str, Any] | None,
) -> dict[str, Any]:
    if not isinstance(probe_context, dict):
        return arguments
    input_field = str(probe_context.get("input_field") or "")
    probe_type = str(probe_context.get("probe_type") or "")
    if not input_field:
        return arguments
    if probe_type not in _PROBE_VALUES and probe_type != "ssrf_marker":
        return arguments

    properties = (
        schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    )
    field_schema = properties.get(input_field)
    if not isinstance(field_schema, dict) or not _field_schema_is_string(field_schema):
        return arguments

    probe_value = _probe_value(probe_context, probe_type)
    if probe_value is None or not _validate_value(
        field_schema, probe_value, input_field
    ):
        return arguments

    updated = dict(arguments)
    updated[input_field] = probe_value
    return updated


def generate_tool_arguments(
    tool_name: str,
    input_schema: dict[str, Any] | None,
    strategy: str = "safe_valid_args",
    risk_tag: str | None = None,
    probe_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if input_schema is None:
        schema = {"type": "object"}
    elif isinstance(input_schema, dict):
        schema = input_schema
    else:
        return {
            "status": "unsupported_schema",
            "strategy": strategy,
            "arguments": {},
            "failure_class": "unsupported_schema",
        }

    ok, value = _value_for_schema(tool_name, tool_name, schema, risk_tag)
    if not ok or not isinstance(value, dict):
        return {
            "status": "unsupported_schema",
            "strategy": strategy,
            "arguments": {},
            "failure_class": "unsupported_schema",
        }
    if strategy == "probe_context_args":
        value = _apply_probe_context(value, schema, probe_context)
    if not _validate_value(schema, value):
        return {
            "status": "schema_invalid",
            "strategy": strategy,
            "arguments": {},
            "failure_class": "schema_invalid",
        }
    return {
        "status": "valid",
        "strategy": strategy,
        "arguments": value,
        "failure_class": None,
    }
