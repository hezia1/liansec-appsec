"""Deterministic read-only SRC MCP fetch runner."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import subprocess
import tempfile
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from backend.core.config import get_setting
from backend.db.models import (
    CredentialProfile,
    SRCPeriodicExecution,
    SRCPeriodicTask,
    User,
)
from backend.services.src_mcp_profiles import (
    SRCMCPProfileError,
    get_src_mcp_profile_for_use,
    resolve_src_mcp_runtime_config,
)
from backend.services.src_report_sync import strip_nul_deep

READ_TOOL_MARKERS = {
    "get",
    "list",
    "read",
    "search",
    "describe",
    "fetch",
}
DENIED_WRITE_TOOL_MARKERS = {
    "triage",
    "update",
    "state",
    "pay",
    "bounty",
    "close",
    "label",
    "severity",
    "submit",
    "send",
    "create",
    "delete",
    "resolve",
    "assign",
    "transition",
    "mutate",
}
DENIED_WRITE_TOOL_PREFIXES = (
    "add_",
    "approve_",
    "change_",
    "close_",
    "comment_",
    "create_",
    "delete_",
    "mutate_",
    "pay_",
    "publish_",
    "remove_",
    "resolve_",
    "send_",
    "set_",
    "submit_",
    "triage_",
    "update_",
)
SAFE_MCP_TOOL_COMPONENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
SECRET_KEY_MARKERS = (
    "authorization",
    "auth",
    "api_key",
    "apikey",
    "cookie",
    "password",
    "secret",
    "session",
    "token",
    "key",
)
SECRET_QUERY_MARKERS = SECRET_KEY_MARKERS + (
    "signature",
    "x_amz_signature",
    "x-amz-signature",
)


class MCPReadOnlyViolation(RuntimeError):
    """Raised when an MCP fetch attempts a write or unknown tool call."""


class MCPFetchError(RuntimeError):
    """Raised when the MCP fetch adapter fails."""


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _schema_digest(tool: dict[str, Any]) -> str:
    digest = hashlib.sha256(_canonical_json(tool).encode()).hexdigest()
    return f"sha256:{digest}"


def _safe_claude_mcp_tool_name(
    server_name: str | None,
    tool_name: str,
) -> str | None:
    if not server_name:
        return tool_name
    for component in (server_name, tool_name):
        if not SAFE_MCP_TOOL_COMPONENT_RE.fullmatch(component):
            return None
        if len(component.encode("utf-8")) > 200:
            return None
    return f"mcp__{server_name}__{tool_name}"


def classify_mcp_tool(tool: dict[str, Any]) -> dict[str, str]:
    """Classify an MCP tool as allowed read, denied write, or unknown."""
    name = str(tool.get("name") or "").strip()
    normalized = name.lower()
    server_name = str(tool.get("server_name") or "").strip() or None
    claude_tool_name = _safe_claude_mcp_tool_name(server_name, name)
    name_parts = [part for part in re.split(r"[^a-z0-9]+", normalized) if part]
    if not name:
        status = "skipped_unknown"
        reason = "Tool has no name"
    elif (
        normalized in {"list_reports", "get_report_details", "search_reports"}
        or normalized.startswith(
            ("get_", "list_", "read_", "search_", "describe_", "fetch_")
        )
        or (bool(name_parts) and name_parts[0] in READ_TOOL_MARKERS)
    ):
        status = "allowed_read"
        reason = "Tool name indicates read-only SRC retrieval"
    elif normalized.startswith(DENIED_WRITE_TOOL_PREFIXES) or any(
        marker in normalized for marker in DENIED_WRITE_TOOL_MARKERS
    ):
        status = "denied_write"
        reason = "Tool name or schema indicates external SRC writeback"
    else:
        status = "skipped_unknown"
        reason = "Tool does not look like a read-only SRC retrieval tool"
    return {
        "name": name,
        "server_name": server_name or "",
        "claude_tool_name": claude_tool_name or "",
        "status": status,
        "reason": reason,
        "schema_digest": _schema_digest(tool),
    }


CORE_FETCH_TOOL_MARKERS = (
    "companies",
    "company",
    "programs",
    "program",
    "stats",
    "report",
)
FETCH_TOOL_EXCLUDE_MARKERS = (
    "attachment",
    "comment",
    "label",
    "visibility",
)


def select_mcp_fetch_tools(
    classified_tools: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Select read-only tools that are relevant to fetching reports.

    Tool classification answers "is this read-only?". The fetch prompt needs a
    narrower answer: "should Claude use this while importing reports?". Comments,
    labels, and attachments can be read-only, but enabling them by default makes
    the model wander into large side channels and slows or destabilizes imports.
    """
    allowed_read = [
        tool for tool in classified_tools if tool["status"] == "allowed_read"
    ]
    selected = [
        tool
        for tool in allowed_read
        if any(marker in str(tool.get("name") or "").lower() for marker in CORE_FETCH_TOOL_MARKERS)
        and not any(
            marker in str(tool.get("name") or "").lower()
            for marker in FETCH_TOOL_EXCLUDE_MARKERS
        )
    ]
    return selected or allowed_read


def build_src_mcp_fetch_prompt(
    *,
    allowed_tools: list[dict[str, Any]],
    task_context: dict[str, Any],
) -> str:
    """Build a read-only fetch prompt naming only allowed tools."""
    allowed_names = [
        str(tool.get("name"))
        for tool in allowed_tools
        if tool.get("status") == "allowed_read" and tool.get("name")
    ]
    instructions = str(
        task_context.get("mcp_fetch_instructions") or ""
    ).strip()
    target_external_id = task_context.get("target_external_id")
    force_refresh = bool(task_context.get("force_refresh"))
    sections = [
        "Fetch SRC reports through MCP in read-only mode.",
        "Allowed MCP tools: " + ", ".join(allowed_names),
        "Return JSON only with a top-level reports array.",
        "Do not wrap the JSON in markdown fences or explanatory text.",
        "Call list_all_reports ONCE (it already paginates all pending pages); "
        "do not call list_reports/search_reports for discovery.",
        "Fetch details (get_report) for pending reports in ASCENDING report_id "
        "order — earliest-submitted (smallest id) first — and stop after the "
        "per-run limit; the pipeline caps and re-sorts anyway.",
        "Each report must include id/external_id, title, url, reporter, "
        "submitted_at, and body/raw_text when available.",
    ]
    if task_context.get("task_name"):
        sections.append("Task: " + str(task_context["task_name"]))
    if instructions:
        sections.append("Fetch instructions: " + instructions)
    if target_external_id:
        sections.append(
            "Target external report id: " + str(target_external_id)
        )
    if force_refresh:
        sections.append("Force refresh requested for matching reports.")
    return "\n".join(sections)


def _load_json_output(output: Any) -> Any:
    if isinstance(output, (list, dict)):
        return output
    if not isinstance(output, str):
        raise MCPFetchError("MCP fetch output must be JSON")
    text = output.strip()
    if not text:
        return []
    text = _extract_json_text(text)
    data = json.loads(text)
    if isinstance(data, dict) and "result" in data:
        result = data.get("result")
        if isinstance(result, str):
            return _load_json_output(result)
        return result
    return data


def _extract_json_text(text: str) -> str:
    """Extract the JSON payload from model output.

    Claude sometimes obeys the JSON shape but wraps it in a markdown code
    fence. The fetch pipeline must be tolerant here because the actual MCP
    calls already succeeded and failing on decorative fencing loses the data.
    """
    fenced = re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL | re.IGNORECASE)
    if fenced:
        return fenced.group(1).strip()
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        end = text.rfind(closer)
        if start != -1 and end != -1 and end > start:
            return text[start : end + 1].strip()
    return text


def _parse_claude_stream_json_output(
    stdout: str,
) -> tuple[str, list[dict[str, Any]]]:
    events: list[dict[str, Any]] = []
    final_result = ""
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        events.append(event)
        if event.get("type") == "result":
            result = event.get("result")
            if isinstance(result, str):
                final_result = result
            elif result is not None:
                final_result = _canonical_json(result)
    return final_result or stdout, events


def _report_external_id(report: dict[str, Any], index: int) -> str:
    for key in ("external_id", "id", "report_id"):
        value = report.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return f"mcp-{index + 1}"


def _report_raw_text(report: dict[str, Any]) -> str:
    for key in ("raw_text", "body", "content", "description"):
        value = report.get(key)
        if value is not None:
            if isinstance(value, dict):
                return _canonical_json(value)
            return str(value)
    sections = []
    for label, key in (
        ("Vulnerability Description", "vulnerability_description"),
        ("Validation Steps", "validation_steps"),
        ("Comments", "comments"),
    ):
        value = report.get(key)
        if value:
            sections.append(f"{label}:\n{value}")
    if sections:
        return "\n\n".join(sections)
    return ""


def _report_target_value(report: dict[str, Any]) -> str | None:
    target = report.get("external_target")
    if target is None:
        target = report.get("target")
    if isinstance(target, dict):
        for key in ("target", "url", "endpoint", "value", "name"):
            value = target.get(key)
            if value is not None and str(value).strip():
                return str(value).strip()
        return _canonical_json(target)
    if target is not None and str(target).strip():
        return str(target).strip()
    return None


def _report_raw_metadata(report: dict[str, Any]) -> dict[str, Any]:
    raw_payload = report.get("_raw_payload") if isinstance(report.get("_raw_payload"), dict) else report
    metadata: dict[str, Any] = {
        "raw_keys": sorted(str(key) for key in raw_payload.keys()),
        "raw_payload": _redact_value(raw_payload),
    }
    if "attachments" in report:
        metadata["attachments"] = _redact_value(report.get("attachments"))
    if "target" in report:
        metadata["target"] = _redact_value(report.get("target"))
    if "_sync_error" in report:
        metadata["_sync_error"] = _redact_value(report.get("_sync_error"))
    return metadata


def parse_mcp_fetch_output(
    output: str | dict[str, Any] | list[Any],
) -> list[dict]:
    """Normalize MCP fetch JSON into periodic executor report dictionaries."""
    data = _load_json_output(output)
    if isinstance(data, dict):
        reports = data.get("reports", [])
    else:
        reports = data
    if not isinstance(reports, list):
        raise MCPFetchError("MCP fetch output reports must be an array")

    normalized_reports: list[dict] = []
    for index, item in enumerate(reports):
        if not isinstance(item, dict):
            continue
        external_id = _report_external_id(item, index)
        filename = str(
            item.get("filename") or f"src-mcp-{external_id}.html"
        )
        normalized_reports.append(
            {
                "filename": filename,
                "file_type": str(item.get("file_type") or "html"),
                "external_id": external_id,
                "raw_text": _report_raw_text(item),
                "external_title": item.get("external_title")
                or item.get("title"),
                "external_url": item.get("external_url") or item.get("url"),
                "submitter_handle": item.get("submitter_handle")
                or item.get("reporter")
                or item.get("submitter"),
                "submitted_at": item.get("submitted_at"),
                "external_state": item.get("external_state") or item.get("state"),
                "external_severity": item.get("external_severity")
                or item.get("severity"),
                "external_labels": item.get("external_labels")
                or item.get("labels"),
                "external_target": _report_target_value(item),
                "external_company": item.get("external_company")
                or item.get("company"),
                "external_program": item.get("external_program")
                or item.get("program"),
                "external_raw_metadata": _report_raw_metadata(item),
                "_sync_error": item.get("_sync_error"),
            }
        )
    return normalized_reports


def _redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, child in value.items():
            normalized = str(key).lower().replace("-", "_")
            if any(marker in normalized for marker in SECRET_KEY_MARKERS):
                redacted[key] = "***"
            else:
                redacted[key] = _redact_value(child)
        return redacted
    if isinstance(value, list):
        return [_redact_value(child) for child in value]
    if isinstance(value, str):
        return _redact_string(value)
    return value


def _redact_runtime_config(value: Any) -> Any:
    def visit(child: Any, *, key_name: str = "") -> Any:
        if isinstance(child, dict):
            if key_name == "mcd_src":
                return _redact_mcd_src_config(child)
            redacted: dict[str, Any] = {}
            for key, value in child.items():
                normalized = str(key).lower().replace("-", "_")
                if any(marker in normalized for marker in SECRET_KEY_MARKERS):
                    redacted[key] = "***"
                else:
                    redacted[key] = visit(value, key_name=str(key))
            return redacted
        if isinstance(child, list):
            return [visit(item) for item in child]
        return _redact_value(child)

    return visit(value)


def _redact_mcd_src_config(value: dict[str, Any]) -> dict[str, Any]:
    redacted = _redact_value(value)
    if not isinstance(redacted, dict):
        return {}
    for key in (
        "base_url",
        "email",
        "allowed_hosts",
        "password",
        "sidecar_token",
    ):
        if key in redacted:
            redacted[key] = "***" if key != "allowed_hosts" else ["***"]
    return redacted


def _collect_secret_strings(value: Any, *, parent_key: str = "") -> set[str]:
    secrets: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = str(key).lower().replace("-", "_")
            if any(marker in normalized for marker in SECRET_KEY_MARKERS):
                if isinstance(child, str) and child:
                    secrets.add(child)
                    lowered = child.lower()
                    for prefix in ("bearer ", "basic "):
                        if lowered.startswith(prefix):
                            secrets.add(child[len(prefix) :])
                continue
            secrets.update(_collect_secret_strings(child, parent_key=normalized))
        return secrets
    if isinstance(value, list):
        for child in value:
            secrets.update(_collect_secret_strings(child, parent_key=parent_key))
    return secrets


def _collect_mcd_identity_strings(value: Any) -> set[str]:
    collected: set[str] = set()

    def visit(child: Any, *, key_name: str = "") -> None:
        if isinstance(child, dict):
            if key_name == "mcd_src":
                collected.update(_mcd_identity_strings_from_config(child))
            for key, value in child.items():
                visit(value, key_name=str(key))
        elif isinstance(child, list):
            for item in child:
                visit(item)

    visit(value)
    return collected


def _mcd_identity_strings_from_config(value: dict[str, Any]) -> set[str]:
    collected: set[str] = set()
    for key in ("base_url", "email", "sidecar_token", "password"):
        child = value.get(key)
        if isinstance(child, str) and child:
            collected.add(child)
    allowed_hosts = value.get("allowed_hosts")
    if isinstance(allowed_hosts, list):
        for host in allowed_hosts:
            if isinstance(host, str) and host:
                collected.add(host)
    return collected


def _redact_diagnostic_text(value: str, secrets: set[str]) -> str:
    redacted = _redact_string(value)
    if redacted == "***":
        return redacted
    for secret in sorted(secrets, key=len, reverse=True):
        if secret:
            redacted = redacted.replace(secret, "***")
    redacted = re.sub(
        r"(?i)(authorization|cookie)\s*:\s*(bearer|basic)?\s*[^\s,;]+",
        r"\1: ***",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(token|secret|password|api[_-]?key|session|signature)=([^\s&;,]+)",
        r"\1=***",
        redacted,
    )
    return redacted


def _redact_string(value: str) -> str:
    lowered = value.lower()
    if lowered.startswith(("bearer ", "basic ")):
        return "***"
    if "authorization:" in lowered or "cookie:" in lowered:
        return "***"

    try:
        parsed = urlsplit(value)
    except ValueError:
        return value
    if not parsed.scheme or not parsed.netloc or not parsed.query:
        return value

    changed = False
    query = []
    for key, child in parse_qsl(parsed.query, keep_blank_values=True):
        normalized = key.lower().replace("-", "_")
        if any(marker.replace("-", "_") in normalized for marker in SECRET_QUERY_MARKERS):
            query.append((key, "***"))
            changed = True
        else:
            query.append((key, child))
    if not changed:
        return value
    return urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            urlencode(query),
            parsed.fragment,
        )
    )


def _extract_tool_name(event: dict[str, Any]) -> str | None:
    for key in ("tool_name", "tool", "name"):
        value = event.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    function_value = event.get("function")
    if isinstance(function_value, dict):
        value = function_value.get("name")
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _iter_tool_calls(transcript: Any):
    if isinstance(transcript, list):
        for item in transcript:
            yield from _iter_tool_calls(item)
        return
    if not isinstance(transcript, dict):
        return
    tool_name = _extract_tool_name(transcript)
    if tool_name:
        yield {
            "tool_name": tool_name,
            "arguments": transcript.get("arguments")
            or transcript.get("args")
            or transcript.get("input")
            or {},
        }
    for key in ("events", "messages", "content", "tool_calls"):
        child = transcript.get(key)
        if isinstance(child, (list, dict)):
            yield from _iter_tool_calls(child)


def validate_mcp_tool_call_transcript(
    transcript: Any,
    allowed_tools: list[dict[str, Any]],
) -> None:
    """Reject any MCP tool call not present in the allowed read set."""
    allowed_names = {
        str(tool.get("name"))
        for tool in allowed_tools
        if tool.get("status") == "allowed_read" and tool.get("name")
    }
    allowed_names |= {
        str(tool.get("claude_tool_name"))
        for tool in allowed_tools
        if tool.get("status") == "allowed_read"
        and tool.get("claude_tool_name")
    }
    for call in _iter_tool_calls(transcript):
        tool_name = str(call["tool_name"])
        if tool_name not in allowed_names:
            raise MCPReadOnlyViolation(
                f"MCP tool call is not allowed in read-only fetch: {tool_name}"
            )


def _normalize_mcd_stdio_args(args) -> list[str]:
    """把指向具体 backend .py 的 MCD stdio 启动参数改为模块式。

    发布包会编译 .py→.pyc 并删除 backend/*.py，直接 spawn
    /app/backend/services/mcd_src_mcp.py 会在生产找不到文件。
    python3 -m backend.services.mcd_src_mcp 在 dev(.py) 与
    release(.pyc) 下均可导入。
    """
    out = [str(a) for a in (args or [])]
    if not out:
        return out
    if out[0].endswith("mcd_src_mcp.py"):
        return ["-m", "backend.services.mcd_src_mcp", *out[1:]]
    return out


def discover_mcp_tools(
    runtime_config: dict[str, Any],
    timeout_seconds: int,
) -> list[dict[str, Any]]:
    """Discover available tools from a resolved MCP config."""
    tools = (
        runtime_config.get("tools")
        or runtime_config.get("mcp_tools")
        or []
    )
    if isinstance(tools, list) and tools:
        return [tool for tool in tools if isinstance(tool, dict)]

    return asyncio.run(
        _discover_mcp_tools_async(runtime_config, timeout_seconds)
    )


def _configured_mcp_servers(
    runtime_config: dict[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    servers = runtime_config.get("mcpServers")
    if not isinstance(servers, dict):
        return []
    selected = runtime_config.get("server_name")
    configured: list[tuple[str, dict[str, Any]]] = []
    for name, server in servers.items():
        if selected and name != selected:
            continue
        if isinstance(server, dict):
            configured.append((str(name), server))
    return configured


def _tool_to_dict(tool: Any, server_name: str) -> dict[str, Any]:
    if hasattr(tool, "model_dump"):
        data = tool.model_dump(mode="json")
    elif hasattr(tool, "dict"):
        data = tool.dict()
    elif isinstance(tool, dict):
        data = dict(tool)
    else:
        data = {
            "name": getattr(tool, "name", ""),
            "description": getattr(tool, "description", ""),
        }
        schema = getattr(tool, "inputSchema", None) or getattr(
            tool,
            "input_schema",
            None,
        )
        if schema is not None:
            data["inputSchema"] = schema
    data["server_name"] = server_name
    return data


async def _list_server_tools(
    server_name: str,
    server_config: dict[str, Any],
    timeout_seconds: int,
) -> list[dict[str, Any]]:
    from mcp import ClientSession
    from mcp.client.sse import sse_client
    from mcp.client.streamable_http import streamablehttp_client

    # ── stdio server (direct transport, ADD-Strike compatible) ──
    command = server_config.get("command")
    if command and "url" not in server_config:
        args = server_config.get("args") or []
        if isinstance(args, str):
            args = [args]
        args = _normalize_mcd_stdio_args(args)
        env = server_config.get("env")
        merged_env = {**os.environ, **env} if isinstance(env, dict) else None
        try:
            from mcp.client.stdio import (
                StdioServerParameters,
                stdio_client as _stdio_client,
            )

            stdio_params = StdioServerParameters(
                command=command,
                args=args,
                env=merged_env,
            )
            try:
                _real_err = open('/dev/stderr', 'wb')
            except OSError:
                _real_err = open(os.devnull, 'wb')
            try:
                async with _stdio_client(
                    stdio_params,
                    errlog=_real_err,
                ) as (read_stream, write_stream):
                    async with ClientSession(
                        read_stream,
                        write_stream,
                    ) as session:
                        await asyncio.wait_for(
                            session.initialize(),
                            timeout=timeout_seconds,
                        )
                        result = await asyncio.wait_for(
                            session.list_tools(),
                            timeout=timeout_seconds,
                        )
                        return [
                            _tool_to_dict(tool, server_name)
                            for tool in result.tools
                        ]
            finally:
                _real_err.close()
        except Exception as exc:
            import logging

            logging.getLogger(__name__).warning(
                "Stdio MCP tool discovery failed for %s: %s",
                server_name,
                exc,
            )
            return []

    server_type = (
        str(server_config.get("type") or "http").lower().replace("_", "-")
    )
    url = str(server_config.get("url") or "").strip()
    headers = server_config.get("headers")
    headers = headers if isinstance(headers, dict) else None
    if not url:
        return []

    if server_type in ("http", "streamable-http"):
        async with streamablehttp_client(
            url,
            headers=headers,
            timeout=timeout_seconds,
            sse_read_timeout=timeout_seconds,
        ) as (read_stream, write_stream, _session_id):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.list_tools()
                return [
                    _tool_to_dict(tool, server_name)
                    for tool in result.tools
                ]

    if server_type == "sse":
        async with sse_client(
            url,
            headers=headers,
            timeout=timeout_seconds,
            sse_read_timeout=timeout_seconds,
        ) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.list_tools()
                return [
                    _tool_to_dict(tool, server_name)
                    for tool in result.tools
                ]

    return []


async def _discover_mcp_tools_async(
    runtime_config: dict[str, Any],
    timeout_seconds: int,
) -> list[dict[str, Any]]:
    discovered: list[dict[str, Any]] = []
    for server_name, server_config in _configured_mcp_servers(runtime_config):
        discovered.extend(
            await _list_server_tools(
                server_name,
                server_config,
                timeout_seconds,
            )
        )
    return discovered


def _write_runtime_config(runtime_config: dict[str, Any]) -> str:
    fd, path = tempfile.mkstemp(prefix="src-mcp-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(runtime_config, handle)
        os.chmod(path, 0o600)
        return path
    except Exception:
        try:
            os.unlink(path)
        finally:
            raise


def run_mcp_fetch_with_claude(
    runtime_config_path: str,
    allowed_tools: list[dict[str, Any]],
    task_context: dict[str, Any],
) -> dict[str, Any]:
    """Run the read-only MCP fetch prompt through the configured CLI."""
    prompt = build_src_mcp_fetch_prompt(
        allowed_tools=allowed_tools,
        task_context=task_context,
    )
    timeout = int(get_setting("src_mcp_fetch_timeout_seconds", "600"))
    max_turns = str(int(get_setting("src_mcp_fetch_max_turns", "80")))
    allowed_names = [
        str(tool.get("claude_tool_name") or tool["name"])
        for tool in allowed_tools
        if tool.get("status") == "allowed_read"
    ]
    if not allowed_names:
        raise MCPFetchError("No read-only MCP tools were discovered")
    cmd = [
        "claude",
        "--print",
        "--output-format",
        "stream-json",
        "--verbose",
        "--mcp-config",
        runtime_config_path,
        "--strict-mcp-config",
        "--max-turns",
        max_turns,
        "--allowedTools",
        ",".join(allowed_names),
        "-p",
        prompt,
    ]
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise MCPFetchError("SRC MCP fetch command failed")
    output, transcript = _parse_claude_stream_json_output(result.stdout)
    return {
        "stdout": output,
        "stderr": result.stderr,
        "transcript": transcript,
    }


def _user_for_task(db, task: SRCPeriodicTask) -> User | None:
    if not task.created_by:
        return None
    return db.query(User).filter_by(id=task.created_by).first()


def _runtime_config_for_task(db, task: SRCPeriodicTask) -> dict[str, Any]:
    if not task.mcp_credential_profile_id:
        return {}
    profile = (
        db.query(CredentialProfile)
        .filter_by(id=task.mcp_credential_profile_id, kind="src_mcp")
        .first()
    )
    if profile is None:
        raise SRCMCPProfileError("SRC MCP profile not found")
    owner_user = db.query(User).filter_by(id=profile.created_by).first()
    if owner_user is None:
        raise SRCMCPProfileError("SRC MCP profile owner is required")
    profile = get_src_mcp_profile_for_use(
        db,
        owner_user,
        task.mcp_credential_profile_id,
    )
    runtime_config = resolve_src_mcp_runtime_config(db, owner_user, profile)
    if task.mcp_server_name:
        runtime_config["server_name"] = task.mcp_server_name
    return runtime_config


def _diagnostics(
    *,
    runtime_config: dict[str, Any],
    classified_tools: list[dict[str, Any]],
    transcript: Any | None = None,
    output_preview: str | None = None,
    stderr_tail: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    secret_strings = _collect_secret_strings(runtime_config)
    secret_strings.update(_collect_mcd_identity_strings(runtime_config))
    diagnostics = {
        "runtime_config": _redact_runtime_config(runtime_config),
        "tools": classified_tools,
    }
    if transcript is not None:
        diagnostics["transcript"] = _redact_value(transcript)
    if output_preview:
        diagnostics["output_preview"] = _redact_diagnostic_text(
            output_preview[:4000],
            secret_strings,
        )
    if stderr_tail:
        diagnostics["stderr_tail"] = _redact_diagnostic_text(
            stderr_tail[-4000:],
            secret_strings,
        )
    if error:
        diagnostics["error"] = _redact_diagnostic_text(error, secret_strings)
    return strip_nul_deep(diagnostics)


def fetch_reports_via_mcp(
    task: SRCPeriodicTask,
    execution: SRCPeriodicExecution,
    db,
    target_external_id: str | None = None,
    force_refresh: bool = False,
    queue_parse: bool = True,
    metadata_only: bool = False,
) -> dict:
    """Fetch SRC reports through MCP, then persist after read-only guards."""
    runtime_config = _runtime_config_for_task(db, task)
    discovery_timeout = int(
        get_setting("src_mcp_tool_discovery_timeout_seconds", "60")
    )
    tools = discover_mcp_tools(runtime_config, discovery_timeout)
    classified_tools = [classify_mcp_tool(tool) for tool in tools]
    allowed_tools = select_mcp_fetch_tools(classified_tools)
    if not allowed_tools:
        execution.fetch_diagnostics = _diagnostics(
            runtime_config=runtime_config,
            classified_tools=classified_tools,
            error="No read-only MCP tools were discovered",
        )
        db.commit()
        raise MCPFetchError("No read-only MCP tools were discovered")
    context = {
        "task_name": task.name,
        "mcp_fetch_instructions": task.mcp_fetch_instructions,
        "target_external_id": target_external_id,
        "force_refresh": force_refresh,
    }
    direct_error: str | None = None
    try:
        reports = fetch_reports_directly_via_mcp(
            runtime_config,
            allowed_tools,
            task=task,
            target_external_id=target_external_id,
            force_refresh=force_refresh,
            db=db,
        )
        execution.fetch_diagnostics = _diagnostics(
            runtime_config=runtime_config,
            classified_tools=classified_tools,
            output_preview=_canonical_json({"reports": reports})[:4000],
        )
        from backend.services.periodic_executor import _process_fetched_reports

        return _process_fetched_reports(
            reports,
            task,
            db,
            execution=execution,
            advance_cursor=not (target_external_id or force_refresh),
            force_refresh=force_refresh,
            target_external_id=target_external_id,
            queue_parse=queue_parse,
            metadata_only=metadata_only,
        )
    except Exception as exc:
        direct_error = str(exc)

    runtime_config_path = _write_runtime_config(runtime_config)
    result: dict[str, Any] | None = None
    transcript: Any | None = None
    try:
        result = run_mcp_fetch_with_claude(
            runtime_config_path,
            allowed_tools,
            context,
        )
        transcript = result.get("transcript")
        validate_mcp_tool_call_transcript(transcript, allowed_tools)
        reports = parse_mcp_fetch_output(result.get("stdout", ""))
        # 与 direct 路径保持同一落库口径：按报告ID升序 + 每轮 limit 截断，
        # 避免两条路径取出不同批次导致跨轮去重口径漂移。
        if isinstance(reports, list):
            reports = sorted(
                reports,
                key=lambda r: _numeric_report_sort_key(
                    _report_id(r) if isinstance(r, dict) else None
                ),
            )
            _ai_limit = int(get_setting("src_mcp_fetch_report_limit", "10"))
            reports = reports[:_ai_limit]
        execution.fetch_diagnostics = _diagnostics(
            runtime_config=runtime_config,
            classified_tools=classified_tools,
            transcript=transcript,
        )
        from backend.services.periodic_executor import _process_fetched_reports

        return _process_fetched_reports(
            reports,
            task,
            db,
            execution=execution,
            advance_cursor=not (target_external_id or force_refresh),
            force_refresh=force_refresh,
            target_external_id=target_external_id,
            queue_parse=queue_parse,
            metadata_only=metadata_only,
        )
    except Exception as exc:
        execution.fetch_diagnostics = _diagnostics(
            runtime_config=runtime_config,
            classified_tools=classified_tools,
            transcript=transcript,
            output_preview=f"direct_fetch_error={direct_error}\n"
            + str((result or {}).get("stdout") or ""),
            stderr_tail=str((result or {}).get("stderr") or ""),
            error=str(exc),
        )
        try:
            db.rollback()
        except Exception:
            pass
        db.commit()
        raise
    finally:
        try:
            os.unlink(runtime_config_path)
        except OSError:
            pass


async def _call_server_tool(
    server_name: str,
    server_config: dict[str, Any],
    tool_name: str,
    arguments: dict[str, Any],
    timeout_seconds: int,
) -> dict[str, Any]:
    from mcp import ClientSession
    from mcp.client.sse import sse_client
    from mcp.client.streamable_http import streamablehttp_client

    # ── stdio server (direct transport, ADD-Strike compatible) ──
    command = server_config.get("command")
    if command and "url" not in server_config:
        from mcp.client.stdio import StdioServerParameters, stdio_client
        args = server_config.get("args") or []
        if isinstance(args, str):
            args = [args]
        args = _normalize_mcd_stdio_args(args)
        env = server_config.get("env")
        merged_env = {**os.environ, **env} if isinstance(env, dict) else None
        params = StdioServerParameters(
            command=command,
            args=args,
            env=merged_env,
        )
        try:
            _real_err = open('/dev/stderr', 'wb')
        except OSError:
            _real_err = open(os.devnull, 'wb')
        async with stdio_client(params, errlog=_real_err) as (
            read_stream,
            write_stream,
        ):
            async with ClientSession(read_stream, write_stream) as session:
                await asyncio.wait_for(
                    session.initialize(), timeout=timeout_seconds
                )
                result = await asyncio.wait_for(
                    session.call_tool(tool_name, arguments),
                    timeout=timeout_seconds,
                )
                return _mcp_result_to_dict(result)

    server_type = (
        str(server_config.get("type") or "http").lower().replace("_", "-")
    )
    url = str(server_config.get("url") or "").strip()
    headers = server_config.get("headers")
    headers = headers if isinstance(headers, dict) else None
    if not url:
        raise MCPFetchError("MCP server URL is required")

    if server_type in ("http", "streamable-http"):
        async with streamablehttp_client(
            url,
            headers=headers,
            timeout=timeout_seconds,
            sse_read_timeout=timeout_seconds,
        ) as (read_stream, write_stream, _session_id):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.call_tool(tool_name, arguments)
                return _mcp_result_to_dict(result)

    if server_type == "sse":
        async with sse_client(
            url,
            headers=headers,
            timeout=timeout_seconds,
            sse_read_timeout=timeout_seconds,
        ) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.call_tool(tool_name, arguments)
                return _mcp_result_to_dict(result)

    raise MCPFetchError(f"Unsupported MCP server type: {server_type}")


def _mcp_result_to_dict(result: Any) -> dict[str, Any]:
    if hasattr(result, "model_dump"):
        return result.model_dump(mode="json")
    if hasattr(result, "dict"):
        return result.dict()
    if isinstance(result, dict):
        return result
    return {"result": str(result)}


def _mcp_payload_result(result: dict[str, Any]) -> Any:
    structured = result.get("structuredContent")
    if isinstance(structured, dict) and "result" in structured:
        return structured.get("result")
    if "result" in result:
        return result.get("result")

    content = result.get("content")
    candidates: list[Any]
    if isinstance(content, list):
        candidates = content
    else:
        candidates = [content]
    for item in candidates:
        if isinstance(item, dict):
            if "text" in item:
                item = item.get("text")
            elif "result" in item:
                return item.get("result")
        if isinstance(item, str) and item.strip():
            try:
                parsed = json.loads(item)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict) and "result" in parsed:
                return parsed.get("result")
            return parsed
    return None


def _tool_by_name(tools: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {
        str(tool.get("name") or ""): tool
        for tool in tools
        if tool.get("status") == "allowed_read" and tool.get("name")
    }


def _first_company_slug(companies: Any) -> str | None:
    if isinstance(companies, list):
        for item in companies:
            if isinstance(item, dict):
                value = item.get("slug") or item.get("name") or item.get("title")
            else:
                value = item
            if value:
                return str(value)
    return None


def _first_program_slug(programs: Any) -> str | None:
    if isinstance(programs, list):
        for item in programs:
            if item:
                return str(item)
    return None


def _report_id(report: dict[str, Any]) -> str | None:
    for key in ("id", "external_id", "report_id"):
        value = report.get(key)
        if value:
            return str(value)
    return None


def _numeric_report_sort_key(report_id: Any) -> tuple:
    rid = str(report_id or "").strip()
    if rid.isdigit():
        return (int(rid), "")
    return (1 << 40, rid)


def _normalize_direct_detail(detail: dict[str, Any], summary: dict[str, Any] | None = None) -> dict[str, Any]:
    summary = summary or {}
    report_id = _report_id(detail) or _report_id(summary) or ""
    body = _report_raw_text(detail)
    return {
        "id": report_id,
        "external_id": report_id,
        "title": detail.get("title") or summary.get("title"),
        "url": detail.get("url") or summary.get("url"),
        "reporter": detail.get("author") or summary.get("submitter") or summary.get("author"),
        "submitted_at": detail.get("submitted_at") or detail.get("created_at") or summary.get("created"),
        "severity": detail.get("severity") or summary.get("severity"),
        "state": detail.get("state") or summary.get("state") or summary.get("status"),
        "labels": detail.get("labels") or summary.get("labels"),
        "target": detail.get("target") or detail.get("system") or summary.get("target") or summary.get("system"),
        "attachments": detail.get("attachments"),
        "raw_text": body,
    }


def _normalize_direct_detail_report(
    detail: dict[str, Any],
    *,
    company: str,
    program: str,
    summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    raw_payload = {
        **detail,
        "company": company,
        "program": program,
    }
    return parse_mcp_fetch_output(
        [
            {
                **_normalize_direct_detail(detail, summary),
                "company": company,
                "program": program,
                "_raw_payload": raw_payload,
            }
        ]
    )[0]


def _is_mcd_toolchain(
    server_name: str,
    tools: dict[str, dict[str, Any]],
) -> bool:
    normalized_server = server_name.lower().replace("_", "-")
    return (
        normalized_server in {"mcd-src", "mcd"}
        or "list_all_reports" in tools
        or "get_report" in tools
    )


def _mcd_report_id_arg(report_id: str) -> int | str:
    return int(report_id) if str(report_id).isdigit() else str(report_id)


def _drop_locally_known_reports(
    db: Any,
    task: SRCPeriodicTask,
    summaries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """跳过本地已存在的报告，只保留需要拉取详情的待审核报告。"""
    from backend.services.src_report_sync import _load_existing, source_key_for_report

    kept: list[dict[str, Any]] = []
    for summary in summaries:
        ext_id = _report_id(summary)
        if not ext_id:
            continue
        source_key = source_key_for_report(task, summary)
        if _load_existing(db, source_key, ext_id) is None:
            kept.append(summary)
    return kept


def _mcd_reports_from_payload(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        for key in ("reports", "items", "data", "results"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        if payload:
            return [payload]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def _normalize_mcd_detail_report(
    detail: dict[str, Any],
    *,
    server_name: str,
    summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    summary = summary or {}
    report_id = _report_id(detail) or _report_id(summary) or ""
    raw_payload = {
        **summary,
        **detail,
        "company": server_name,
        "program": server_name,
    }
    normalized_input = {
        "id": report_id,
        "external_id": report_id,
        "title": detail.get("title") or summary.get("title"),
        "url": detail.get("url") or summary.get("url"),
        "reporter": (
            detail.get("submitter")
            or detail.get("reporter")
            or detail.get("author")
            or summary.get("submitter")
            or summary.get("reporter")
        ),
        "submitted_at": (
            detail.get("submitted_at")
            or detail.get("created_at")
            or summary.get("submitted_at")
            or summary.get("created_at")
        ),
        "severity": detail.get("severity") or summary.get("severity"),
        "state": (
            detail.get("status")
            or detail.get("state")
            or summary.get("status")
            or summary.get("state")
        ),
        "labels": detail.get("labels") or summary.get("labels"),
        "target": (
            detail.get("target")
            or detail.get("system")
            or summary.get("target")
            or summary.get("system")
        ),
        "company": server_name,
        "program": server_name,
        "raw_text": _report_raw_text(detail) or _report_raw_text(summary),
        "_raw_payload": raw_payload,
    }
    return parse_mcp_fetch_output([normalized_input])[0]


def _fetch_mcd_reports_directly(
    *,
    server_name: str,
    server_config: dict[str, Any],
    tools: dict[str, dict[str, Any]],
    task: SRCPeriodicTask,
    target_external_id: str | None,
    force_refresh: bool,
    db: Any = None,
) -> list[dict[str, Any]]:
    if "get_report" not in tools:
        raise MCPFetchError(
            "MCD direct MCP get_report tool is not available"
        )
    timeout = int(get_setting("src_mcp_fetch_direct_timeout_seconds", "120"))
    limit = int(get_setting("src_mcp_fetch_report_limit", "10"))

    summaries: list[dict[str, Any]] = []
    report_ids: list[str] = []
    if target_external_id:
        report_ids = [str(target_external_id)]
    else:
        if "list_all_reports" not in tools:
            raise MCPFetchError(
                "MCD direct MCP list_all_reports tool is not available"
            )
        # list_all_reports 只返回待审核报告（已审核不会出现），因此不做
        # id 游标增量：全量拉取待审核列表后按本地存在性对账，本地缺失的
        # （含被删除的报告）重新拉取详情。
        payload = _mcp_payload_result(
            asyncio.run(
                _call_server_tool(
                    server_name,
                    server_config,
                    "list_all_reports",
                    {"since_id": ""},
                    timeout,
                )
            )
        )
        summaries = _mcd_reports_from_payload(payload)
        if db is not None and not force_refresh:
            summaries = _drop_locally_known_reports(db, task, summaries)
        # 优先处理更早提交(报告ID更小)的待审核报告，避免列表头部的高ID新报告
        # 让旧报告在后续页饿死。排序后仍按 limit 截断（每轮最多 limit 篇）。
        summaries = sorted(
            summaries,
            key=lambda s: _numeric_report_sort_key(_report_id(s)),
        )
        summaries = summaries[:limit]
        report_ids = [
            rid
            for rid in (_report_id(summary) for summary in summaries)
            if rid
        ]
    if not report_ids:
        return []

    summary_by_id = {_report_id(summary): summary for summary in summaries}
    normalized_reports: list[dict[str, Any]] = []
    for report_id in report_ids[:limit]:
        payload = _mcp_payload_result(
            asyncio.run(
                _call_server_tool(
                    server_name,
                    server_config,
                    "get_report",
                    {"report_id": _mcd_report_id_arg(report_id)},
                    timeout,
                )
            )
        )
        detail = payload if isinstance(payload, dict) else {}
        if not detail:
            detail = {
                "report_id": report_id,
                "_sync_error": "detail_not_returned_by_mcp",
            }
        normalized_reports.append(
            _normalize_mcd_detail_report(
                detail,
                server_name=server_name,
                summary=summary_by_id.get(str(report_id)),
            )
        )
    return normalized_reports


# MCD 平台状态类型（list_reports report_type）：非待审核的历史状态
_MCD_HISTORY_STATE_TYPES = {
    "已通过": "2",
    "已驳回": "3",
    "待补充": "4",
    "已忽略": "5",
}


def _mcd_server_context_for_task(
    task: SRCPeriodicTask,
) -> tuple[str, dict[str, Any], int, Any]:
    """MCD 轻量上下文：仅解析 server 配置（无 company/program 枚举调用）。"""
    from backend.core.database import SessionLocal

    db = SessionLocal()
    try:
        runtime_config = _runtime_config_for_task(db, task)
        configured = _configured_mcp_servers(runtime_config)
        if len(configured) != 1:
            raise MCPFetchError("Direct MCP fetch requires exactly one configured server")
        server_name, server_config = configured[0]
        timeout = int(get_setting("src_mcp_fetch_direct_timeout_seconds", "120"))
        return server_name, server_config, timeout, db
    except Exception:
        db.close()
        raise


def _fetch_mcd_history_state_page(
    server_name: str,
    server_config: dict[str, Any],
    *,
    state: str,
    page: int,
    page_size: int,
    timeout: int,
) -> list[dict[str, Any]]:
    """MCD 平台：按状态类型分页拉取历史（非待审核）报告。"""
    report_type = _MCD_HISTORY_STATE_TYPES[state]
    payload = _mcp_payload_result(
        asyncio.run(
            _call_server_tool(
                server_name,
                server_config,
                "list_reports",
                {"report_type": report_type, "page": int(page)},
                timeout,
            )
        )
    )
    if isinstance(payload, dict):
        summaries = payload.get("reports") or payload.get("items") or []
    elif isinstance(payload, list):
        summaries = payload
    else:
        summaries = []
    summaries = [item for item in summaries if isinstance(item, dict)][: int(page_size)]
    summary_by_id = {_report_id(summary): summary for summary in summaries}

    normalized: list[dict[str, Any]] = []
    for summary in summaries:
        report_id = _report_id(summary)
        if not report_id:
            continue
        detail_payload = _mcp_payload_result(
            asyncio.run(
                _call_server_tool(
                    server_name,
                    server_config,
                    "get_report",
                    {"report_id": _mcd_report_id_arg(report_id)},
                    timeout,
                )
            )
        )
        detail = detail_payload if isinstance(detail_payload, dict) else {}
        if not detail:
            continue
        normalized.append(
            _normalize_mcd_detail_report(
                detail,
                server_name=server_name,
                summary=summary_by_id.get(str(report_id)),
            )
        )
    return normalized


def _direct_mcp_context_for_task(
    task: SRCPeriodicTask,
) -> tuple[str, dict[str, Any], str, str, int, Any]:
    from backend.core.database import SessionLocal

    db = SessionLocal()
    try:
        runtime_config = _runtime_config_for_task(db, task)
        configured = _configured_mcp_servers(runtime_config)
        if len(configured) != 1:
            raise MCPFetchError("Direct MCP fetch requires exactly one configured server")
        server_name, server_config = configured[0]
        timeout = int(get_setting("src_mcp_fetch_direct_timeout_seconds", "120"))
        companies = _mcp_payload_result(
            asyncio.run(
                _call_server_tool(
                    server_name,
                    server_config,
                    "list_companies",
                    {},
                    timeout,
                )
            )
        )
        company = _first_company_slug(companies)
        if not company:
            raise MCPFetchError("No SRC companies returned by MCP")
        programs = _mcp_payload_result(
            asyncio.run(
                _call_server_tool(
                    server_name,
                    server_config,
                    "list_programs",
                    {"company": company},
                    timeout,
                )
            )
        )
        program = _first_program_slug(programs)
        if not program:
            raise MCPFetchError("No SRC programs returned by MCP")
        return server_name, server_config, company, program, timeout, db
    except Exception:
        db.close()
        raise


def _fetch_direct_detail_rows(
    *,
    server_name: str,
    server_config: dict[str, Any],
    company: str,
    program: str,
    report_ids: list[str],
    timeout: int,
    prefer_batch: bool = True,
) -> list[dict[str, Any]]:
    if prefer_batch:
        try:
            payload = _mcp_payload_result(
                asyncio.run(
                    _call_server_tool(
                        server_name,
                        server_config,
                        "get_reports_details_batch",
                        {
                            "company": company,
                            "program": program,
                            "report_ids": report_ids,
                        },
                        timeout,
                    )
                )
            )
            if isinstance(payload, list):
                return [row for row in payload if isinstance(row, dict)]
            if isinstance(payload, dict):
                return [payload]
        except Exception:
            if not prefer_batch:
                raise

    details: list[dict[str, Any]] = []
    for report_id in report_ids:
        payload = _mcp_payload_result(
            asyncio.run(
                _call_server_tool(
                    server_name,
                    server_config,
                    "get_report_details",
                    {
                        "company": company,
                        "program": program,
                        "report_id": report_id,
                    },
                    timeout,
                )
            )
        )
        if isinstance(payload, dict):
            details.append(payload)
    return details


def fetch_reports_directly_via_mcp(
    runtime_config: dict[str, Any],
    allowed_tools: list[dict[str, Any]],
    *,
    task: SRCPeriodicTask,
    target_external_id: str | None = None,
    force_refresh: bool = False,
    db: Any = None,
) -> list[dict[str, Any]]:
    """Fetch reports with direct MCP calls when a common SRC tool chain exists."""
    configured = _configured_mcp_servers(runtime_config)
    if len(configured) != 1:
        raise MCPFetchError("Direct MCP fetch requires exactly one configured server")
    server_name, server_config = configured[0]
    tools = _tool_by_name(allowed_tools)
    if _is_mcd_toolchain(server_name, tools):
        return _fetch_mcd_reports_directly(
            server_name=server_name,
            server_config=server_config,
            tools=tools,
            task=task,
            target_external_id=target_external_id,
            force_refresh=force_refresh,
            db=db,
        )

    required = {"list_companies", "list_programs", "list_reports"}
    if not required.issubset(tools):
        raise MCPFetchError("Direct MCP fetch tools are not available")
    detail_batch = "get_reports_details_batch" in tools
    detail_single = "get_report_details" in tools
    if not detail_batch and not detail_single:
        raise MCPFetchError("Direct MCP detail tool is not available")

    timeout = int(get_setting("src_mcp_fetch_direct_timeout_seconds", "120"))
    companies = _mcp_payload_result(
        asyncio.run(_call_server_tool(server_name, server_config, "list_companies", {}, timeout))
    )
    company = _first_company_slug(companies)
    if not company:
        raise MCPFetchError("No SRC companies returned by MCP")
    programs = _mcp_payload_result(
        asyncio.run(
            _call_server_tool(
                server_name,
                server_config,
                "list_programs",
                {"company": company},
                timeout,
            )
        )
    )
    program = _first_program_slug(programs)
    if not program:
        raise MCPFetchError("No SRC programs returned by MCP")

    include_closed = bool(target_external_id or force_refresh)
    list_args: dict[str, Any] = {
        "company": company,
        "program": program,
        "hide_closed": not include_closed,
        "page": 1,
    }
    if not include_closed:
        list_args["states"] = ["New", "In review", "Need more info", "Triaged"]
    if task.last_fetched_at and not include_closed:
        list_args["created_after"] = task.last_fetched_at.date().isoformat()
    reports_payload = _mcp_payload_result(
        asyncio.run(
            _call_server_tool(
                server_name,
                server_config,
                "list_reports",
                list_args,
                timeout,
            )
        )
    )
    summaries = reports_payload if isinstance(reports_payload, list) else []
    if target_external_id:
        summaries = [
            report
            for report in summaries
            if isinstance(report, dict) and str(_report_id(report) or "") == str(target_external_id)
        ]
    limit = int(get_setting("src_mcp_fetch_report_limit", "10"))
    summaries = [report for report in summaries if isinstance(report, dict)][:limit]
    report_ids = [rid for rid in (_report_id(report) for report in summaries) if rid]
    if target_external_id and not report_ids:
        report_ids = [str(target_external_id)]
    if not report_ids:
        return []

    details: list[dict[str, Any]] = []
    details = _fetch_direct_detail_rows(
        server_name=server_name,
        server_config=server_config,
        company=company,
        program=program,
        report_ids=report_ids,
        timeout=timeout,
        prefer_batch=detail_batch,
    )

    summary_by_id = {_report_id(report): report for report in summaries}
    normalized_reports: list[dict[str, Any]] = []
    for detail in details:
        if not isinstance(detail, dict):
            continue
        normalized_reports.append(
            _normalize_direct_detail_report(
                detail,
                company=company,
                program=program,
                summary=summary_by_id.get(_report_id(detail)),
            )
        )
    return normalized_reports


def fetch_reports_for_state_page(
    task: SRCPeriodicTask,
    *,
    state: str,
    page: int,
    page_size: int,
) -> list[dict[str, Any]]:
    """Fetch one explicit SRC report state/page through direct read-only MCP tools."""
    if state in _MCD_HISTORY_STATE_TYPES:
        mcd_name, mcd_config, mcd_timeout, db = _mcd_server_context_for_task(task)
        try:
            return _fetch_mcd_history_state_page(
                mcd_name,
                mcd_config,
                state=state,
                page=page,
                page_size=page_size,
                timeout=mcd_timeout,
            )
        finally:
            db.close()
    server_name, server_config, company, program, timeout, db = _direct_mcp_context_for_task(task)
    try:
        reports_payload = _mcp_payload_result(
            asyncio.run(
                _call_server_tool(
                    server_name,
                    server_config,
                    "list_reports",
                    {
                        "company": company,
                        "program": program,
                        "hide_closed": False,
                        "state": [state],
                        "page": int(page),
                        "page_size": int(page_size),
                    },
                    timeout,
                )
            )
        )
        summaries = reports_payload if isinstance(reports_payload, list) else []
        summaries = [item for item in summaries if isinstance(item, dict)][: int(page_size)]
        report_ids = [rid for rid in (_report_id(item) for item in summaries) if rid]
        if not report_ids:
            return []

        detail_rows = _fetch_direct_detail_rows(
            server_name=server_name,
            server_config=server_config,
            company=company,
            program=program,
            report_ids=report_ids,
            timeout=timeout,
            prefer_batch=True,
        )
        summary_by_id = {_report_id(report): report for report in summaries}
        normalized_reports = [
            _normalize_direct_detail_report(
                detail,
                company=company,
                program=program,
                summary=summary_by_id.get(_report_id(detail)),
            )
            for detail in detail_rows
            if isinstance(detail, dict)
        ]
        found_ids = {str(report.get("external_id") or "") for report in normalized_reports}
        for report_id in report_ids:
            if str(report_id) in found_ids:
                continue
            normalized_reports.append(
                parse_mcp_fetch_output(
                    [
                        {
                            "external_id": str(report_id),
                            "state": state,
                            "company": company,
                            "program": program,
                            "raw_text": "",
                            "_sync_error": "detail_not_returned_by_mcp",
                        }
                    ]
                )[0]
            )
        return normalized_reports
    finally:
        db.close()


def send_external_action_via_mcp(
    *,
    runtime_config: dict[str, Any],
    tool_name: str,
    approved_payload: dict[str, Any],
    server_name: str | None = None,
) -> dict[str, Any]:
    """Call one human-approved MCP write tool with the edited payload."""
    if not tool_name:
        raise MCPFetchError("MCP write tool name is required")
    timeout = int(get_setting("src_mcp_action_timeout_seconds", "180"))
    discovery_config = (
        {**runtime_config, "server_name": server_name}
        if server_name
        else runtime_config
    )
    servers = _configured_mcp_servers(discovery_config)
    if not servers:
        raise MCPFetchError(
            "No MCP server is configured for external action send"
        )
    selected_server_name, selected_server = servers[0]
    tools = asyncio.run(
        _list_server_tools(selected_server_name, selected_server, timeout)
    )
    if not any(tool.get("name") == tool_name for tool in tools):
        raise MCPFetchError(f"MCP write tool not found: {tool_name}")
    return asyncio.run(
        _call_server_tool(
            selected_server_name,
            selected_server,
            tool_name,
            approved_payload,
            timeout,
        )
    )
