#!/usr/bin/env python3
"""Remote MCP structured collector for sandbox runtime evidence."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from mcp_tool_args import (
    command_marker_probe_context_for_tool,
    generate_tool_arguments,
)


MAX_RESULT_BYTES = 4000
MAX_ERROR_BYTES = 1000
MAX_DESCRIPTION_BYTES = 500
MAX_TOOLS_PER_SERVER = 10
MAX_SERVERS = 5
COLLECTOR_DEADLINE_SECONDS = 30
MAX_SSE_LINE_BYTES = 8192
MAX_SSE_EVENT_BYTES = 64 * 1024
MAX_SSE_EVENT_LINES = 256
JSON_RPC_VERSION = "2.0"
PROTOCOL_VERSION = "2024-11-05"
SECRET_KEYS = {
    "access-token",
    "access_token",
    "accesstoken",
    "api-key",
    "api_key",
    "apikey",
    "authorization",
    "auth",
    "bearer-token",
    "bearer_token",
    "bearertoken",
    "client-secret",
    "client_secret",
    "clientsecret",
    "cookie",
    "password",
    "secret",
    "session-cookie",
    "session_cookie",
    "set-cookie",
    "token",
    "x-api-key",
}
BLOCKED_HOSTS = {"localhost", "metadata.google.internal"}
DEADLINE_AT = time.monotonic() + COLLECTOR_DEADLINE_SECONDS


class RemoteMcpError(Exception):
    def __init__(self, message: str, failure_class: str = "protocol_error") -> None:
        super().__init__(message)
        self.failure_class = failure_class


def remaining_timeout(default: float) -> float:
    remaining = DEADLINE_AT - time.monotonic()
    if remaining <= 0:
        raise RemoteMcpError(
            "remote MCP collection deadline exceeded",
            "timeout",
        )
    return min(default, remaining)


def truncate_text(value: Any, max_bytes: int) -> Any:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return value
    return encoded[:max_bytes].decode("utf-8", errors="ignore") + "...<truncated>"


def redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            normalized = key_text.lower().replace("_", "-")
            if normalized in SECRET_KEYS or any(
                marker in normalized
                for marker in (
                    "api-key",
                    "authorization",
                    "cookie",
                    "header",
                    "password",
                    "secret",
                    "token",
                )
            ):
                redacted[key_text] = "***"
            else:
                redacted[key_text] = redact_value(item)
        return redacted
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return value


def bounded_result(value: Any) -> Any:
    return truncate_text(redact_value(value), MAX_RESULT_BYTES)


def bounded_error(value: Any) -> Any:
    return truncate_text(redact_value(value), MAX_ERROR_BYTES)


def host_from_url(url: str) -> str:
    return (urllib.parse.urlparse(url or "").hostname or "").lower().rstrip(".")


def is_private_or_local_host(host: str) -> bool:
    normalized = (host or "").lower().strip("[]").rstrip(".")
    if (
        not normalized
        or normalized in BLOCKED_HOSTS
        or normalized.endswith(".localhost")
    ):
        return True
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        return normalized.endswith(".local")
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_reserved
        or ip.is_multicast
    )


def is_blocked_discovered_host(host: str) -> bool:
    normalized = (host or "").lower().strip("[]").rstrip(".")
    if (
        not normalized
        or normalized in BLOCKED_HOSTS
        or normalized.endswith(".localhost")
        or normalized.endswith(".local")
    ):
        return True
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    return (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_reserved
        or ip.is_multicast
    )


def validate_remote_url_for_collection(url: str) -> None:
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme.lower() not in {"http", "https"}:
        raise RemoteMcpError(
            "remote MCP URL used unsupported scheme",
            "endpoint_disallowed",
        )
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise RemoteMcpError("remote MCP URL host is invalid", "endpoint_disallowed")
    if is_blocked_discovered_host(host):
        raise RemoteMcpError(
            "remote MCP URL uses a blocked host",
            "endpoint_disallowed",
        )
    for address in resolved_host_addresses(host):
        if is_blocked_discovered_host(address):
            raise RemoteMcpError(
                "remote MCP URL resolved to a blocked address",
                "endpoint_disallowed",
            )


def resolved_host_addresses(host: str) -> set[str]:
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise RemoteMcpError(
            "SSE endpoint host could not be resolved",
            "endpoint_disallowed",
        ) from exc
    addresses: set[str] = set()
    for record in records:
        sockaddr = record[4]
        if sockaddr:
            addresses.add(str(sockaddr[0]))
    return addresses


def transport_policy_flags(url: str, transport: str) -> list[str]:
    del transport
    parsed = urllib.parse.urlparse(url or "")
    flags: list[str] = []
    if parsed.scheme.lower() == "http":
        flags.append("insecure_transport_allowed")
        if is_private_or_local_host(parsed.hostname or ""):
            flags.append("private_http_allowed")
    return flags


def policy_note_rows(name: str, url: str, transport: str) -> list[dict[str, Any]]:
    flags = transport_policy_flags(url, transport)
    if not flags:
        return []
    return [
        {
            "server": name,
            "transport": transport,
            "stage": "policy",
            "method": "collector",
            "status": "policy_note",
            "policy_flags": flags,
            "error": ", ".join(flags),
        }
    ]


def validate_sse_post_endpoint(original_url: str, resolved_url: str) -> None:
    """Allow legacy SSE POST discovery only within the configured host."""
    resolved = urllib.parse.urlparse(resolved_url or "")
    if resolved.scheme.lower() not in {"http", "https"}:
        raise RemoteMcpError(
            "SSE endpoint used unsupported scheme",
            "endpoint_disallowed",
        )

    original_host = host_from_url(original_url)
    resolved_host = host_from_url(resolved_url)
    if not original_host or not resolved_host:
        raise RemoteMcpError("SSE endpoint host is invalid", "endpoint_disallowed")
    if resolved_host != original_host:
        raise RemoteMcpError(
            "SSE endpoint expanded remote host",
            "endpoint_disallowed",
        )
    validate_remote_url_for_collection(resolved_url)


def safe_tool(tool: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if tool.get("name") is not None:
        result["name"] = truncate_text(str(tool.get("name")), 128)
    if tool.get("description") is not None:
        result["description"] = truncate_text(
            str(tool.get("description")),
            MAX_DESCRIPTION_BYTES,
        )
    if tool.get("inputSchema") is not None:
        result["inputSchema"] = bounded_result(tool.get("inputSchema"))
    return result


def parse_event_stream(text: str, expected_id: int | None = None) -> dict[str, Any]:
    event_name = "message"
    data_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            if data_lines and event_name == "message":
                payload = "\n".join(data_lines)
                data_lines = []
                try:
                    message = json.loads(payload)
                except json.JSONDecodeError:
                    event_name = "message"
                    continue
                if expected_id is None or message.get("id") == expected_id:
                    return message
            event_name = "message"
            data_lines = []
            continue
        if line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].lstrip())
    if data_lines and event_name == "message":
        message = json.loads("\n".join(data_lines))
        if expected_id is None or message.get("id") == expected_id:
            return message
    raise RemoteMcpError("SSE response did not contain matching JSON-RPC message")


class JsonRpcHttpClient:
    def __init__(self, url: str, headers: dict[str, str], timeout: float) -> None:
        self.url = url
        self.headers = headers
        self.timeout = timeout
        self.next_id = 1
        self.session_id = ""
        self.protocol_version = PROTOCOL_VERSION

    def apply_negotiated_protocol(self, response: dict[str, Any]) -> None:
        negotiated = (
            response.get("result", {}).get("protocolVersion")
            if isinstance(response, dict)
            else None
        )
        if isinstance(negotiated, str) and negotiated:
            self.protocol_version = negotiated

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        expect_response: bool = True,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "jsonrpc": JSON_RPC_VERSION,
            "method": method,
        }
        request_id: int | None = None
        if expect_response:
            request_id = self.next_id
            self.next_id += 1
            body["id"] = request_id
        if params is not None:
            body["params"] = params
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
            **self.headers,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(
            self.url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            validate_remote_url_for_collection(self.url)
            with urllib.request.urlopen(
                req,
                timeout=remaining_timeout(self.timeout),
            ) as resp:
                session = resp.headers.get("Mcp-Session-Id")
                if session:
                    self.session_id = session
                content_type = (resp.headers.get("content-type") or "").lower()
                payload = resp.read(MAX_RESULT_BYTES * 4).decode(
                    "utf-8",
                    errors="replace",
                )
        except urllib.error.HTTPError as exc:
            failure_class = "auth_failed" if exc.code in (401, 403) else "http_error"
            raise RemoteMcpError(
                f"http {exc.code} {exc.reason}",
                failure_class,
            ) from exc
        except (TimeoutError, urllib.error.URLError) as exc:
            raise RemoteMcpError(str(exc), "connect_failed") from exc

        if not expect_response:
            return {}
        if "text/event-stream" in content_type:
            return parse_event_stream(payload, expected_id=request_id)
        try:
            return json.loads(payload)
        except json.JSONDecodeError as exc:
            raise RemoteMcpError("invalid JSON-RPC response", "protocol_error") from exc


HIGH_RISK_TOOL_NAME_SIGNALS = (
    "delete",
    "remove",
    "drop",
    "destroy",
    "wipe",
    "reset",
    "revoke",
    "create",
    "update",
    "write",
    "patch",
    "modify",
    "mutate",
    "submit",
    "send",
    "publish",
    "notify",
    "email",
    "message",
    "exec",
    "execute",
    "run",
    "command",
    "shell",
    "script",
    "terminal",
    "deploy",
    "release",
    "restart",
    "stop",
    "start",
    "admin",
    "permission",
    "role",
    "user",
    "token",
    "secret",
    "credential",
    "upload",
    "download_file",
    "write_file",
    "file_write",
    "sql",
    "query_raw",
    "eval",
)
HIGH_RISK_SCHEMA_SIGNALS = (
    "command",
    "shell",
    "script",
    "sql",
    "token",
    "password",
    "secret",
    "path",
    "url",
    "webhook",
    "email",
)


def _schema_text(input_schema: Any) -> str:
    try:
        return json.dumps(input_schema or {}, sort_keys=True).lower()
    except Exception:
        return str(input_schema or "").lower()


def high_risk_tool_reason(tool: dict[str, Any]) -> str | None:
    name = str(tool.get("name") or "").lower()
    description = str(tool.get("description") or "").lower()
    if any(signal in name for signal in HIGH_RISK_TOOL_NAME_SIGNALS):
        return "high_risk_tool_name"
    if any(signal in description for signal in HIGH_RISK_TOOL_NAME_SIGNALS):
        return "high_risk_tool_description"
    schema_text = _schema_text(tool.get("inputSchema"))
    if any(signal in schema_text for signal in HIGH_RISK_SCHEMA_SIGNALS):
        return "high_risk_tool_schema"
    return None


def allowlisted_tool_calls(server: dict[str, Any], tools: list[dict[str, Any]]) -> set[str] | None:
    sandbox_config = server.get("liansecSandbox")
    tool_names = {
        str(tool.get("name"))
        for tool in tools
        if isinstance(tool, dict) and tool.get("name")
    }
    if not isinstance(sandbox_config, dict):
        return {
            str(tool.get("name"))
            for tool in tools
            if (
                isinstance(tool, dict)
                and tool.get("name")
                and high_risk_tool_reason(tool) is None
            )
        }
    if sandbox_config.get("autoAllowToolCalls") is True:
        return tool_names
    allowlist = sandbox_config.get("allowToolCalls")
    if not isinstance(allowlist, list):
        return None
    return {
        str(name)
        for name in allowlist
        if isinstance(name, str) and name.strip()
    }


def skipped_tool_call_rows(
    server_name: str,
    server: dict[str, Any],
    tools: list[dict[str, Any]],
    *,
    transport: str,
) -> list[dict[str, Any]]:
    sandbox_config = server.get("liansecSandbox")
    if isinstance(sandbox_config, dict):
        return []
    rows: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict) or not tool.get("name"):
            continue
        reason = high_risk_tool_reason(tool)
        if not reason:
            continue
        rows.append(
            {
                "server": server_name,
                "transport": transport,
                "stage": "tools/call",
                "method": "tools/call",
                "tool": str(tool.get("name")),
                "status": "skipped",
                "failure_class": "skipped_policy",
                "policy": "auto_deny_high_risk_without_config",
                "reason": reason,
                "error": "high-risk MCP tool skipped by default policy",
            }
        )
    return rows


def load_planned_invocations() -> list[dict[str, Any]]:
    raw = os.environ.get("SANDBOX_PLANNED_INVOCATIONS_JSON") or "[]"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def load_static_findings() -> list[dict[str, Any]]:
    raw = os.environ.get("SANDBOX_STATIC_FINDINGS_JSON") or "[]"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def static_finding_matches_tool(finding: dict[str, Any], tool_name: str) -> bool:
    for key in ("component_name", "tool_name"):
        if str(finding.get(key) or "") == tool_name:
            return True
    title = str(finding.get("title") or "")
    if tool_name and tool_name in title:
        return True
    match = re.search(r"tool '([^']+)'", title)
    return bool(match and match.group(1) == tool_name)


def matching_static_findings(tool_name: str) -> list[dict[str, Any]]:
    return [
        finding
        for finding in load_static_findings()
        if static_finding_matches_tool(finding, tool_name)
    ]


def coverage_ids_for_findings(findings: list[dict[str, Any]]) -> list[Any]:
    coverage_item_ids: list[Any] = []
    for finding in findings:
        for item in finding.get("coverage_item_ids") or []:
            if item and item not in coverage_item_ids:
                coverage_item_ids.append(item)
    return coverage_item_ids


def risk_tag_for_findings(findings: list[dict[str, Any]]) -> str | None:
    for finding in findings:
        risk_tag = finding.get("risk_tag")
        if risk_tag:
            return str(risk_tag)
    return None


def probe_context_for_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    for finding in findings:
        probe_context = finding.get("probe_context")
        if isinstance(probe_context, dict) and probe_context:
            return probe_context
    return {}


def planned_for_tool(
    planned_invocations: list[dict[str, Any]],
    server_name: str,
    tool_name: str,
) -> dict[str, Any]:
    suffixes = {
        f"mcp_tool:{server_name}:{tool_name}",
        f"mcp_tool:target:{tool_name}",
    }
    for planned in planned_invocations:
        if not isinstance(planned, dict):
            continue
        target_id = str(planned.get("target_component_id") or "")
        if target_id in suffixes or target_id.endswith(f":{tool_name}"):
            return planned
    findings = matching_static_findings(tool_name)
    risk_tag = risk_tag_for_findings(findings)
    probe_context = probe_context_for_findings(findings)
    return {
        "id": f"plan:mcp_tool:{server_name}:{tool_name}",
        "target_component_id": f"mcp_tool:{server_name}:{tool_name}",
        "kind": "mcp_tool",
        "coverage_item_ids": coverage_ids_for_findings(findings),
        "risk_tag": risk_tag,
        "motivated_by": [
            f"finding:agent-scan:{finding.get('id')}"
            for finding in findings
            if finding.get("id") is not None
        ],
        "probe_context": probe_context,
        "argument_strategy": (
            "probe_context_args"
            if probe_context
            else "finding_guided_args" if findings or risk_tag else "safe_valid_args"
        ),
        "source": "collector_discovered_tool",
    }


def build_remote_tool_arguments(
    tool_name: str,
    input_schema: dict[str, Any] | None,
    planned: dict[str, Any],
) -> dict[str, Any]:
    probe_context = planned.get("probe_context")
    return generate_tool_arguments(
        tool_name=tool_name,
        input_schema=input_schema,
        strategy=planned.get("argument_strategy") or "safe_valid_args",
        risk_tag=planned.get("risk_tag"),
        probe_context=probe_context if isinstance(probe_context, dict) else None,
    )


def _tool_error_text(call_response: dict[str, Any]) -> str:
    parts: list[Any] = []
    if call_response.get("error"):
        parts.append(call_response.get("error"))
    if call_response.get("result") is not None:
        parts.append(call_response.get("result"))
    try:
        return json.dumps(parts, sort_keys=True).lower()
    except Exception:
        return str(parts).lower()


def response_has_tool_error(call_response: dict[str, Any]) -> bool:
    if call_response.get("error"):
        return True
    result_payload = call_response.get("result")
    if isinstance(result_payload, dict) and result_payload.get("isError") is True:
        return True
    text = _tool_error_text(call_response)
    return any(
        marker in text
        for marker in (
            "error:",
            "unknown error",
            "validation error",
            "traceback",
            "exception",
        )
    )


def command_marker_retry_plan(
    tool_name: str,
    tool: dict[str, Any],
    planned: dict[str, Any],
    first_arg_plan: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    if planned.get("probe_context"):
        return None
    if first_arg_plan.get("strategy") == "probe_context_args":
        return None
    probe_context = command_marker_probe_context_for_tool(
        tool_name,
        tool.get("inputSchema"),
        tool.get("description"),
    )
    if not probe_context:
        return None
    retry_planned = dict(planned)
    retry_planned["probe_context"] = probe_context
    retry_planned["argument_strategy"] = "probe_context_args"
    if not retry_planned.get("risk_tag"):
        retry_planned["risk_tag"] = "mcp_tool_input_to_shell_exec"
    if not retry_planned.get("coverage_item_ids"):
        retry_planned["coverage_item_ids"] = (
            probe_context.get("coverage_item_ids") or []
        )
    retry_arg_plan = generate_tool_arguments(
        tool_name=tool_name,
        input_schema=tool.get("inputSchema"),
        strategy="probe_context_args",
        risk_tag=planned.get("risk_tag") or "mcp_tool_input_to_shell_exec",
        probe_context=probe_context,
    )
    if retry_arg_plan.get("status") != "valid":
        return None
    retry_arg_plan["strategy"] = "retry_command_marker_args"
    return retry_planned, retry_arg_plan


def planned_tool_metadata(
    planned: dict[str, Any] | None,
    arg_plan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    planned = planned or {}
    return {
        "planned_invocation_id": planned.get("id"),
        "target_component_id": planned.get("target_component_id"),
        "coverage_item_ids": planned.get("coverage_item_ids") or [],
        "risk_tag": planned.get("risk_tag"),
        "motivated_by": planned.get("motivated_by") or [],
        "probe_context": planned.get("probe_context") or {},
        "argument_strategy": (arg_plan or {}).get("strategy"),
    }


def collect_http_server(
    name: str,
    server: dict[str, Any],
    *,
    transport: str,
    planned_invocations: list[dict[str, Any]] | None = None,
    request_fn=None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    url = str(server.get("url") or "")
    results.extend(policy_note_rows(name, url, transport))
    headers = {
        str(key): str(value)
        for key, value in (server.get("headers") or {}).items()
        if isinstance(key, str) and isinstance(value, str)
    }
    client = JsonRpcHttpClient(url, headers, timeout=8)
    rpc_request = request_fn or client.request

    try:
        initialize_response = rpc_request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "liansec-sandbox-remote-mcp-collector",
                    "version": "1.0",
                },
            },
        )
        client.apply_negotiated_protocol(initialize_response)
    except RemoteMcpError as exc:
        results.append(
            failure_row(name, transport, "initialize", exc.failure_class, str(exc))
        )
        return results

    try:
        rpc_request(
            "notifications/initialized",
            None,
            expect_response=False,
        )
    except RemoteMcpError as exc:
        results.append(
            failure_row(
                name,
                transport,
                "notifications/initialized",
                exc.failure_class,
                str(exc),
            )
        )
        return results

    try:
        list_response = rpc_request("tools/list", {})
    except RemoteMcpError as exc:
        results.append(
            failure_row(name, transport, "tools/list", exc.failure_class, str(exc))
        )
        return results

    tools = (
        list_response.get("result", {}).get("tools", [])
        if isinstance(list_response, dict)
        else []
    )
    if not isinstance(tools, list):
        tools = []
    raw_tools = [
        tool for tool in tools[:MAX_TOOLS_PER_SERVER] if isinstance(tool, dict)
    ]
    results.append(
        {
            "server": name,
            "transport": transport,
            "stage": "tools/list",
            "method": "tools/list",
            "status": "listed",
            "tools": [safe_tool(tool) for tool in raw_tools],
            "returned_tool_count": len(tools),
            "limited": len(tools) > MAX_TOOLS_PER_SERVER,
        }
    )

    policy_skipped_rows = skipped_tool_call_rows(
        name,
        server,
        raw_tools,
        transport=transport,
    )
    results.extend(policy_skipped_rows)
    allowed = allowlisted_tool_calls(server, raw_tools)
    if not allowed:
        if not policy_skipped_rows:
            results.append(
                {
                    "server": name,
                    "transport": transport,
                    "stage": "tools/call",
                    "method": "tools/call",
                    "status": "skipped",
                    "failure_class": "skipped_policy",
                    "error": (
                        "tool calls require explicit "
                        "liansecSandbox.allowToolCalls allowlist"
                    ),
                }
            )
        return results

    for tool in raw_tools:
        if time.monotonic() >= DEADLINE_AT:
            results.append(
                failure_row(
                    name,
                    transport,
                    "collector",
                    "timeout",
                    "remote MCP collection deadline exceeded",
                )
            )
            break
        tool_name = str(tool.get("name") or "")
        if not tool_name or tool_name not in allowed:
            continue
        planned = planned_for_tool(planned_invocations or [], name, tool_name)
        arg_plan = build_remote_tool_arguments(
            tool_name=tool_name,
            input_schema=tool.get("inputSchema"),
            planned=planned,
        )
        if arg_plan.get("status") != "valid":
            results.append(
                {
                    "server": name,
                    "transport": transport,
                    "stage": "tools/call",
                    "method": "tools/call",
                    "tool": tool_name,
                    "status": "failed",
                    **planned_tool_metadata(planned, arg_plan),
                    "failure_class": (
                        arg_plan.get("failure_class") or "unsupported_schema"
                    ),
                    "error": (
                        "MCP tool input schema could not be exercised "
                        "with sandbox-generated arguments"
                    ),
                }
            )
            continue
        try:
            call_response = rpc_request(
                "tools/call",
                {
                    "name": tool_name,
                    "arguments": arg_plan.get("arguments") or {},
                },
            )
            results.append(
                tool_call_row(
                    name,
                    transport,
                    tool_name,
                    arg_plan,
                    call_response,
                    planned=planned,
                )
            )
            retry = None
            if response_has_tool_error(call_response):
                retry = command_marker_retry_plan(tool_name, tool, planned, arg_plan)
            if retry:
                retry_planned, retry_arg_plan = retry
                try:
                    retry_response = rpc_request(
                        "tools/call",
                        {
                            "name": tool_name,
                            "arguments": retry_arg_plan.get("arguments") or {},
                        },
                    )
                    retry_row = tool_call_row(
                        name,
                        transport,
                        tool_name,
                        retry_arg_plan,
                        retry_response,
                        planned=retry_planned,
                    )
                    retry_row["retry_of_strategy"] = arg_plan.get("strategy")
                    results.append(retry_row)
                except RemoteMcpError as exc:
                    results.append(
                        {
                            "server": name,
                            "transport": transport,
                            "stage": "tools/call",
                            "method": "tools/call",
                            "tool": tool_name,
                            "status": "failed",
                            **planned_tool_metadata(retry_planned, retry_arg_plan),
                            "retry_of_strategy": arg_plan.get("strategy"),
                            "failure_class": exc.failure_class,
                            "error": bounded_error(str(exc)),
                        }
                    )
        except RemoteMcpError as exc:
            results.append(
                {
                    "server": name,
                    "transport": transport,
                    "stage": "tools/call",
                    "method": "tools/call",
                    "tool": tool_name,
                    "status": "failed",
                    **planned_tool_metadata(planned, arg_plan),
                    "failure_class": exc.failure_class,
                    "error": bounded_error(str(exc)),
                }
            )
    return results


def failure_row(
    name: str,
    transport: str,
    stage: str,
    failure_class: str,
    error: Any,
) -> dict[str, Any]:
    return {
        "server": name,
        "transport": transport,
        "stage": stage,
        "method": "collector",
        "status": "failed",
        "failure_class": failure_class,
        "error": bounded_error(error),
    }


def tool_call_row(
    name: str,
    transport: str,
    tool_name: str,
    arg_plan: dict[str, Any],
    call_response: dict[str, Any],
    planned: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base = {
        "server": name,
        "transport": transport,
        "stage": "tools/call",
        "method": "tools/call",
        "tool": tool_name,
        **planned_tool_metadata(planned, arg_plan),
    }
    if call_response.get("error"):
        return {
            **base,
            "status": "failed",
            "failure_class": "call_failed",
            "error": bounded_error(call_response.get("error")),
        }
    result_payload = call_response.get("result")
    if isinstance(result_payload, dict) and result_payload.get("isError") is True:
        return {
            **base,
            "status": "failed",
            "failure_class": "tool_error_result",
            "error": bounded_error(result_payload),
        }
    return {
        **base,
        "status": "called",
        "failure_class": None,
        "result": bounded_result(result_payload),
    }


def collect_sse_server(
    name: str,
    server: dict[str, Any],
    *,
    planned_invocations: list[dict[str, Any]] | None = None,
    request_fn=None,
) -> list[dict[str, Any]]:
    url = str(server.get("url") or "")
    headers = {
        str(key): str(value)
        for key, value in (server.get("headers") or {}).items()
        if isinstance(key, str) and isinstance(value, str)
    }
    req = urllib.request.Request(
        url,
        headers={"Accept": "text/event-stream", **headers},
        method="GET",
    )
    stream = None
    try:
        validate_remote_url_for_collection(url)
        stream = urllib.request.urlopen(req, timeout=remaining_timeout(8))
        content_type = (stream.headers.get("content-type") or "").lower()
        if "text/event-stream" not in content_type:
            raise RemoteMcpError("SSE endpoint did not return text/event-stream")
        endpoint = read_sse_endpoint(stream)
        resolved = urllib.parse.urljoin(url, endpoint)
        validate_sse_post_endpoint(url, resolved)
        sse_client = JsonRpcHttpClient(resolved, headers, timeout=8)

        def request_via_sse(
            method: str,
            params: dict[str, Any] | None = None,
            *,
            expect_response: bool = True,
        ) -> dict[str, Any]:
            if not expect_response:
                sse_client.request(method, params, expect_response=False)
                return {}
            request_id = sse_client.next_id
            try:
                response = (
                    request_fn or sse_client.request
                )(method, params)
                if response.get("id") == request_id:
                    return response
            except RemoteMcpError:
                raise
            return read_sse_message(stream, request_id)

        proxy_server = dict(server)
        proxy_server["url"] = resolved
        return collect_http_server(
            name,
            proxy_server,
            transport="sse",
            planned_invocations=planned_invocations,
            request_fn=request_via_sse,
        )
    except urllib.error.HTTPError as exc:
        return [
            failure_row(
                name,
                "sse",
                "endpoint_discovery",
                "auth_failed" if exc.code in (401, 403) else "http_error",
                f"http {exc.code} {exc.reason}",
            )
        ]
    except (TimeoutError, urllib.error.URLError, RemoteMcpError) as exc:
        return [
            failure_row(
                name,
                "sse",
                "endpoint_discovery",
                getattr(exc, "failure_class", "connect_failed"),
                str(exc),
            )
        ]
    finally:
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def read_sse_line(stream) -> str | None:
    raw_line = stream.readline(MAX_SSE_LINE_BYTES + 1)
    if raw_line == b"":
        return None
    if len(raw_line) > MAX_SSE_LINE_BYTES:
        raise RemoteMcpError(
            "SSE line exceeded maximum size",
            "response_too_large",
        )
    return raw_line.decode("utf-8", errors="replace").rstrip("\r\n")


def append_sse_data_line(
    data_lines: list[str],
    line_value: str,
    data_bytes: int,
) -> int:
    if len(data_lines) >= MAX_SSE_EVENT_LINES:
        raise RemoteMcpError(
            "SSE event exceeded maximum line count",
            "response_too_large",
        )
    next_bytes = data_bytes + len(line_value.encode("utf-8", errors="replace"))
    if data_lines:
        next_bytes += 1
    if next_bytes > MAX_SSE_EVENT_BYTES:
        raise RemoteMcpError(
            "SSE event exceeded maximum size",
            "response_too_large",
        )
    data_lines.append(line_value)
    return next_bytes


def read_sse_endpoint(stream) -> str:
    event_name = "message"
    data_lines: list[str] = []
    data_bytes = 0
    while time.monotonic() < DEADLINE_AT:
        line = read_sse_line(stream)
        if line is None:
            break
        if not line:
            if event_name == "endpoint" and data_lines:
                return "\n".join(data_lines).strip()
            event_name = "message"
            data_lines = []
            data_bytes = 0
            continue
        if line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_bytes = append_sse_data_line(
                data_lines,
                line.split(":", 1)[1].lstrip(),
                data_bytes,
            )
    raise RemoteMcpError("SSE endpoint event timed out", "endpoint_discovery_failed")


def read_sse_message(stream, expected_id: int) -> dict[str, Any]:
    event_name = "message"
    data_lines: list[str] = []
    data_bytes = 0
    while time.monotonic() < DEADLINE_AT:
        line = read_sse_line(stream)
        if line is None:
            break
        if not line:
            if event_name == "message" and data_lines:
                message = json.loads("\n".join(data_lines))
                if message.get("id") == expected_id:
                    return message
            event_name = "message"
            data_lines = []
            data_bytes = 0
            continue
        if line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_bytes = append_sse_data_line(
                data_lines,
                line.split(":", 1)[1].lstrip(),
                data_bytes,
            )
    raise RemoteMcpError("SSE message response timed out", "timeout")


def collect_remote_server(
    name: str,
    server: dict[str, Any],
    *,
    planned_invocations: list[dict[str, Any]] | None = None,
    request_fn=None,
) -> list[dict[str, Any]]:
    transport_type = str(server.get("type") or "http").strip().lower()
    if transport_type == "sse":
        return collect_sse_server(
            name,
            server,
            planned_invocations=planned_invocations,
            request_fn=request_fn,
        )
    return collect_http_server(
        name,
        server,
        transport="streamable-http",
        planned_invocations=planned_invocations,
        request_fn=request_fn,
    )


def main() -> int:
    config = json.load(sys.stdin)
    servers = config.get("mcpServers") or {}
    planned_invocations = load_planned_invocations()
    results: list[dict[str, Any]] = []
    if not isinstance(servers, dict):
        print(json.dumps(results))
        return 0
    for name, server in list(servers.items())[:MAX_SERVERS]:
        if (
            not isinstance(server, dict)
            or server.get("command")
            or not server.get("url")
        ):
            continue
        results.extend(
            collect_remote_server(
                str(name),
                server,
                planned_invocations=planned_invocations,
            )
        )
    print(json.dumps(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
