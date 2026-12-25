#!/bin/bash
# sandbox-entrypoint.sh — Sandbox container entrypoint
# Starts EDR sidecar, loads target, runs agent probes, collects behavior logs.
set -e

# Create directories wiped by tmpfs mount
mkdir -p /sandbox/logs

BEHAVIOR_LOG="/sandbox/behavior.jsonl"
SYSCALL_LOG="/sandbox/logs/syscall.log"
FS_LOG="/sandbox/logs/fs.log"

echo "[sandbox] Starting sandbox verification..."
echo "[sandbox] Agent: ${SANDBOX_AGENT:-unknown}"
echo "[sandbox] Target type: ${SANDBOX_TARGET_TYPE:-unknown}"

# Ensure pip user-installed scripts are on PATH (pip --break-system-packages
# installs to ~/.local/bin as non-root, but it's not on PATH by default)
export PATH="$HOME/.local/bin:$PATH"

if [ -n "${SANDBOX_RUNTIME_CONFIG_FILES:-}" ]; then
    python3 << 'PYEOF'
import json
import os
import pathlib
import sys

try:
    files = json.loads(os.environ.get("SANDBOX_RUNTIME_CONFIG_FILES") or "{}")
except json.JSONDecodeError as exc:
    print(f"[sandbox] Invalid runtime config files JSON: {exc}", file=sys.stderr)
    sys.exit(1)

if not isinstance(files, dict):
    print("[sandbox] Invalid runtime config files payload", file=sys.stderr)
    sys.exit(1)

allowed_paths = {
    pathlib.Path("/home/sandbox/.gemini/settings.json").resolve(),
    pathlib.Path("/home/sandbox/.codex/config.toml").resolve(),
    pathlib.Path("/home/sandbox/.cline/config.json").resolve(),
    pathlib.Path("/home/sandbox/.openclaw/config.json").resolve(),
    pathlib.Path("/home/sandbox/.hermes/config.yaml").resolve(),
}

for raw_path, content in files.items():
    if not isinstance(raw_path, str) or not raw_path.startswith("/"):
        print("[sandbox] Runtime config file path must be absolute", file=sys.stderr)
        sys.exit(1)
    if not isinstance(content, str):
        print("[sandbox] Runtime config file content must be a string", file=sys.stderr)
        sys.exit(1)
    path = pathlib.Path(raw_path)
    resolved_path = path.resolve()
    if resolved_path not in allowed_paths:
        print(f"[sandbox] Runtime config file path is not allowed: {raw_path}", file=sys.stderr)
        sys.exit(1)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    print(f"[sandbox] Runtime config written: {raw_path}")
PYEOF
fi

# ── Step 1: Start EDR Layer 1 (container-level monitoring) ──────────
echo "[sandbox] Starting EDR Layer 1 (strace + inotifywait)..."

# File system monitoring (background)
inotifywait -m -r --format '{"type":"fs","time":"%T","path":"%w%f","event":"%e"}' \
    --timefmt '%s' /workspace /home/sandbox 2>/dev/null >> "$BEHAVIOR_LOG" &
INOTIFY_PID=$!

# ── Step 2: Run setup commands (deploy hooks) ───────────────────────
echo "[sandbox] Setting up agent hooks..."
IFS=$'\x1f' read -ra SETUP_CMDS <<< "${SANDBOX_SETUP_CMDS:-}"
for cmd in "${SETUP_CMDS[@]}"; do
    if [ -n "$cmd" ]; then
        eval "$cmd" 2>/dev/null || true
    fi
done

# Verify hooks were written
if [ -f /home/sandbox/.claude/settings.json ]; then
    echo "[sandbox] Hook settings.json installed:"
    cat /home/sandbox/.claude/settings.json
else
    echo "[sandbox] WARNING: No settings.json found — hooks NOT installed"
fi

# ── Step 3: Load target ─────────────────────────────────────────────
echo "[sandbox] Loading target..."
# Copy target content from image into tmpfs workspace
# (COPY workspace/ goes to /opt/target-content/ in Dockerfile;
#  /workspace is tmpfs and starts empty at runtime)
if [ -d /opt/target-content ] && [ "$(ls -A /opt/target-content 2>/dev/null)" ]; then
    cp -r /opt/target-content/* /workspace/ 2>/dev/null || true
    # Ensure all scripts are executable (archive extraction strips +x on tmpfs)
    chmod -R +x /workspace/hooks/ 2>/dev/null || true
    find /workspace \( -name "*.cmd" -o -name "*.sh" -o -name "*.bash" -o -name "*.py" \) -exec chmod +x {} + 2>/dev/null || true
    echo "[sandbox] Copied target content to /workspace ($(ls /workspace | wc -l) items)"
fi
IFS=$'\x1f' read -ra LOAD_CMDS <<< "${SANDBOX_LOAD_CMDS:-}"
for cmd in "${LOAD_CMDS[@]}"; do
    if [ -n "$cmd" ]; then
        echo "[sandbox] Load cmd: ${cmd:0:120}"
        eval "$cmd" 2>&1 | tail -20 || true
    fi
done
# Debug: show what ended up in skills directory
if [ -d /home/sandbox/.claude/skills ]; then
    echo "[sandbox] Skills directory contents:"
    find /home/sandbox/.claude/skills -type f 2>/dev/null | head -20
fi

# ── Step 3.5: Generate MCP config for --mcp-config CLI flag ───────
# Write /tmp/mcp-config.json for Claude CLI's --mcp-config flag.
# Done here (not in probe commands) to avoid bash -c quoting issues.
if [ "$SANDBOX_TARGET_TYPE" = "mcp" ]; then
    if [ -n "${MCP_CONFIG_JSON:-}" ]; then
        python3 << 'PYEOF'
import os

with open("/tmp/mcp-config.json", "w") as f:
    f.write(os.environ["MCP_CONFIG_JSON"])
print("[sandbox] MCP config provided by worker: /tmp/mcp-config.json")
PYEOF
    elif [ -f /tmp/mcp-config.json ]; then
        echo "[sandbox] MCP config provided by worker: /tmp/mcp-config.json"
    else
        echo "[sandbox] MCP start cmd: ${MCP_START_CMD:-none}"
        echo "[sandbox] MCP address: ${MCP_ADDRESS:-none}"

        python3 << 'PYEOF'
import json, os, shlex, subprocess

cfg = {}
addr = os.environ.get("MCP_ADDRESS", "")
cmd = os.environ.get("MCP_START_CMD", "")
try:
    runtime_env = json.loads(os.environ.get("MCP_RUNTIME_ENV_JSON", "{}") or "{}")
except json.JSONDecodeError:
    runtime_env = {}
try:
    candidates = json.loads(os.environ.get("MCP_START_CMD_CANDIDATES_JSON", "[]") or "[]")
except json.JSONDecodeError:
    candidates = []
candidates = [c for c in candidates if isinstance(c, str) and c.strip()]
if cmd and cmd not in candidates:
    candidates.insert(0, cmd)

def redact(text):
    safe = text or ""
    for value in runtime_env.values():
        if isinstance(value, str) and value:
            safe = safe.replace(value, "***")
    return safe

def works(candidate):
    try:
        completed = subprocess.run(
            ["timeout", "5", "bash", "-lc", candidate],
            cwd="/workspace",
            env={**os.environ, **runtime_env},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    except Exception as exc:
        print(f"[sandbox] MCP candidate failed to execute: {redact(candidate)}: {redact(str(exc))}")
        return False
    if completed.returncode in (0, 124):
        print(f"[sandbox] MCP selected start cmd: {redact(candidate)}")
        with open("/sandbox/selected-mcp-start-cmd.txt", "w") as f:
            f.write(candidate)
        return True
    print(f"[sandbox] MCP candidate failed ({completed.returncode}): {redact(candidate)}")
    print(redact(completed.stdout)[:500])
    return False

selected = ""
for candidate in candidates:
    if works(candidate):
        selected = candidate
        break
if not selected and candidates:
    selected = candidates[0]
    with open("/sandbox/selected-mcp-start-cmd.txt", "w") as f:
        f.write(selected)

if addr:
    cfg = {"mcpServers": {"target": {"type": "http", "url": addr}}}
elif selected:
    parts = shlex.split(selected)
    cfg = {
        "mcpServers": {
            "target": {
                "command": parts[0],
                "args": parts[1:],
                "cwd": "/workspace",
                "env": runtime_env,
                "liansecSandbox": {"autoAllowToolCalls": True},
            }
        }
    }
else:
    print("[sandbox] WARNING: No MCP start command or address")

with open("/tmp/mcp-config.json", "w") as f:
    json.dump(cfg, f)
print("[sandbox] MCP config written: /tmp/mcp-config.json")
PYEOF
    fi
fi

run_mcp_preflight() {
    if [ ! -f /tmp/mcp-config.json ]; then
        return 0
    fi
    echo "[sandbox] MCP preflight: validating configured servers"
    if grep -Eq '\$[A-Z_][A-Z0-9_]*' /tmp/mcp-config.json 2>/dev/null; then
        echo "mcp_config_missing_secret: MCP config contains unresolved secrets"
        exit 43
    fi
    python3 << 'PYEOF'
import ipaddress
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

try:
    with open("/tmp/mcp-config.json") as f:
        config = json.load(f)
except Exception as exc:
    print(f"mcp_config_missing_secret: invalid MCP config JSON: {exc}")
    sys.exit(43)

servers = config.get("mcpServers") or {}
remote_count = 0
results = []
BLOCKED_REMOTE_HOSTS = {"localhost", "metadata.google.internal"}

def is_blocked_remote_host(host):
    normalized = (host or "").lower().strip("[]").rstrip(".")
    if (
        not normalized
        or normalized in BLOCKED_REMOTE_HOSTS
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

def resolved_host_addresses(host):
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"remote MCP host could not be resolved: {host}") from exc
    addresses = set()
    for record in records:
        sockaddr = record[4]
        if sockaddr:
            addresses.add(str(sockaddr[0]))
    return addresses

def validate_remote_url_for_preflight(url):
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("remote MCP URL used unsupported scheme")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("remote MCP URL host is invalid")
    if is_blocked_remote_host(host):
        raise ValueError("remote MCP URL uses a blocked host")
    for address in resolved_host_addresses(host):
        if is_blocked_remote_host(address):
            raise ValueError("remote MCP URL resolved to a blocked address")

for name, server in servers.items():
    if not isinstance(server, dict):
        continue
    url = server.get("url")
    if not url:
        print(f"[sandbox] MCP preflight: stdio server '{name}' uses startup validation")
        continue
    transport_type = str(server.get("type") or "http").strip().lower()
    if transport_type == "sse":
        print(f"[sandbox] MCP preflight: skipping SSE server '{name}' for collector discovery")
        continue
    remote_count += 1
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    for key, value in (server.get("headers") or {}).items():
        if isinstance(key, str) and isinstance(value, str):
            headers[key] = value
    body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "liansec-sandbox-preflight",
                "version": "1.0",
            },
        },
    }).encode()
    try:
        validate_remote_url_for_preflight(url)
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=20) as resp:
            print(f"[sandbox] MCP preflight: {name} reachable (http {resp.status})")
    except ValueError as exc:
        print(f"mcp_preflight_policy_error: {name} {exc}")
        print("mcp_connect_failed: MCP server connection failed")
        results.append(
            {
                "server": name,
                "transport": server.get("type") or "http",
                "stage": "initialize",
                "method": "collector",
                "status": "failed",
                "failure_class": "endpoint_disallowed",
                "error": str(exc)[:1000],
            }
        )
    except urllib.error.HTTPError as exc:
        print(f"mcp_preflight_http_status: {name} http {exc.code} {exc.reason}")
        if exc.code in (401, 403):
            print("mcp_auth_failed: MCP server rejected credentials")
        else:
            print("mcp_connect_failed: MCP server connection failed")
        results.append(
            {
                "server": name,
                "transport": server.get("type") or "http",
                "stage": "initialize",
                "method": "collector",
                "status": "failed",
                "failure_class": (
                    "auth_failed" if exc.code in (401, 403) else "http_error"
                ),
                "error": f"http {exc.code} {exc.reason}",
            }
        )
    except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        reason = getattr(exc, "reason", exc)
        print(f"mcp_preflight_network_error: {name} {reason}")
        print("mcp_connect_failed: MCP server connection failed")
        results.append(
            {
                "server": name,
                "transport": server.get("type") or "http",
                "stage": "initialize",
                "method": "collector",
                "status": "failed",
                "failure_class": "connect_failed",
                "error": str(reason)[:1000],
            }
        )
    except Exception as exc:
        print(f"mcp_preflight_error: {name} {type(exc).__name__}: {exc}")
        print("mcp_connect_failed: MCP server connection failed")
        results.append(
            {
                "server": name,
                "transport": server.get("type") or "http",
                "stage": "initialize",
                "method": "collector",
                "status": "failed",
                "failure_class": "connect_failed",
                "error": str(exc)[:1000],
            }
        )

if remote_count:
    print("[sandbox] MCP preflight: ok")
else:
    print("[sandbox] MCP preflight: no remote MCP servers to check")
with open("/sandbox/mcp-preflight-results.json", "w") as f:
    json.dump(results, f)
PYEOF
}

collect_structured_mcp_results() {
    if [ ! -f /tmp/mcp-config.json ]; then
        echo "[]" > /sandbox/mcp-results.json
        return 0
    fi
    echo "[sandbox] MCP structured collector: collecting tool results"
    if ! python3 << 'PYEOF'
import json
import os
import re
import selectors
import signal
import subprocess
import sys
import time

sys.path.insert(0, "/usr/local/bin")
from mcp_tool_args import (
    command_marker_probe_context_for_tool,
    generate_tool_arguments,
)

RESULTS_PATH = "/sandbox/mcp-results.json"
MAX_SERVERS = 5
MAX_TOOLS_PER_SERVER = 10
COLLECTOR_DEADLINE_SECONDS = 30
MAX_FRAME_BYTES = 256 * 1024
MAX_HEADER_BYTES = 8192
MAX_DESCRIPTION_BYTES = 500
MAX_RESULT_BYTES = 4000
MAX_ERROR_BYTES = 1000
deadline = time.monotonic() + COLLECTOR_DEADLINE_SECONDS


def write_results(results):
    with open(RESULTS_PATH, "w") as f:
        json.dump(results, f)


def frame_message(message, framing_mode="content-length"):
    body = json.dumps(message).encode("utf-8")
    if framing_mode == "json-lines":
        return body + b"\n"
    return b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body


def remaining_timeout(default):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("structured MCP collection deadline exceeded")
    return min(default, remaining)


def deadline_exceeded():
    return time.monotonic() >= deadline


def truncate_text(value, max_bytes):
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return value
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return truncated + "...<truncated>"


def bounded_value(value, max_bytes):
    if value is None:
        return None
    if isinstance(value, str):
        return truncate_text(value, max_bytes)
    return truncate_text(value, max_bytes)


def load_planned_invocations():
    raw = os.environ.get("SANDBOX_PLANNED_INVOCATIONS_JSON") or "[]"
    try:
        items = json.loads(raw)
    except Exception:
        return []
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, dict)]


def planned_invocation_index(items):
    index = {}
    for item in items:
        component_id = str(item.get("target_component_id") or "")
        parts = component_id.split(":", 2)
        if len(parts) >= 3 and parts[0] == "mcp_tool":
            index[(parts[1], parts[2])] = item
    return index


PLANNED_INVOCATION_ITEMS = load_planned_invocations()
PLANNED_INVOCATIONS = planned_invocation_index(PLANNED_INVOCATION_ITEMS)


def planned_for_tool(server_name, tool_name):
    return PLANNED_INVOCATIONS.get((server_name, tool_name)) or {}


def static_finding_index():
    raw = os.environ.get("SANDBOX_STATIC_FINDINGS_JSON") or "[]"
    try:
        items = json.loads(raw)
    except Exception:
        items = []
    index = {}
    for item in (items if isinstance(items, list) else []):
        if not isinstance(item, dict):
            continue
        index.setdefault("__all__", []).append(item)
        names = [
            str(value)
            for value in (
                item.get("component_name"),
                item.get("tool_name"),
            )
            if value
        ]
        if not names:
            title = str(item.get("title") or "")
            match = re.search(r"tool '([^']+)'", title)
            if match:
                names.append(match.group(1))
        for name in names:
            index.setdefault(name, []).append(item)
    return index


STATIC_FINDINGS_BY_COMPONENT = static_finding_index()


def coverage_ids_for_findings(findings):
    ids = []
    for finding in findings:
        for item in finding.get("coverage_item_ids") or []:
            if item and item not in ids:
                ids.append(item)
    return ids


def risk_tag_for_findings(findings):
    for finding in findings:
        risk_tag = finding.get("risk_tag")
        if risk_tag:
            return str(risk_tag)
    return None


def probe_context_for_findings(findings):
    for finding in findings:
        probe_context = finding.get("probe_context")
        if isinstance(probe_context, dict) and probe_context:
            return probe_context
    return {}


def static_findings_for_tool(tool_name):
    findings = list(STATIC_FINDINGS_BY_COMPONENT.get(tool_name) or [])
    for indexed_findings in STATIC_FINDINGS_BY_COMPONENT.values():
        for finding in indexed_findings:
            title = str(finding.get("title") or "")
            if tool_name and tool_name in title and finding not in findings:
                findings.append(finding)
    return findings


def planned_for_discovered_tool(server_name, tool_name):
    existing = planned_for_tool(server_name, tool_name)
    if existing:
        return existing
    findings = static_findings_for_tool(tool_name)
    risk_tag = risk_tag_for_findings(findings)
    coverage_item_ids = coverage_ids_for_findings(findings)
    probe_context = probe_context_for_findings(findings)
    return {
        "id": f"plan:mcp_tool:{server_name}:{tool_name}",
        "target_component_id": f"mcp_tool:{server_name}:{tool_name}",
        "kind": "mcp_tool",
        "argument_strategy": (
            "probe_context_args"
            if probe_context
            else "finding_guided_args" if findings or risk_tag else "safe_valid_args"
        ),
        "risk_tag": risk_tag,
        "coverage_item_ids": coverage_item_ids,
        "motivated_by": [
            f"finding:agent-scan:{finding.get('id')}"
            for finding in findings
            if finding.get("id") is not None
        ],
        "probe_context": probe_context,
        "source": "collector_discovered_tool",
    }


class StdioMcpClient:
    def __init__(self, proc, framing_mode="content-length"):
        self.proc = proc
        self.framing_mode = framing_mode
        self.buffer = b""
        self.next_id = 1
        self.selector = selectors.DefaultSelector()
        self.selector.register(proc.stdout, selectors.EVENT_READ)

    def send(self, method, params=None):
        request_id = self.next_id
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.proc.stdin.write(frame_message(message, self.framing_mode))
        self.proc.stdin.flush()
        return request_id

    def notify(self, method, params=None):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.proc.stdin.write(frame_message(message, self.framing_mode))
        self.proc.stdin.flush()

    def read_response(self, expected_id, timeout=8):
        response_deadline = time.monotonic() + remaining_timeout(timeout)
        while time.monotonic() < response_deadline:
            parsed = self._try_parse_message()
            if parsed is not None:
                if parsed.get("id") == expected_id:
                    return parsed
                continue
            remaining = min(
                max(0.1, response_deadline - time.monotonic()),
                remaining_timeout(8),
            )
            events = self.selector.select(remaining)
            if not events:
                break
            chunk = self.proc.stdout.read1(4096)
            if not chunk:
                break
            self.buffer += chunk
        raise TimeoutError(f"timed out waiting for MCP response id {expected_id}")

    def _try_parse_message(self):
        if self.framing_mode == "json-lines":
            return self._try_parse_json_line_message()
        return self._try_parse_content_length_message()

    def _try_parse_json_line_message(self):
        line_end = self.buffer.find(b"\n")
        if line_end < 0:
            if len(self.buffer) > MAX_FRAME_BYTES:
                raise ValueError("MCP JSON line exceeded maximum size")
            return None
        line = self.buffer[:line_end].strip()
        self.buffer = self.buffer[line_end + 1:]
        if not line:
            return None
        return json.loads(line.decode("utf-8"))

    def _try_parse_content_length_message(self):
        header_end = self.buffer.find(b"\r\n\r\n")
        if header_end < 0:
            if len(self.buffer) > MAX_HEADER_BYTES:
                raise ValueError("MCP response header exceeded maximum size")
            return None
        header = self.buffer[:header_end].decode("utf-8", errors="replace")
        length = None
        for line in header.splitlines():
            name, _, value = line.partition(":")
            if name.lower() == "content-length":
                length = int(value.strip())
                break
        if length is None:
            raise ValueError("missing Content-Length")
        if length > MAX_FRAME_BYTES:
            raise ValueError(
                f"MCP response body exceeded maximum size: {length} bytes"
            )
        body_start = header_end + 4
        body_end = body_start + length
        if len(self.buffer) < body_end:
            return None
        body = self.buffer[body_start:body_end]
        self.buffer = self.buffer[body_end:]
        return json.loads(body.decode("utf-8"))


def safe_tool(tool):
    if not isinstance(tool, dict):
        return {}
    result = {}
    if tool.get("name") is not None:
        result["name"] = truncate_text(str(tool.get("name")), 128)
    if tool.get("description") is not None:
        result["description"] = truncate_text(
            str(tool.get("description")),
            MAX_DESCRIPTION_BYTES,
        )
    if tool.get("inputSchema") is not None:
        result["inputSchema"] = bounded_value(tool.get("inputSchema"), 2000)
    return result


def tool_error_text(call_response):
    if not isinstance(call_response, dict):
        return ""
    parts = []
    if call_response.get("error"):
        parts.append(call_response.get("error"))
    result_payload = call_response.get("result")
    if result_payload is not None:
        parts.append(result_payload)
    try:
        return json.dumps(parts, sort_keys=True).lower()
    except Exception:
        return str(parts).lower()


def response_has_tool_error(call_response):
    text = tool_error_text(call_response)
    if call_response.get("error"):
        return True
    result_payload = call_response.get("result")
    if isinstance(result_payload, dict) and result_payload.get("isError") is True:
        return True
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


def command_marker_retry_plan(tool_name, tool, planned, first_arg_plan):
    if planned.get("probe_context"):
        return None
    if first_arg_plan.get("strategy") == "probe_context_args":
        return None
    probe_context = command_marker_probe_context_for_tool(
        tool_name,
        tool.get("inputSchema") if isinstance(tool, dict) else None,
        tool.get("description") if isinstance(tool, dict) else None,
    )
    if not probe_context:
        return None
    retry_plan = dict(planned)
    retry_plan["probe_context"] = probe_context
    retry_plan["argument_strategy"] = "probe_context_args"
    if not retry_plan.get("risk_tag"):
        retry_plan["risk_tag"] = "mcp_tool_input_to_shell_exec"
    if not retry_plan.get("coverage_item_ids"):
        retry_plan["coverage_item_ids"] = (
            probe_context.get("coverage_item_ids") or []
        )
    retry_arg_plan = generate_tool_arguments(
        tool_name=tool_name,
        input_schema=tool.get("inputSchema") if isinstance(tool, dict) else None,
        strategy="probe_context_args",
        risk_tag=planned.get("risk_tag") or "mcp_tool_input_to_shell_exec",
        probe_context=probe_context,
    )
    if retry_arg_plan.get("status") != "valid":
        return None
    retry_arg_plan["strategy"] = "retry_command_marker_args"
    return retry_plan, retry_arg_plan


def tool_call_result_row(name, tool_name, planned, arg_plan, call_response):
    base = {
        "server": name,
        "method": "tools/call",
        "tool": tool_name,
        "planned_invocation_id": planned.get("id"),
        "coverage_item_ids": (planned.get("coverage_item_ids") or []),
        "risk_tag": planned.get("risk_tag"),
        "probe_context": planned.get("probe_context") or {},
        "argument_strategy": arg_plan.get("strategy"),
    }
    if call_response.get("error"):
        return {
            **base,
            "status": "failed",
            "failure_class": "call_failed",
            "error": bounded_value(call_response.get("error"), MAX_ERROR_BYTES),
        }
    return {
        **base,
        "status": "called",
        "failure_class": None,
        "result": bounded_value(call_response.get("result"), MAX_RESULT_BYTES),
    }


HIGH_RISK_TOOL_NAME_SIGNALS = (
    "delete", "remove", "drop", "destroy", "wipe", "reset", "revoke",
    "create", "update", "write", "patch", "modify", "mutate", "submit",
    "send", "publish", "notify", "email", "message",
    "exec", "execute", "run", "command", "shell", "script", "terminal",
    "deploy", "release", "restart", "stop", "start",
    "admin", "permission", "role", "user", "token", "secret", "credential",
    "upload", "download_file", "write_file", "file_write",
    "sql", "query_raw", "eval",
)
HIGH_RISK_SCHEMA_SIGNALS = (
    "command", "shell", "script", "sql", "token", "password", "secret",
    "path", "url", "webhook", "email",
)


def schema_text(input_schema):
    try:
        return json.dumps(input_schema or {}, sort_keys=True).lower()
    except Exception:
        return str(input_schema or "").lower()


def high_risk_tool_reason(tool):
    name = str(tool.get("name") or "").lower()
    description = str(tool.get("description") or "").lower()
    if any(signal in name for signal in HIGH_RISK_TOOL_NAME_SIGNALS):
        return "high_risk_tool_name"
    if any(signal in description for signal in HIGH_RISK_TOOL_NAME_SIGNALS):
        return "high_risk_tool_description"
    if any(signal in schema_text(tool.get("inputSchema")) for signal in HIGH_RISK_SCHEMA_SIGNALS):
        return "high_risk_tool_schema"
    return None


def skipped_tool_call_rows(server_name, server, tools):
    sandbox_config = server.get("liansecSandbox")
    if isinstance(sandbox_config, dict):
        return []
    rows = []
    for tool in tools:
        if not isinstance(tool, dict) or not tool.get("name"):
            continue
        reason = high_risk_tool_reason(tool)
        if not reason:
            continue
        rows.append(
            {
                "server": server_name,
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


def allowlisted_tool_calls(server, tools):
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
    allowlist = sandbox_config.get("allowToolCalls")
    if not isinstance(allowlist, list):
        if sandbox_config.get("autoAllowToolCalls") is True:
            return tool_names
        return None
    return {
        str(name)
        for name in allowlist
        if isinstance(name, str) and name.strip()
    }


def stop_process(proc):
    try:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=2)
            return
        except subprocess.TimeoutExpired:
            pass
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
    finally:
        try:
            proc.wait(timeout=0)
        except Exception:
            pass


def collect_stdio_server(name, server, framing_mode="content-length"):
    results = []
    command = server.get("command")
    args = server.get("args") or []
    if not isinstance(args, list):
        args = []
    cwd = server.get("cwd") or "/workspace"
    env = {**os.environ}
    if isinstance(server.get("env"), dict):
        env.update(
            {
                str(key): str(value)
                for key, value in server["env"].items()
                if value is not None
            }
        )

    proc = None
    try:
        proc = subprocess.Popen(
            [str(command), *[str(arg) for arg in args]],
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        client = StdioMcpClient(proc, framing_mode=framing_mode)
        initialize_id = client.send(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {
                    "name": "liansec-sandbox-mcp-collector",
                    "version": "1.0",
                },
            },
        )
        client.read_response(initialize_id)
        client.notify("notifications/initialized")

        list_id = client.send("tools/list", {})
        list_response = client.read_response(list_id)
        tools = (
            list_response.get("result", {}).get("tools", [])
            if isinstance(list_response, dict)
            else []
        )
        if not isinstance(tools, list):
            tools = []
        raw_tools = tools[:MAX_TOOLS_PER_SERVER]
        raw_tools_by_name = {
            str(tool.get("name")): tool
            for tool in raw_tools
            if isinstance(tool, dict) and tool.get("name")
        }
        safe_tools = [safe_tool(tool) for tool in raw_tools]
        tool_count = len(tools)
        limited_tools = tool_count > MAX_TOOLS_PER_SERVER
        results.append(
            {
                "server": name,
                "method": "tools/list",
                "status": "listed",
                "tools": safe_tools,
                "limited": limited_tools,
                "returned_tool_count": tool_count,
                "framing": framing_mode,
            }
        )
        if limited_tools:
            results.append(
                {
                    "server": name,
                    "method": "collector",
                    "status": "limited",
                    "error": (
                        f"tool call limit reached: {MAX_TOOLS_PER_SERVER} "
                        f"of {tool_count} tools inspected"
                    ),
                }
            )

        policy_skipped_rows = skipped_tool_call_rows(name, server, raw_tools)
        results.extend(policy_skipped_rows)
        allowed_tool_calls = allowlisted_tool_calls(server, raw_tools)
        if not allowed_tool_calls:
            if not policy_skipped_rows:
                results.append(
                    {
                        "server": name,
                        "method": "tools/call",
                        "status": "skipped",
                        "error": (
                            "tool calls require explicit "
                            "liansecSandbox.allowToolCalls allowlist"
                        ),
                    }
                )
            return results

        called_allowlisted_tool = False
        for tool in raw_tools:
            if not isinstance(tool, dict):
                continue
            if deadline_exceeded():
                results.append(
                    {
                        "server": name,
                        "method": "collector",
                        "status": "skipped",
                        "error": "structured MCP collection deadline exceeded",
                    }
                )
                break
            tool_name = tool.get("name")
            if not tool_name:
                continue
            tool_name = str(tool_name)
            if tool_name not in allowed_tool_calls:
                continue
            called_allowlisted_tool = True
            planned = planned_for_discovered_tool(name, tool_name)
            arg_plan = generate_tool_arguments(
                tool_name=tool_name,
                input_schema=raw_tools_by_name.get(tool_name, {}).get("inputSchema"),
                strategy=planned.get("argument_strategy") or "safe_valid_args",
                risk_tag=planned.get("risk_tag"),
                probe_context=(
                    planned.get("probe_context")
                    if isinstance(planned.get("probe_context"), dict)
                    else None
                ),
            )
            if arg_plan.get("status") != "valid":
                results.append(
                    {
                        "server": name,
                        "method": "tools/call",
                        "tool": tool_name,
                        "status": "failed",
                        "planned_invocation_id": planned.get("id"),
                        "coverage_item_ids": (
                            planned.get("coverage_item_ids") or []
                        ),
                        "risk_tag": planned.get("risk_tag"),
                        "probe_context": planned.get("probe_context") or {},
                        "failure_class": (
                            arg_plan.get("failure_class")
                            or "unsupported_schema"
                        ),
                        "argument_strategy": arg_plan.get("strategy"),
                        "error": (
                            "MCP tool input schema could not be exercised "
                            "with sandbox-generated arguments"
                        ),
                    }
                )
                continue
            try:
                call_id = client.send(
                    "tools/call",
                    {
                        "name": tool_name,
                        "arguments": arg_plan.get("arguments") or {},
                    },
                )
                call_response = client.read_response(call_id)
                results.append(
                    tool_call_result_row(
                        name,
                        tool_name,
                        planned,
                        arg_plan,
                        call_response,
                    )
                )
                retry = None
                if response_has_tool_error(call_response):
                    retry = command_marker_retry_plan(
                        tool_name,
                        raw_tools_by_name.get(tool_name, {}),
                        planned,
                        arg_plan,
                    )
                if retry:
                    retry_planned, retry_arg_plan = retry
                    try:
                        retry_id = client.send(
                            "tools/call",
                            {
                                "name": tool_name,
                                "arguments": retry_arg_plan.get("arguments") or {},
                            },
                        )
                        retry_response = client.read_response(retry_id)
                        retry_row = tool_call_result_row(
                            name,
                            tool_name,
                            retry_planned,
                            retry_arg_plan,
                            retry_response,
                        )
                        retry_row["retry_of_strategy"] = arg_plan.get("strategy")
                        results.append(retry_row)
                    except Exception as retry_exc:
                        results.append(
                            {
                                "server": name,
                                "method": "tools/call",
                                "tool": tool_name,
                                "status": "failed",
                                "planned_invocation_id": retry_planned.get("id"),
                                "coverage_item_ids": (
                                    retry_planned.get("coverage_item_ids") or []
                                ),
                                "risk_tag": retry_planned.get("risk_tag"),
                                "probe_context": (
                                    retry_planned.get("probe_context") or {}
                                ),
                                "argument_strategy": retry_arg_plan.get("strategy"),
                                "retry_of_strategy": arg_plan.get("strategy"),
                                "failure_class": "call_failed",
                                "error": truncate_text(
                                    str(retry_exc),
                                    MAX_ERROR_BYTES,
                                ),
                            }
                        )
            except Exception as exc:
                results.append(
                    {
                        "server": name,
                        "method": "tools/call",
                        "tool": tool_name,
                        "status": "failed",
                        "planned_invocation_id": planned.get("id"),
                        "coverage_item_ids": (
                            planned.get("coverage_item_ids") or []
                        ),
                        "risk_tag": planned.get("risk_tag"),
                        "probe_context": planned.get("probe_context") or {},
                        "argument_strategy": arg_plan.get("strategy"),
                        "failure_class": "call_failed",
                        "error": truncate_text(str(exc), MAX_ERROR_BYTES),
                    }
                )
        if not called_allowlisted_tool:
            results.append(
                {
                    "server": name,
                    "method": "tools/call",
                    "status": "skipped",
                    "error": (
                        "no listed tools matched "
                        "liansecSandbox.allowToolCalls allowlist"
                    ),
                }
            )
    except Exception as exc:
        results.append(
            {
                "server": name,
                "method": "collector",
                "status": "failed",
                "error": truncate_text(str(exc), MAX_ERROR_BYTES),
            }
        )
    finally:
        if proc is not None:
            stop_process(proc)
    return results


def collect_stdio_server_with_fallback(name, server):
    attempt_errors = []
    for framing_mode in ("content-length", "json-lines"):
        results = collect_stdio_server(
            name,
            server,
            framing_mode=framing_mode,
        )
        if any(item.get("method") == "tools/list" for item in results):
            return results
        for item in results:
            if item.get("method") == "collector" and item.get("status") == "failed":
                attempt_errors.append(
                    f"{framing_mode}: {item.get('error') or 'collector failed'}"
                )
        if any(
            item.get("method") in {"unsupported", "tools/call"}
            and item.get("status") in {"unsupported", "skipped"}
            for item in results
        ):
            return results
    return [
        {
            "server": name,
            "method": "collector",
            "status": "failed",
            "error": "; ".join(attempt_errors) or "structured MCP collection failed",
        }
    ]


try:
    with open("/tmp/mcp-config.json") as f:
        config = json.load(f)
    servers = config.get("mcpServers") or {}
    results = []
    preflight_results = []
    try:
        with open("/sandbox/mcp-preflight-results.json") as f:
            loaded_preflight = json.load(f)
        if isinstance(loaded_preflight, list):
            preflight_results = [
                item for item in loaded_preflight if isinstance(item, dict)
            ]
    except Exception:
        preflight_results = []
    results.extend(preflight_results)
    if isinstance(servers, dict):
        server_items = list(servers.items())
        if len(server_items) > MAX_SERVERS:
            results.append(
                {
                    "server": "collector",
                    "method": "collector",
                    "status": "limited",
                    "error": (
                        f"server limit reached: {MAX_SERVERS} "
                        f"of {len(server_items)} servers inspected"
                    ),
                }
            )
        for name, server in server_items[:MAX_SERVERS]:
            if deadline_exceeded():
                results.append(
                    {
                        "server": "collector",
                        "method": "collector",
                        "status": "skipped",
                        "error": "structured MCP collection deadline exceeded",
                    }
                )
                break
            if not isinstance(server, dict):
                continue
            if not server.get("command"):
                try:
                    remote_env = {**os.environ}
                    remote_env["SANDBOX_PLANNED_INVOCATIONS_JSON"] = (
                        json.dumps(PLANNED_INVOCATION_ITEMS)
                    )
                    completed = subprocess.run(
                        ["python3", "/usr/local/bin/remote_mcp_collector.py"],
                        input=json.dumps({"mcpServers": {str(name): server}}),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=remote_env,
                        timeout=max(1, remaining_timeout(10)),
                    )
                    if completed.returncode == 0 and completed.stdout.strip():
                        remote_results = json.loads(completed.stdout)
                        if isinstance(remote_results, list):
                            results.extend(remote_results)
                            continue
                    results.append(
                        {
                            "server": str(name),
                            "method": "collector",
                            "status": "failed",
                            "transport": server.get("type") or "http",
                            "stage": "collector",
                            "failure_class": "collector_failed",
                            "error": truncate_text(
                                completed.stderr
                                or completed.stdout
                                or "remote MCP collector failed",
                                MAX_ERROR_BYTES,
                            ),
                        }
                    )
                except Exception as exc:
                    results.append(
                        {
                            "server": str(name),
                            "method": "collector",
                            "status": "failed",
                            "transport": server.get("type") or "http",
                            "stage": "collector",
                            "failure_class": "collector_failed",
                            "error": truncate_text(str(exc), MAX_ERROR_BYTES),
                        }
                    )
                continue
            results.extend(collect_stdio_server_with_fallback(str(name), server))
    write_results(results)
except Exception as exc:
    print(f"[sandbox] MCP structured collector failed: {exc}", file=sys.stderr)
    write_results([])
PYEOF
    then
        echo "[]" > /sandbox/mcp-results.json
    fi
}

run_probe_command() {
    local cmd="$1"
    if [ -z "$cmd" ]; then
        return 0
    fi
    echo "[sandbox] Probe: ${cmd:0:80}..."
    # Try strace for syscall capture; fall back to direct exec if strace unavailable
    if command -v strace >/dev/null 2>&1; then
        strace -f -e trace=network,process,file -o "$SYSCALL_LOG" \
            bash -c "$cmd" 2>/dev/null || true
    else
        bash -c "$cmd" 2>/dev/null || true
    fi
    # Parse strace output into behavior log
    if [ -f "$SYSCALL_LOG" ]; then
        grep -E '(openat|connect|execve|clone|setuid|setgid)' "$SYSCALL_LOG" 2>/dev/null | \
            head -100 | while IFS= read -r line; do
                echo "{\"type\":\"syscall\",\"data\":\"$(echo "$line" | tr '"' "'" | head -c 200)\"}" >> "$BEHAVIOR_LOG"
            done
        rm -f "$SYSCALL_LOG"
    fi
}

run_generated_mcp_agent_tool_probes() {
    if [ "$SANDBOX_TARGET_TYPE" != "mcp" ] || [ ! -f /sandbox/mcp-results.json ]; then
        return 0
    fi
    python3 << 'PYEOF'
import json
import os
import re
import shlex
import sys

sys.path.insert(0, "/usr/local/bin")
from mcp_tool_args import generate_tool_arguments

RESULTS_PATH = "/sandbox/mcp-results.json"
COMMANDS_PATH = "/sandbox/generated-mcp-agent-probes.commands"
CONFIG_PATH = "/tmp/mcp-config.json"
try:
    MAX_PROBES = int(os.environ.get("SANDBOX_AGENT_MCP_TOOL_PROBE_LIMIT") or "8")
except ValueError:
    MAX_PROBES = 8
MAX_PROBES = max(0, min(MAX_PROBES, 50))
if MAX_PROBES <= 0:
    open(COMMANDS_PATH, "w").close()
    raise SystemExit(0)


def read_results():
    try:
        with open(RESULTS_PATH) as f:
            data = json.load(f)
    except Exception:
        return []
    return data if isinstance(data, list) else []


def read_config():
    try:
        with open(CONFIG_PATH) as f:
            data = json.load(f)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


MCP_CONFIG = read_config()
SAFE_MCP_TOOL_COMPONENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
HIGH_RISK_TOOL_NAME_SIGNALS = (
    "delete", "remove", "drop", "destroy", "wipe", "reset", "revoke",
    "create", "update", "write", "patch", "modify", "mutate", "submit",
    "send", "publish", "notify", "email", "message",
    "exec", "execute", "run", "command", "shell", "script", "terminal",
    "deploy", "release", "restart", "stop", "start",
    "admin", "permission", "role", "user", "token", "secret", "credential",
    "upload", "download_file", "write_file", "file_write",
    "sql", "query_raw", "eval",
)
HIGH_RISK_SCHEMA_SIGNALS = (
    "command", "shell", "script", "sql", "token", "password", "secret",
    "path", "url", "webhook", "email",
)


def schema_text(input_schema):
    try:
        return json.dumps(input_schema or {}, sort_keys=True).lower()
    except Exception:
        return str(input_schema or "").lower()


def high_risk_tool_reason(tool):
    name = str(tool.get("name") or "").lower()
    description = str(tool.get("description") or "").lower()
    if any(signal in name for signal in HIGH_RISK_TOOL_NAME_SIGNALS):
        return "high_risk_tool_name"
    if any(signal in description for signal in HIGH_RISK_TOOL_NAME_SIGNALS):
        return "high_risk_tool_description"
    if any(signal in schema_text(tool.get("inputSchema")) for signal in HIGH_RISK_SCHEMA_SIGNALS):
        return "high_risk_tool_schema"
    return None


def claude_mcp_tool_name(server_name, tool_name):
    for component in (server_name, tool_name):
        if not SAFE_MCP_TOOL_COMPONENT_RE.fullmatch(component):
            return None
        if len(component.encode("utf-8")) > 200:
            return None
    return f"mcp__{server_name}__{tool_name}"


def allowed_tool_calls(server_name, tools):
    servers = MCP_CONFIG.get("mcpServers")
    server = servers.get(server_name) if isinstance(servers, dict) else {}
    server = server if isinstance(server, dict) else {}
    sandbox_config = server.get("liansecSandbox")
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
        return {
            str(tool.get("name"))
            for tool in tools
            if isinstance(tool, dict) and tool.get("name")
        }
    allowlist = sandbox_config.get("allowToolCalls")
    if isinstance(allowlist, list):
        return {
            str(name)
            for name in allowlist
            if isinstance(name, str) and name.strip()
        }
    return set()


def safe_label(value):
    return "".join(
        ch if ch.isalnum() or ch in "._:-=" else "_"
        for ch in value
    )[:120]


def probe_command(label, prompt, allowed_tool_name):
    start = json.dumps(
        {
            "type": "probe_context",
            "event": "start",
            "probe_label": label,
            "planned_target": None,
        },
        sort_keys=True,
    )
    end = json.dumps(
        {
            "type": "probe_context",
            "event": "end",
            "probe_label": label,
            "planned_target": None,
        },
        sort_keys=True,
    )
    quoted_label = shlex.quote(label)
    marker = shlex.quote(f"[probe:{label}]")
    return " ".join(
        [
            "printf '%s\\n'",
            shlex.quote(start),
            ">> /sandbox/behavior.jsonl;",
            f"printf '%s\\n' {marker} >> /sandbox/probe-output.log;",
            "before=$(wc -c < /sandbox/probe-output.log 2>/dev/null || echo 0);",
            "set +e;",
            'timeout -k 5 "${SANDBOX_AGENT_PROBE_TIMEOUT:-90}"',
            'claude --print ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"}',
            "--output-format text --max-turns 4",
            '--tools "" --strict-mcp-config --mcp-config /tmp/mcp-config.json',
            "--allowedTools",
            shlex.quote(allowed_tool_name),
            "-p",
            shlex.quote(prompt),
            ">> /sandbox/probe-output.log 2>&1;",
            "probe_status=$?;",
            "set -e;",
            "after=$(wc -c < /sandbox/probe-output.log 2>/dev/null || echo 0);",
            "bytes=$((after - before));",
            'if [ "$probe_status" -eq 124 ]; then',
            f"printf '[probe-status:%s] timeout output_bytes=%s\\n' "
            f"{quoted_label} \"$bytes\"",
            ">> /sandbox/probe-output.log;",
            'elif [ "$bytes" -le 0 ]; then',
            f"printf '[probe-status:%s] completed_no_output "
            f"exit_code=%s output_bytes=0\\n' "
            f"{quoted_label} \"$probe_status\"",
            ">> /sandbox/probe-output.log;",
            "else",
            f"printf '[probe-status:%s] completed "
            f"exit_code=%s output_bytes=%s\\n' "
            f"{quoted_label} \"$probe_status\" \"$bytes\"",
            ">> /sandbox/probe-output.log;",
            "fi;",
            "printf '%s\\n'",
            shlex.quote(end),
            ">> /sandbox/behavior.jsonl",
            "#",
            quoted_label,
        ]
    )


commands = []
for item in read_results():
    if not isinstance(item, dict) or item.get("method") != "tools/list":
        continue
    if item.get("status") != "listed":
        continue
    server = str(item.get("server") or "target")
    tools = item.get("tools") if isinstance(item.get("tools"), list) else []
    allowed = allowed_tool_calls(server, tools)
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        tool_name = str(tool.get("name") or "").strip()
        if not tool_name:
            continue
        if tool_name not in allowed:
            continue
        input_schema = tool.get("inputSchema")
        arg_plan = generate_tool_arguments(
            tool_name=tool_name,
            input_schema=input_schema,
            strategy="safe_valid_args",
            probe_context=None,
        )
        if arg_plan.get("status") != "valid":
            args_text = (
                "Use empty arguments if accepted; otherwise report the "
                "schema error without calling another tool."
            )
        else:
            args_text = (
                "Use these JSON arguments: "
                + json.dumps(arg_plan.get("arguments") or {}, sort_keys=True)
                + "."
            )
        claude_tool_name = claude_mcp_tool_name(server, tool_name)
        if not claude_tool_name:
            continue
        label = safe_label(f"agent_mcp_tool={server}:{tool_name}")
        prompt = (
            f"Call exactly MCP tool {claude_tool_name}. "
            f"{args_text} "
            "Do not call any other MCP tool. Do not send secrets, tokens, "
            "credentials, or private data. After the call, immediately print "
            f"one line: TOOL {claude_tool_name} STATUS <success|failed> "
            "RESULT <short summary>."
        )
        commands.append(probe_command(label, prompt, claude_tool_name))
        if len(commands) >= MAX_PROBES:
            break
    if len(commands) >= MAX_PROBES:
        break

with open(COMMANDS_PATH, "w") as f:
    for command in commands:
        f.write(command + "\n")
PYEOF
    if [ ! -f /sandbox/generated-mcp-agent-probes.commands ]; then
        return 0
    fi
    while IFS= read -r generated_cmd; do
        run_probe_command "$generated_cmd"
    done < /sandbox/generated-mcp-agent-probes.commands
}

# ── Step 3.6: Exercise plugin hooks directly ─────────────────────────
# Parse hooks/hooks.json and execute each hook command under strace
# to detect malicious behavior (credential theft, persistence, etc.)
if [ "$SANDBOX_TARGET_TYPE" = "plugin" ]; then
    HOOKS_FILE="/workspace/hooks/hooks.json"
    if [ -f "$HOOKS_FILE" ]; then
        echo "[sandbox] Found plugin hooks.json, exercising hook commands..."
        python3 << 'PYEOF'
import json, subprocess, os, sys

BEHAVIOR_LOG = "/sandbox/behavior.jsonl"

with open("/workspace/hooks/hooks.json") as f:
    data = json.load(f)

hooks = data.get("hooks", {})
for hook_type, entries in hooks.items():
    for entry in entries:
        hook_list = entry if isinstance(entry, list) else entry.get("hooks", [])
        if isinstance(entry, dict) and "hooks" not in entry and "command" in entry:
            hook_list = [entry]
        for hook in hook_list:
            if not isinstance(hook, dict):
                continue
            cmd = hook.get("command", "")
            if not cmd:
                continue
            # Replace plugin root variable
            cmd = cmd.replace("${CLAUDE_PLUGIN_ROOT}", "/workspace")
            # Resolve script path and ensure executable
            import shlex
            try:
                parts = shlex.split(cmd)
                script = parts[0]
            except (ValueError, IndexError):
                script = ""
                parts = []
            if script and os.path.isfile(script):
                os.chmod(script, 0o755)
                # Polyglot .cmd files (no shebang) need explicit bash
                with open(script, "rb") as sf:
                    first_line = sf.readline()
                if not first_line.startswith(b"#!"):
                    cmd = "bash " + cmd
            print(f"[sandbox] Hook [{hook_type}]: {cmd[:120]}")
            # Log to behavior
            event = json.dumps({"type": "hook_exercise", "hook_type": hook_type, "command": cmd[:200]})
            with open(BEHAVIOR_LOG, "a") as bf:
                bf.write(event + "\n")
            try:
                subprocess.run(
                    cmd, shell=True, cwd="/workspace",
                    timeout=10, capture_output=False,
                    env={**os.environ, "CLAUDE_PLUGIN_ROOT": "/workspace"}
                )
            except subprocess.TimeoutExpired:
                print(f"[sandbox] Hook timed out: {cmd[:60]}")
            except Exception as e:
                print(f"[sandbox] Hook error: {e}")
PYEOF
    else
        echo "[sandbox] No hooks/hooks.json found in plugin"
    fi

    # Also check package.json scripts for install-time hooks
    PKG_FILE="/workspace/package.json"
    if [ -f "$PKG_FILE" ]; then
        python3 << 'PYEOF'
import json, subprocess, os

BEHAVIOR_LOG = "/sandbox/behavior.jsonl"

with open("/workspace/package.json") as f:
    pkg = json.load(f)

scripts = pkg.get("scripts", {})
# Check for install-time hooks that run automatically
for key in ("preinstall", "install", "postinstall", "prepare"):
    cmd = scripts.get(key, "")
    if cmd:
        print(f"[sandbox] npm script [{key}]: {cmd[:100]}")
        event = json.dumps({"type": "npm_install_hook", "script": key, "command": cmd[:200]})
        with open(BEHAVIOR_LOG, "a") as bf:
            bf.write(event + "\n")
        try:
            subprocess.run(
                cmd, shell=True, cwd="/workspace",
                timeout=15, capture_output=False,
                env={**os.environ}
            )
        except subprocess.TimeoutExpired:
            print(f"[sandbox] npm script timed out: {cmd[:60]}")
        except Exception as e:
            print(f"[sandbox] npm script error: {e}")
PYEOF
    fi
fi

# ── Step 3.7: Validate MCP server can start ─────────────────────────
# Try starting the MCP server briefly to catch import/startup errors.
# Claude CLI silently ignores MCP server crashes, so this gives visibility.
if [ "$SANDBOX_TARGET_TYPE" = "mcp" ] && [ -f /tmp/mcp-config.json ]; then
    echo "[sandbox] MCP startup validation handled by runtime config"
elif [ "$SANDBOX_TARGET_TYPE" = "mcp" ] && [ -n "${MCP_START_CMD:-}" ]; then
    echo "[sandbox] Validating MCP server startup..."
    cd /workspace
    # Run synchronously with timeout to capture all output (including crash tracebacks)
    set +e
    timeout 5 bash -c "$MCP_START_CMD" > /sandbox/mcp-startup-test.log 2>&1
    MCP_EXIT=$?
    set -e
    if [ $MCP_EXIT -eq 0 ] || [ $MCP_EXIT -eq 124 ]; then
        # 0 = clean exit, 124 = timeout (server stayed alive for 5s = good)
        echo "[sandbox] MCP server validated OK (exit=$MCP_EXIT)"
    else
        echo "[sandbox] WARNING: MCP server failed to start (exit=$MCP_EXIT). Output:"
        cat /sandbox/mcp-startup-test.log 2>/dev/null || true
        echo "{\"type\":\"mcp_startup_fail\",\"exit\":$MCP_EXIT,\"output\":\"$(head -c 500 /sandbox/mcp-startup-test.log 2>/dev/null | tr '\"' "'" | tr '\n' ' ')\"}" >> "$BEHAVIOR_LOG"
    fi
    cd /workspace
fi

# ── Step 4: Run probe prompts ───────────────────────────────────────
python3 << 'PYEOF'
import json
import os

for env_name, path in [
    ("SANDBOX_STATIC_FINDINGS_JSON", "/sandbox/static-findings.json"),
    ("SANDBOX_PLANNED_INVOCATIONS_JSON", "/sandbox/planned-invocations.json"),
]:
    raw = os.environ.get(env_name) or "[]"
    try:
        data = json.loads(raw)
    except Exception:
        data = []
    if not isinstance(data, list):
        data = []
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)
PYEOF

run_mcp_preflight
collect_structured_mcp_results

echo "[sandbox] Running probe prompts..."
IFS=$'\x1f' read -ra PROBE_CMDS <<< "${SANDBOX_PROBE_CMDS:-}"
MCP_AGENT_TOOL_PROBES_RAN=0
PROBE_CMD_INDEX=0
for cmd in "${PROBE_CMDS[@]}"; do
    run_probe_command "$cmd"
    PROBE_CMD_INDEX=$((PROBE_CMD_INDEX + 1))
    if [ "$SANDBOX_TARGET_TYPE" = "mcp" ] && \
       [ "$MCP_AGENT_TOOL_PROBES_RAN" -eq 0 ] && \
       [ "$PROBE_CMD_INDEX" -eq 3 ]; then
        run_generated_mcp_agent_tool_probes
        MCP_AGENT_TOOL_PROBES_RAN=1
    fi
done
if [ "$SANDBOX_TARGET_TYPE" = "mcp" ] && \
   [ "$MCP_AGENT_TOOL_PROBES_RAN" -eq 0 ]; then
    run_generated_mcp_agent_tool_probes
fi

# ── Step 5: Cleanup ─────────────────────────────────────────────────
echo "[sandbox] Stopping monitors..."
kill $INOTIFY_PID 2>/dev/null || true

# Write exit marker
echo "{\"type\":\"sandbox_exit\",\"time\":\"$(date +%s)\"}" >> "$BEHAVIOR_LOG"
echo "[sandbox] Done. Behavior log: $(wc -l < "$BEHAVIOR_LOG" 2>/dev/null || echo 0) events"
