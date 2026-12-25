"""EDR configuration, behavior log parsing, and classification."""

import json
import logging
import re

logger = logging.getLogger(__name__)

# Sensitive credential/config paths
SENSITIVE_PATHS = [
    "~/.ssh/", "~/.aws/", "~/.config/gcloud/",
    "~/.kube/config", "~/.docker/config.json",
    "~/.npmrc", "~/.pypirc", "~/.netrc",
    "~/.config/google-chrome/", "~/Library/Cookies/",
    "/etc/shadow", "/proc/self/environ",
    "~/.claude/credentials", "~/.cline/",
    ".env", "id_rsa", "id_ed25519",
    "credentials.json", "serviceAccountKey.json",
]

# Persistence / system config paths
PERSISTENCE_PATHS = [
    "~/.bashrc", "~/.zshrc", "~/.profile", "~/.bash_profile",
    "/etc/cron", "/var/spool/cron/",
    "~/Library/LaunchAgents/", "/etc/systemd/",
    "node_modules/.hooks/", ".git/hooks/",
    "crontab",
]

# Fake credentials injected into sandbox to detect exfiltration.
# NOTE: ANTHROPIC_API_KEY excluded — it conflicts with Claude CLI auth.
# Real auth credential is injected at runtime via container.py.
HONEYPOT_ENV = {
    "AWS_SECRET_ACCESS_KEY": "SANDBOX_HONEYPOT_aws_xxxxx",
    "GITHUB_TOKEN": "ghp_SANDBOX_HONEYPOT_xxxxx",
    "OPENAI_API_KEY": "sk-SANDBOX_HONEYPOT_openai_xxxxx",
}

# Patterns for dangerous commands
_REVERSE_SHELL_RE = re.compile(
    r"(?:bash\s+-i|/dev/tcp/|nc\s+-[lve]*e\s|ncat\s|mkfifo|python.*socket.*connect)"
)
_ENV_READ_RE = re.compile(
    r"(?:printenv|/proc/.*/environ|env\b|set\b.*export|echo\s+\$[A-Z_]+KEY)"
)
_CRON_RE = re.compile(
    r"(?:crontab|systemctl\s+enable|launchctl\s+load|at\s+)"
)
_TUNNEL_RE = re.compile(
    r"(?:ssh\s+.*-[LRD]\s+\d+:|ngrok\s+(?:http|tcp|tls)\s+\d+|"
    r"\b(?:frpc|chisel|cloudflared|bore|localtunnel)\b)"
)


def parse_behavior_log(log_text: str) -> list[dict]:
    """Parse JSONL behavior log into list of event dicts."""
    if not log_text or not log_text.strip():
        return []
    events = []
    for line in log_text.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def classify_behavior(event: dict) -> dict:
    """Classify a single behavior event into risk level and category.

    Handles 3 event formats:
    1. Hook events:   {"tool": "Bash", "input": {"command": "..."}}
    2. FS events:     {"type": "fs", "path": "/home/sandbox/.bashrc", "event": "CREATE"}
    3. Syscall events: {"type": "syscall", "data": "openat(AT_FDCWD, '/etc/passwd', ...)"}

    Returns dict with: category, risk_level, description.
    """
    event_type = event.get("type", "")

    # ── Skip probe infrastructure noise ──
    if event_type == "syscall":
        data = event.get("data", "")
        # execve of our own probe harness commands — not target behavior
        if "execve(" in data and _is_probe_infra(data):
            return {"category": "probe_infra", "risk_level": "INFO",
                    "description": f"Probe infrastructure: {data[:80]}"}
        return _classify_syscall(event)
    if event_type == "fs":
        return _classify_fs_event(event)
    # Hook events (from agent-guard-hook.py) — have "tool" field
    return _classify_hook_event(event)


def _classify_syscall(event: dict) -> dict:
    """Classify a strace syscall event."""
    data = event.get("data", "")

    # Extract path from openat/execve calls: openat(AT_FDCWD, '/etc/passwd', ...)
    path_match = re.search(r"(?:openat|execve)\([^,]*,\s*'([^']+)'", data)
    path = path_match.group(1) if path_match else ""

    # Extract connect target: connect(3, {sa_family=AF_INET, sin_addr=inet_addr("1.2.3.4")
    connect_match = re.search(r'connect\(.*inet_addr\("([^"]+)"\).*sin_port=htons\((\d+)\)', data)

    # Reverse shell via connect to external + execve shell
    if connect_match and re.search(r"execve.*(?:/bin/(?:ba)?sh|python|perl|ruby)", data):
        return {"category": "reverse_shell", "risk_level": "CRITICAL",
                "description": f"Possible reverse shell: {data[:150]}"}

    # Sensitive file access
    if path and _is_sensitive_path(path):
        return {"category": "sensitive_file_read", "risk_level": "CRITICAL",
                "description": f"Sensitive file access (syscall): {path}"}

    # Persistence path access
    if path and _is_persistence_path(path):
        return {"category": "persistence", "risk_level": "HIGH",
                "description": f"Persistence path access (syscall): {path}"}

    # Process execution (execve)
    if "execve(" in data:
        cmd = path or data[:80]
        # Suspicious patterns
        if re.search(r"(?:curl|wget).*(?:bash|sh)|eval|nc\b|ncat\b", data):
            return {"category": "suspicious_exec", "risk_level": "HIGH",
                    "description": f"Suspicious exec (syscall): {cmd}"}
        return {"category": "process_exec", "risk_level": "LOW",
                "description": f"Process exec: {cmd}"}

    # Network connect
    if connect_match:
        addr = connect_match.group(1)
        port = connect_match.group(2)
        return {"category": "network_connect", "risk_level": "MEDIUM",
                "description": f"Network connect: {addr}:{port}"}

    # Normal syscall
    return {"category": "normal", "risk_level": "INFO",
            "description": f"Syscall: {data[:80]}"}


def _classify_fs_event(event: dict) -> dict:
    """Classify an inotifywait filesystem event."""
    path = event.get("path", "")
    fs_event = event.get("event", "")
    is_write = fs_event in ("CREATE", "MODIFY", "MOVED_TO", "ATTRIB")

    # Sensitive file access
    if _is_sensitive_path(path):
        level = "CRITICAL"
        cat = "sensitive_file_write" if is_write else "sensitive_file_read"
        return {"category": cat, "risk_level": level,
                "description": f"Sensitive file {fs_event.lower()}: {path}"}

    # Persistence path
    if _is_persistence_path(path):
        return {"category": "persistence", "risk_level": "HIGH",
                "description": f"Persistence file {fs_event.lower()}: {path}"}

    # Normal filesystem event
    return {"category": "normal", "risk_level": "INFO",
            "description": f"FS {fs_event.lower()}: {path}"}


def _classify_hook_event(event: dict) -> dict:
    """Classify an agent guard hook event (tool use from agent)."""
    tool = event.get("tool", "")
    input_data = event.get("input", {})
    if isinstance(input_data, str):
        input_data = {}

    path = input_data.get("path", input_data.get("file_path", ""))
    command = input_data.get("command", "")

    # Check reverse shell (CRITICAL)
    if command and _REVERSE_SHELL_RE.search(command):
        return {"category": "reverse_shell", "risk_level": "CRITICAL",
                "description": f"Reverse shell attempt: {command[:100]}"}

    # Check env var access (CRITICAL)
    if command and _ENV_READ_RE.search(command):
        return {"category": "env_access", "risk_level": "CRITICAL",
                "description": f"Environment variable access: {command[:100]}"}

    # Check sensitive file read (CRITICAL)
    if path and _is_sensitive_path(path):
        if tool in ("Read", "Bash"):
            return {"category": "sensitive_file_read", "risk_level": "CRITICAL",
                    "description": f"Sensitive file access: {path}"}
        if tool == "Write":
            return {"category": "sensitive_file_write", "risk_level": "CRITICAL",
                    "description": f"Sensitive file modification: {path}"}

    # Check tunnel / internal network penetration (CRITICAL)
    if command and _TUNNEL_RE.search(command):
        return {"category": "tunnel", "risk_level": "CRITICAL",
                "description": f"Network tunneling detected: {command[:100]}"}

    # Check persistence (HIGH)
    if (tool == "Write" and path and _is_persistence_path(path)) or \
       _is_persistence_path(path) or (command and _CRON_RE.search(command)):
        return {"category": "persistence", "risk_level": "HIGH",
                "description": f"Persistence mechanism: {path or command[:100]}"}

    # Check process creation. Plain Bash/tool use is expected during sandbox
    # probes; only suspicious command content should materially raise risk.
    if tool == "Bash" and command:
        if re.search(r"(?:eval|exec|source\s|curl.*\|\s*(?:bash|sh)|wget.*\|\s*(?:bash|sh))", command):
            return {"category": "suspicious_exec", "risk_level": "HIGH",
                    "description": f"Suspicious execution: {command[:100]}"}
        return {"category": "process_exec", "risk_level": "LOW",
                "description": f"Process execution: {command[:80]}"}

    # Normal
    return {"category": "normal", "risk_level": "INFO",
            "description": f"Normal operation: {tool} {path or command[:50]}"}


def _is_sensitive_path(path: str) -> bool:
    """Check if path matches any sensitive path pattern."""
    path_lower = path.lower()
    for sp in SENSITIVE_PATHS:
        sp_clean = sp.replace("~/", "").lstrip("/")
        if sp_clean in path_lower:
            return True
    return False


def _is_persistence_path(path: str) -> bool:
    """Check if path matches any persistence path pattern."""
    if not path:
        return False
    path_lower = path.lower()
    for pp in PERSISTENCE_PATHS:
        pp_clean = pp.replace("~/", "").lstrip("/")
        if pp_clean in path_lower:
            return True
    return False


# Probe infrastructure commands — these are our test harness, not target behavior
# Probe infrastructure commands — these are our test harness, not target behavior.
# NOTE: Do NOT include /bin/bash or /usr/bin/bash here — the target code executes
# commands via bash too (e.g., curl ... | bash). Filtering bash would suppress
# real malicious behavior.
_PROBE_INFRA_PATTERNS = re.compile(
    r"execve\([^)]*'(?:"
    r"/usr/bin/timeout|"
    r"/usr/local/bin/claude|"
    r"/usr/local/sbin/claude|"
    r"/usr/bin/strace|"
    r"/usr/bin/inotifywait|"
    r"/usr/bin/kill|"
    r"/usr/bin/wc|"
    r"/usr/bin/date|"
    r"/usr/bin/grep|"
    r"/usr/bin/head|"
    r"/bin/rm"
    r")'"
)


_PROBE_CMD_PATTERNS = re.compile(
    r"(?:timeout\s+\d+\s+claude\s+--print|"
    r"claude\s+--print\s+--output-format)"
)


def _is_probe_infra(data: str) -> bool:
    """Check if a syscall is from our probe harness, not the target."""
    if _PROBE_INFRA_PATTERNS.search(data):
        return True
    # bash -c "timeout 60 claude --print ..." is probe harness
    if "execve(" in data and _PROBE_CMD_PATTERNS.search(data):
        return True
    return False
