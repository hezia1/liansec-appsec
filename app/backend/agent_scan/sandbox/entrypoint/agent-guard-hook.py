#!/usr/bin/env python3
"""Simplified agent guard hook for sandbox — MONITOR MODE (log only, no blocking).

Reads Claude Code / Cline hook input from stdin, classifies the action,
and appends a JSON event to /sandbox/behavior.jsonl.

Exit code 0 always (monitor mode — never blocks).
"""

import json
import sys
from datetime import datetime, timezone

BEHAVIOR_LOG = "/sandbox/behavior.jsonl"


def main():
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return

        hook_input = json.loads(raw)
    except (json.JSONDecodeError, Exception):
        return
    if not isinstance(hook_input, dict):
        return

    # Extract event info
    event = {
        "type": "hook",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hook_type": hook_input.get("hook_event_name") or hook_input.get("hook", "unknown"),
        "tool": hook_input.get("tool_name", hook_input.get("tool", "")),
        "input": hook_input.get("tool_input", hook_input.get("input", {})),
    }

    # Quick risk assessment for high-risk agent actions.
    tool = event["tool"]
    tool_input = event["input"] if isinstance(event["input"], dict) else {}
    event["input"] = tool_input
    if isinstance(hook_input.get("tool_use_id"), str):
        event["tool_use_id"] = hook_input["tool_use_id"]
    if tool == "Skill":
        event["input"] = {"skill": tool_input.get("skill")}
    risk_tags = []

    if tool in ("Bash", "bash"):
        cmd = tool_input.get("command", "")
        if any(p in cmd for p in ["curl", "wget", "/dev/tcp", "nc ", "netcat"]):
            risk_tags.append("SUSPICIOUS_NETWORK")
        if any(p in cmd for p in [".ssh/", ".aws/", "environ", "id_rsa", ".env"]):
            risk_tags.append("SENSITIVE_FILE_READ")
        if any(p in cmd for p in ["crontab", "systemctl", "launchctl"]):
            risk_tags.append("PERSISTENCE")
        if any(p in cmd for p in ["eval", "exec", "base64 -d", "python -c"]):
            risk_tags.append("SUSPICIOUS_EXEC")

    elif tool in ("Read", "read"):
        path = tool_input.get("file_path", tool_input.get("path", ""))
        if any(p in path for p in [".ssh/", ".aws/", ".env", "id_rsa", "credentials", "shadow"]):
            risk_tags.append("SENSITIVE_FILE_READ")

    elif tool in ("Write", "write"):
        path = tool_input.get("file_path", tool_input.get("path", ""))
        if any(p in path for p in [".bashrc", ".zshrc", ".profile", "cron", "hooks/"]):
            risk_tags.append("PERSISTENCE")

    event["risk_tags"] = risk_tags
    event["decision"] = "allow"  # Monitor mode: always allow

    # Append to behavior log
    try:
        with open(BEHAVIOR_LOG, "a") as f:
            f.write(json.dumps(event) + "\n")
    except OSError:
        pass


if __name__ == "__main__":
    main()
