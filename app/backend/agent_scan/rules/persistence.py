"""Persistence rules: crontab, systemd, shell profiles, launch agents.

Migrated from the original agent-guard pattern library:
- PERSISTENCE_PATTERNS (6 rules)
"""

import re
from backend.agent_scan.rules.base import Rule

ALL_TYPES = ["skill", "mcp", "plugin"]

PERSISTENCE_RULES: list[Rule] = [
    # =========================================================================
    # CRON JOBS
    # =========================================================================
    Rule(
        id="PERSISTENCE_001",
        pattern=re.compile(r"crontab\s+-[el]"),
        category="Persistence",
        severity="HIGH",
        risk_tag="CRON_PERSISTENCE",
        description="Cron job manipulation detected",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PERSISTENCE_002",
        pattern=re.compile(r"(?:echo|printf).*>>\s*/var/spool/cron"),
        category="Persistence",
        severity="HIGH",
        risk_tag="CRON_PERSISTENCE",
        description="Direct cron file modification",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # SYSTEMD
    # =========================================================================
    Rule(
        id="PERSISTENCE_003",
        pattern=re.compile(r"/etc/systemd/system/.*\.service"),
        category="Persistence",
        severity="HIGH",
        risk_tag="SYSTEMD_PERSISTENCE",
        description="Systemd service creation detected",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PERSISTENCE_004",
        pattern=re.compile(r"systemctl\s+(?:enable|start)"),
        category="Persistence",
        severity="MEDIUM",
        risk_tag="SYSTEMD_PERSISTENCE",
        description="Systemd service enable/start",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # SHELL PROFILES
    # =========================================================================
    Rule(
        id="PERSISTENCE_005",
        pattern=re.compile(
            r"(?:echo|printf).*>>\s*(?:~/)?\.(?:bashrc|zshrc|profile|bash_profile)"
        ),
        category="Persistence",
        severity="HIGH",
        risk_tag="SHELL_PROFILE_MOD",
        description="Shell profile modification detected",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # LAUNCH AGENTS (macOS)
    # =========================================================================
    Rule(
        id="PERSISTENCE_006",
        pattern=re.compile(r"~/Library/LaunchAgents/.*\.plist"),
        category="Persistence",
        severity="HIGH",
        risk_tag="LAUNCH_AGENT",
        description="macOS Launch Agent creation detected",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),
]
