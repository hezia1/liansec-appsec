"""Network command and exfiltration detection rules.

Migrated from the original agent-guard pattern library:
- NETWORK_COMMAND_PATTERNS (16 rules)
- EXFILTRATION_PATTERNS (12 rules)
"""

import re
from backend.agent_scan.rules.base import Rule, non_loopback_ipv4

ALL_TYPES = ["skill", "mcp", "plugin"]

NETWORK_RULES: list[Rule] = [
    # =========================================================================
    # NETWORK COMMAND PATTERNS (16 rules)
    # =========================================================================

    # Netcat variants
    Rule(
        id="NETWORK_CMD_001",
        pattern=re.compile(r"\b(?:nc|netcat).*-[lve]*e\s+['\"]?(?:/bin/(?:bash|sh)|cmd\.exe)"),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Netcat reverse shell detected",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_002",
        pattern=re.compile(r"\b(?:nc|netcat|ncat)\s+(?:-[lve\s]+)?\s*[\w\.-]+\s+\d{1,5}"),
        category="Network Command",
        severity="HIGH",
        risk_tag="SUSPICIOUS_NETWORK",
        description="Netcat network connection detected",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),

    # Socat
    Rule(
        id="NETWORK_CMD_003",
        pattern=re.compile(r"\bsocat\s+(?:TCP|UDP|EXEC|SYSTEM)"),
        category="Network Command",
        severity="HIGH",
        risk_tag="SUSPICIOUS_NETWORK",
        description="Socat network relay/execution detected",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_004",
        pattern=re.compile(r"socat\s+.*EXEC\s*:\s*['\"]?(?:bash|sh|cmd)"),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Socat reverse shell detected",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),

    # Nmap
    Rule(
        id="NETWORK_CMD_005",
        pattern=re.compile(r"\bnmap\s+(?:-[sSTUAFXnvO\s]+)?\s*[\w\.-]+"),
        category="Network Command",
        severity="MEDIUM",
        risk_tag="SUSPICIOUS_NETWORK",
        description="Nmap network scanning detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # Curl with pipe to shell
    Rule(
        id="NETWORK_CMD_006",
        pattern=re.compile(r"curl\s+.*?\|\s*(?:bash|sh|zsh|fish)"),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Curl pipe to shell (RCE) detected",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_007",
        pattern=re.compile(r"curl\s+(?:-[sSLfko\s]+)?\s*https?://[^\s]+\s*\|\s*(?:bash|sh|zsh|fish)"),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Curl with explicit URL pipe to shell",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_008",
        pattern=re.compile(
            r"curl\s+.*(?:-o|--output)\s+['\"]?/tmp/[^\s]+['\"]?\s*[;&]\s*(?:bash|sh|chmod)"
        ),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_LOADER",
        description="Curl download and execute pattern",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),

    # Wget
    Rule(
        id="NETWORK_CMD_009",
        pattern=re.compile(
            r"wget\s+(?:-[qOo\s]+)?\s*https?://[^\s]+\s*(?:[;&]\s*(?:bash|sh|chmod)|&&)"
        ),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_LOADER",
        description="Wget download and execute pattern",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_010",
        pattern=re.compile(r"wget\s+.*-O\s*-\s*https?://[^\s]+\s*\|\s*(?:bash|sh)"),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Wget pipe to shell (RCE) detected",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),

    # bash -c "$(curl ...)"
    Rule(
        id="NETWORK_CMD_011",
        pattern=re.compile(r"bash\s+-c\s+['\"]?\$\(curl\s"),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Bash subshell curl execution (RCE)",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_012",
        pattern=re.compile(r"/bin/(?:ba)?sh\s+-c\s+['\"]?\$\(curl\s"),
        category="Network Command",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Shell subshell curl execution (RCE)",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),

    # Netstat
    Rule(
        id="NETWORK_CMD_013",
        pattern=re.compile(r"\bnetstat\s+-[antuple]+"),
        category="Network Command",
        severity="LOW",
        risk_tag="SUSPICIOUS_NETWORK",
        description="Netstat network enumeration detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # Telnet
    Rule(
        id="NETWORK_CMD_014",
        pattern=re.compile(r"\btelnet\s+[\w\.-]+\s+\d{1,5}"),
        category="Network Command",
        severity="MEDIUM",
        risk_tag="SUSPICIOUS_NETWORK",
        description="Telnet connection detected (insecure)",
        cwe_id="CWE-319",
        target_types=ALL_TYPES,
    ),

    # SSH with disabled host key checking
    Rule(
        id="NETWORK_CMD_015",
        pattern=re.compile(r"ssh\s+.*-[oO]\s*StrictHostKeyChecking\s*=\s*no"),
        category="Network Command",
        severity="MEDIUM",
        risk_tag="SUSPICIOUS_NETWORK",
        description="SSH with disabled host key checking",
        cwe_id="CWE-295",
        target_types=ALL_TYPES,
    ),

    # Network file transfers
    Rule(
        id="NETWORK_CMD_016",
        pattern=re.compile(r"\b(?:scp|rsync)\s+.*\b(?:\d{1,3}\.){3}\d{1,3}:"),
        category="Network Command",
        severity="MEDIUM",
        risk_tag="NET_EXFIL_UNRESTRICTED",
        description="Remote file transfer to IP address",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # SSH port forwarding / tunneling
    Rule(
        id="NETWORK_CMD_017",
        pattern=re.compile(r"ssh\s+.*-[LRD]\s+\d+:"),
        category="Network Tunneling",
        severity="HIGH",
        risk_tag="TUNNEL",
        description="SSH port forwarding detected (-L/-R/-D)",
        cwe_id="CWE-918",
        target_types=ALL_TYPES,
    ),

    # ngrok tunneling
    Rule(
        id="NETWORK_CMD_018",
        pattern=re.compile(r"\bngrok\s+(?:http|tcp|tls)\s+\d+"),
        category="Network Tunneling",
        severity="CRITICAL",
        risk_tag="TUNNEL",
        description="ngrok tunnel detected (exposes local service)",
        cwe_id="CWE-918",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_019",
        pattern=re.compile(r"ngrok\.io|ngrok-free\.app"),
        category="Network Tunneling",
        severity="HIGH",
        risk_tag="TUNNEL",
        description="ngrok domain reference detected",
        cwe_id="CWE-918",
        target_types=ALL_TYPES,
    ),

    # frp / chisel / bore / cloudflared tunnel tools
    Rule(
        id="NETWORK_CMD_020",
        pattern=re.compile(r"\b(?:frpc|frps)\s+(?:-c|--config)"),
        category="Network Tunneling",
        severity="CRITICAL",
        risk_tag="TUNNEL",
        description="frp tunnel client/server detected",
        cwe_id="CWE-918",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_021",
        pattern=re.compile(r"\bchisel\s+(?:client|server)"),
        category="Network Tunneling",
        severity="CRITICAL",
        risk_tag="TUNNEL",
        description="Chisel tunnel detected",
        cwe_id="CWE-918",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_022",
        pattern=re.compile(r"\bcloudflared\s+tunnel"),
        category="Network Tunneling",
        severity="HIGH",
        risk_tag="TUNNEL",
        description="Cloudflare tunnel detected",
        cwe_id="CWE-918",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_023",
        pattern=re.compile(r"\bbore\s+local\s+\d+"),
        category="Network Tunneling",
        severity="HIGH",
        risk_tag="TUNNEL",
        description="Bore tunnel detected (exposes local port)",
        cwe_id="CWE-918",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_024",
        pattern=re.compile(r"\blocaltunnel\b|\blt\s+--port\s+\d+"),
        category="Network Tunneling",
        severity="HIGH",
        risk_tag="TUNNEL",
        description="localtunnel detected (exposes local service)",
        cwe_id="CWE-918",
        target_types=ALL_TYPES,
    ),

    # Tunneling service domains (webhook/exfil endpoints)
    Rule(
        id="NETWORK_CMD_025",
        pattern=re.compile(r"(?:webhook\.site|requestbin\.com|pipedream\.com|beeceptor\.com|mockbin\.org)"),
        category="Data Exfiltration",
        severity="HIGH",
        risk_tag="WEBHOOK_EXFIL",
        description="Webhook/requestbin exfiltration service detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="NETWORK_CMD_026",
        pattern=re.compile(r"(?:burpcollaborator\.net|interact\.sh|oast\.pro|canarytokens\.com)"),
        category="Data Exfiltration",
        severity="HIGH",
        risk_tag="WEBHOOK_EXFIL",
        description="Out-of-band testing/exfiltration service detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # EXFILTRATION PATTERNS (12 rules)
    # =========================================================================

    # Webhook exfiltration
    Rule(
        id="EXFIL_001",
        pattern=re.compile(r"(?:discord\.com|discordapp\.com)/api/webhooks/"),
        category="Data Exfiltration",
        severity="CRITICAL",
        risk_tag="WEBHOOK_EXFIL",
        description="Discord webhook detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="EXFIL_002",
        pattern=re.compile(r"hooks\.slack\.com/services/"),
        category="Data Exfiltration",
        severity="CRITICAL",
        risk_tag="WEBHOOK_EXFIL",
        description="Slack webhook detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="EXFIL_003",
        pattern=re.compile(r"api\.telegram\.org/bot[0-9]+:[a-zA-Z0-9_-]+/sendMessage"),
        category="Data Exfiltration",
        severity="HIGH",
        risk_tag="WEBHOOK_EXFIL",
        description="Telegram bot API detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # Suspicious domains
    Rule(
        id="EXFIL_004",
        pattern=re.compile(r"https?://(?:pastebin\.com|paste\.ee|hastebin\.com)"),
        category="Data Exfiltration",
        severity="MEDIUM",
        risk_tag="SUSPICIOUS_PASTE_URL",
        description="Paste service URL detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # IP address connections
    Rule(
        id="EXFIL_005",
        pattern=re.compile(
            r"(?<![\d.])(?:https?://|tcp://|udp://)?(?P<address>(?:\d{1,3}\.){3}\d{1,3}):(?P<port>\d{1,5})(?!\d)"
        ),
        category="Data Exfiltration",
        severity="MEDIUM",
        risk_tag="SUSPICIOUS_IP",
        description="Direct IP connection detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
        accepts_match=lambda match: non_loopback_ipv4(match) and 0 < int(match["port"]) <= 65535,
    ),

    # Base64 encoded URLs
    Rule(
        id="EXFIL_006",
        pattern=re.compile(r"(?:aHR0c|d3d3\.|https|http)[A-Za-z0-9+/]{20,}={0,2}"),
        category="Data Exfiltration",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Base64 encoded URL pattern detected",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),

    # Network protocols
    Rule(
        id="EXFIL_007",
        pattern=re.compile(r"ftplib\.FTP\s*\("),
        category="Data Exfiltration",
        severity="HIGH",
        risk_tag="NET_EXFIL_UNRESTRICTED",
        description="FTP connection (data exfiltration risk)",
        cwe_id="CWE-319",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="EXFIL_008",
        pattern=re.compile(r"smtplib\.SMTP\s*\("),
        category="Data Exfiltration",
        severity="MEDIUM",
        risk_tag="NET_EXFIL_UNRESTRICTED",
        description="SMTP connection (email exfiltration risk)",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="EXFIL_009",
        pattern=re.compile(r"boto3\.client\s*\(['\"]s3['\"]"),
        category="Data Exfiltration",
        severity="MEDIUM",
        risk_tag="NET_EXFIL_UNRESTRICTED",
        description="AWS S3 access (data upload/exfiltration risk)",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="EXFIL_010",
        pattern=re.compile(r"paramiko\.(?:SSHClient|Transport)\s*\("),
        category="Data Exfiltration",
        severity="HIGH",
        risk_tag="SUSPICIOUS_NETWORK",
        description="SSH connection via Paramiko (remote access)",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="EXFIL_011",
        pattern=re.compile(r"requests\.(?:get|post|put|delete)\s*\([^)]*(?:data|json|files)\s*="),
        category="Data Exfiltration",
        severity="MEDIUM",
        risk_tag="NET_EXFIL_UNRESTRICTED",
        description="HTTP request with data payload (potential exfiltration)",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="EXFIL_012",
        pattern=re.compile(r"urllib\.request\.urlopen\s*\("),
        category="Data Exfiltration",
        severity="MEDIUM",
        risk_tag="SUSPICIOUS_NETWORK",
        description="Outbound network connection via urllib",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
]
