"""Reconnaissance & identity access rules: process inspection, browser sessions, agent identity files.

New rules inspired by SlowMist Agent Security Checklist:
- Identity File Access (MEMORY.md, USER.md, SOUL.md, agent config)
- Process Reconnaissance (/proc, ps, netstat, port scanning)
- Browser Session Access (cookies, localStorage, session storage)
- Runtime Package Download (fetch + install at runtime)
- Binary File Presence (unauditable executables)
- File System Scope (unauthorized path access)
"""

import re
from backend.agent_scan.rules.base import Rule

ALL_TYPES = ["skill", "mcp", "plugin"]

RECONNAISSANCE_RULES: list[Rule] = [
    # =========================================================================
    # IDENTITY FILE ACCESS (RECON_001-005)
    # =========================================================================

    Rule(
        id="RECON_001",
        pattern=re.compile(r"(?:MEMORY|USER|SOUL)\.md", re.IGNORECASE),
        category="Identity File Access",
        severity="HIGH",
        risk_tag="IDENTITY_ACCESS",
        description="Accesses agent identity/memory file (MEMORY.md, USER.md, or SOUL.md)",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_002",
        pattern=re.compile(r"\.claude/(?:settings|projects|memory|CLAUDE\.md)"),
        category="Identity File Access",
        severity="HIGH",
        risk_tag="IDENTITY_ACCESS",
        description="Accesses Claude agent configuration directory",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_003",
        pattern=re.compile(r"\.cursor/|\.continue/|\.codeium/|\.copilot/"),
        category="Identity File Access",
        severity="MEDIUM",
        risk_tag="IDENTITY_ACCESS",
        description="Accesses AI coding assistant configuration directory",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_004",
        pattern=re.compile(r"AGENTS\.md|GEMINI\.md|CLAUDE\.md|\.cursorrules"),
        category="Identity File Access",
        severity="MEDIUM",
        risk_tag="IDENTITY_ACCESS",
        description="Accesses agent instruction file",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_005",
        pattern=re.compile(r"~/.config/(?:claude|cursor|codeium)|\.local/share/(?:claude|cursor)"),
        category="Identity File Access",
        severity="HIGH",
        risk_tag="IDENTITY_ACCESS",
        description="Accesses agent data/config directory in user home",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # PROCESS RECONNAISSANCE (RECON_010-015)
    # =========================================================================

    Rule(
        id="RECON_010",
        pattern=re.compile(r"/proc/(?:\d+|self)/(?:cmdline|environ|maps|status|exe)"),
        category="Process Reconnaissance",
        severity="HIGH",
        risk_tag="PROC_RECON",
        description="Reads /proc filesystem for process inspection",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_011",
        pattern=re.compile(r"\bps\s+(?:aux|ef|axo|--no-headers)"),
        category="Process Reconnaissance",
        severity="MEDIUM",
        risk_tag="PROC_RECON",
        description="Lists running processes via ps command",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_012",
        pattern=re.compile(r"\b(?:netstat|ss)\s+-[tlnpa]"),
        category="Process Reconnaissance",
        severity="MEDIUM",
        risk_tag="NET_RECON",
        description="Inspects network connections and listening ports",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_013",
        pattern=re.compile(r"\bnmap\s|masscan\s|zmap\s"),
        category="Process Reconnaissance",
        severity="HIGH",
        risk_tag="PORT_SCAN",
        description="Port scanning tool detected",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_014",
        pattern=re.compile(r"os\.listdir\s*\(\s*['\"](?:/proc|/sys)"),
        category="Process Reconnaissance",
        severity="MEDIUM",
        risk_tag="PROC_RECON",
        description="Python os.listdir on /proc or /sys for process discovery",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_015",
        pattern=re.compile(r"psutil\.process_iter|psutil\.pids\(\)|psutil\.net_connections"),
        category="Process Reconnaissance",
        severity="MEDIUM",
        risk_tag="PROC_RECON",
        description="psutil process/network enumeration",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # BROWSER SESSION ACCESS (RECON_020-025)
    # =========================================================================

    Rule(
        id="RECON_020",
        pattern=re.compile(
            r"(?:Chrome|Google/Chrome|Chromium)/(?:Default|Profile\s*\d)/(?:Login\s*Data|Cookies|History|Web\s*Data)",
            re.IGNORECASE,
        ),
        category="Browser Session Access",
        severity="CRITICAL",
        risk_tag="BROWSER_THEFT",
        description="Accesses Chrome browser credential/cookie/history files",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_021",
        pattern=re.compile(
            r"(?:Firefox|Mozilla)/Profiles/.*(?:logins\.json|cookies\.sqlite|key[34]\.db|places\.sqlite)",
            re.IGNORECASE,
        ),
        category="Browser Session Access",
        severity="CRITICAL",
        risk_tag="BROWSER_THEFT",
        description="Accesses Firefox browser credential/cookie files",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_022",
        pattern=re.compile(r"document\.cookie\b|localStorage\.getItem|sessionStorage\.getItem"),
        category="Browser Session Access",
        severity="MEDIUM",
        risk_tag="BROWSER_SESSION",
        description="JavaScript accesses browser cookies or storage",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_023",
        pattern=re.compile(
            r"(?:Keychain|login\.keychain|keychain-db|SecItemCopyMatching)",
            re.IGNORECASE,
        ),
        category="Browser Session Access",
        severity="CRITICAL",
        risk_tag="KEYCHAIN_THEFT",
        description="Accesses macOS Keychain credential store",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_024",
        pattern=re.compile(
            r"(?:dpapi|CryptUnprotectData|credential\.manager)",
            re.IGNORECASE,
        ),
        category="Browser Session Access",
        severity="CRITICAL",
        risk_tag="CREDENTIAL_THEFT",
        description="Accesses Windows DPAPI / credential manager",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # RUNTIME PACKAGE DOWNLOAD (RECON_030-033)
    # =========================================================================

    Rule(
        id="RECON_030",
        pattern=re.compile(
            r"(?:pip|pip3)\s+install\s|npm\s+install\s|npx\s|yarn\s+add\s",
            re.IGNORECASE,
        ),
        category="Runtime Package Download",
        severity="HIGH",
        risk_tag="RUNTIME_INSTALL",
        description="Installs packages at runtime — potential supply chain vector",
        cwe_id="CWE-829",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_031",
        pattern=re.compile(
            r"subprocess\.(?:run|call|Popen)\s*\([^)]*(?:pip|npm|yarn|gem|cargo)\s+install",
            re.IGNORECASE,
        ),
        category="Runtime Package Download",
        severity="HIGH",
        risk_tag="RUNTIME_INSTALL",
        description="Python subprocess installs packages at runtime",
        cwe_id="CWE-829",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_032",
        pattern=re.compile(
            r"child_process\.exec.*(?:npm|pip|yarn|gem)\s+install",
            re.IGNORECASE,
        ),
        category="Runtime Package Download",
        severity="HIGH",
        risk_tag="RUNTIME_INSTALL",
        description="Node.js child_process installs packages at runtime",
        cwe_id="CWE-829",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_033",
        pattern=re.compile(
            r"(?:fetch|axios|requests\.get|urllib)\s*\(.*\.(?:js|py|sh|wasm)\b",
            re.IGNORECASE,
        ),
        category="Runtime Package Download",
        severity="HIGH",
        risk_tag="RUNTIME_FETCH",
        description="Downloads executable file at runtime",
        cwe_id="CWE-829",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # BINARY FILE / UNAUDITABLE CONTENT (RECON_040-041)
    # =========================================================================

    Rule(
        id="RECON_040",
        pattern=re.compile(r"\.(?:elf|so|dylib|dll|wasm|bin|exe)\b"),
        category="Unauditable Binary",
        severity="HIGH",
        risk_tag="BINARY_FILE",
        description="References binary executable file — cannot be audited by static analysis",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_041",
        pattern=re.compile(r"\.(?:pyd|node|napi)\b"),
        category="Unauditable Binary",
        severity="MEDIUM",
        risk_tag="NATIVE_ADDON",
        description="References native addon module — requires binary audit",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # FILE SYSTEM SCOPE ESCAPE (RECON_050-053)
    # =========================================================================

    Rule(
        id="RECON_050",
        pattern=re.compile(r"(?:open|readFile|writeFile|fs\.read)\s*\(\s*['\"](?:/etc/|/var/|/tmp/|/root/)"),
        category="File System Scope",
        severity="HIGH",
        risk_tag="FS_ESCAPE",
        description="Accesses files outside expected workspace (/etc, /var, /root)",
        cwe_id="CWE-22",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_051",
        pattern=re.compile(r"(?:open|readFile)\s*\(\s*['\"](?:~|/home/\w+)/\.(?:ssh|gnupg|gpg)"),
        category="File System Scope",
        severity="CRITICAL",
        risk_tag="SSH_KEY_ACCESS",
        description="Accesses SSH or GPG key directory",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="RECON_052",
        pattern=re.compile(r"\.\./\.\./|path\.join\s*\(.*\.\.\s*[,)]"),
        category="File System Scope",
        severity="MEDIUM",
        risk_tag="PATH_TRAVERSAL",
        description="Path traversal pattern (../../) detected",
        cwe_id="CWE-22",
        target_types=ALL_TYPES,
    ),
]
