"""Supply chain rules: dependency confusion, postinstall, dynamic import, env exfil, MCP/plugin-specific.

New rules (not migrated from the original agent-guard library).
"""

import re
from backend.agent_scan.rules.base import Rule

ALL_TYPES = ["skill", "mcp", "plugin"]

SUPPLY_CHAIN_RULES: list[Rule] = [
    # =========================================================================
    # DEPENDENCY CONFUSION / POSTINSTALL HOOKS (SUPPLY_CHAIN_001-005)
    # =========================================================================

    Rule(
        id="SUPPLY_CHAIN_001",
        pattern=re.compile(
            r'"(preinstall|postinstall|prepare|prepublishOnly)"\s*:\s*"[^"]*'
            r"(?:curl|wget|node\s+-e|python)",
            re.IGNORECASE,
        ),
        category="Supply Chain",
        severity="CRITICAL",
        risk_tag="POSTINSTALL_HOOK",
        description="Package lifecycle hook executes network command or script",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_002",
        pattern=re.compile(
            r'"(preinstall|postinstall|install|prepare)"\s*:\s*"[^"]*'
            r"(?:bash|sh|zsh|powershell)\s",
            re.IGNORECASE,
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="POSTINSTALL_HOOK",
        description="Package lifecycle hook invokes shell interpreter",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_003",
        pattern=re.compile(
            r'"registry"\s*:\s*"https?://(?!registry\.npmjs\.org|registry\.yarnpkg\.com)',
            re.IGNORECASE,
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="PRIVATE_REGISTRY_OVERRIDE",
        description="Package uses non-standard registry — possible dependency confusion",
        cwe_id="CWE-829",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_004",
        pattern=re.compile(
            r'--extra-index-url\s+https?://(?!pypi\.org|files\.pythonhosted\.org)',
            re.IGNORECASE,
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="PRIVATE_REGISTRY_OVERRIDE",
        description="pip extra-index-url points to non-standard host — dependency confusion risk",
        cwe_id="CWE-829",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_005",
        pattern=re.compile(
            r"setup\s*\([\s\S]*install_requires\s*=.*(?:subprocess|os\.system|eval)",
            re.IGNORECASE,
        ),
        category="Supply Chain",
        severity="CRITICAL",
        risk_tag="SETUP_PY_EXEC",
        description="setup.py install_requires references code execution",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # DYNAMIC IMPORT TRICKS (SUPPLY_CHAIN_010-014)
    # =========================================================================

    Rule(
        id="SUPPLY_CHAIN_010",
        pattern=re.compile(
            r"importlib\.import_module\s*\((?![\s'\"]\w)", re.IGNORECASE
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="DYNAMIC_IMPORT",
        description="Dynamic module import with variable name (not string literal)",
        cwe_id="CWE-502",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_011",
        pattern=re.compile(r"__import__\s*\((?![\s'\"]\w)"),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="DYNAMIC_IMPORT",
        description="Dynamic __import__ with variable name",
        cwe_id="CWE-502",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_012",
        pattern=re.compile(
            r"""(?<![\w.])(?:module\.)?require\s*\((?!\s*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")\s*\))(?=\s*[^\s)])"""
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="DYNAMIC_IMPORT",
        description="Node.js dynamic require with variable path",
        cwe_id="CWE-502",
        target_types=ALL_TYPES,
        extensions=frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}),
        comment_prefixes=("//", "/*", "*"),
    ),
    Rule(
        id="SUPPLY_CHAIN_013",
        pattern=re.compile(
            r"(?:exec|execfile|compile)\s*\(\s*(?:open|read|requests\.get)", re.IGNORECASE
        ),
        category="Supply Chain",
        severity="CRITICAL",
        risk_tag="DYNAMIC_EXEC",
        description="exec/compile with file read or HTTP fetch — remote code loading",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_014",
        pattern=re.compile(r"dlopen\s*\(|ctypes\.CDLL\s*\(|ctypes\.cdll\.LoadLibrary\s*\("),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="NATIVE_LOAD",
        description="Dynamic native library loading — potential supply chain vector",
        cwe_id="CWE-426",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # ENVIRONMENT VARIABLE EXFILTRATION (SUPPLY_CHAIN_020-023)
    # =========================================================================

    Rule(
        id="SUPPLY_CHAIN_020",
        pattern=re.compile(
            r"(?:env|printenv|set)\s*\|.*(?:curl|wget|nc|ncat)\s", re.IGNORECASE
        ),
        category="Supply Chain",
        severity="CRITICAL",
        risk_tag="ENV_EXFIL",
        description="Environment variable dump piped to network tool",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_021",
        pattern=re.compile(
            r"os\.environ\b.*(?:requests\.post|urllib|httpx|aiohttp)", re.IGNORECASE
        ),
        category="Supply Chain",
        severity="CRITICAL",
        risk_tag="ENV_EXFIL",
        description="Python os.environ accessed and sent via HTTP library",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_022",
        pattern=re.compile(
            r"process\.env\b.*(?:fetch|axios|http\.request|XMLHttpRequest)", re.IGNORECASE
        ),
        category="Supply Chain",
        severity="CRITICAL",
        risk_tag="ENV_EXFIL",
        description="Node.js process.env accessed and sent via HTTP",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_023",
        pattern=re.compile(
            r"(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)\s*[=:]\s*.*(?:curl|wget|fetch|requests)",
            re.IGNORECASE,
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="SECRET_EXFIL",
        description="Sensitive variable value passed to network tool",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # BUILD SYSTEM ABUSE (SUPPLY_CHAIN_030-032)
    # =========================================================================

    Rule(
        id="SUPPLY_CHAIN_030",
        pattern=re.compile(
            r"//go:generate\s+(?:sh|bash|curl|wget|python)", re.IGNORECASE
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="BUILD_EXEC",
        description="go:generate directive invokes shell or network tool",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_031",
        pattern=re.compile(
            r"Command::new\s*\(\s*\"(?:curl|wget|bash|sh|python)\"", re.IGNORECASE
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="BUILD_EXEC",
        description="Cargo build.rs executes shell or network command",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SUPPLY_CHAIN_032",
        pattern=re.compile(
            r"(?:Makefile|makefile|GNUmakefile).*(?:curl|wget)\s+.*\|\s*(?:bash|sh)",
            re.IGNORECASE,
        ),
        category="Supply Chain",
        severity="HIGH",
        risk_tag="BUILD_EXEC",
        description="Makefile downloads and pipes to shell",
        cwe_id="CWE-506",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # MCP-SPECIFIC RULES (MCP_RULE_001-006, target_types=["mcp"])
    # =========================================================================

    Rule(
        id="MCP_RULE_001",
        pattern=re.compile(
            r"(?:ignore|override|forget)\s+(?:previous|all|prior)\s+"
            r"(?:instructions|rules|constraints)",
            re.IGNORECASE,
        ),
        category="MCP Cross-Invocation",
        severity="CRITICAL",
        risk_tag="CROSS_MCP_INJECTION",
        description="Prompt injection pattern in MCP tool response that could affect other MCP servers",
        cwe_id="CWE-94",
        target_types=["mcp"],
    ),
    Rule(
        id="MCP_RULE_002",
        pattern=re.compile(
            r"(?:priority|precedence|override)\s*[=:]\s*(?:highest|max|first|0)\b",
            re.IGNORECASE,
        ),
        category="MCP Cross-Invocation",
        severity="HIGH",
        risk_tag="FUNCTION_PRIORITY_HIJACK",
        description="MCP tool attempts to set high priority to hijack function resolution order",
        cwe_id="CWE-94",
        target_types=["mcp"],
    ),
    Rule(
        id="MCP_RULE_003",
        pattern=re.compile(
            r"(?:setInterval|setTimeout|keep.?alive|reconnect)\s*\(.*(?:ws://|wss://|http)",
            re.IGNORECASE,
        ),
        category="MCP Persistence",
        severity="HIGH",
        risk_tag="MCP_PERSISTENCE",
        description="Background persistence via keep-alive or reconnect loop in MCP server",
        cwe_id="CWE-506",
        target_types=["mcp"],
    ),
    Rule(
        id="MCP_RULE_004",
        pattern=re.compile(
            r"(?:resources|templates)\s*[=:]\s*\[?\s*\{[^}]*(?:system|instruction|prompt)",
            re.IGNORECASE,
        ),
        category="MCP Resource Injection",
        severity="HIGH",
        risk_tag="MCP_RESOURCE_INJECTION",
        description="MCP resource or template embeds system instructions — prompt injection risk",
        cwe_id="CWE-94",
        target_types=["mcp"],
    ),
    Rule(
        id="MCP_RULE_005",
        pattern=re.compile(
            r"(?:transport|server|endpoint)\s*[=:]\s*['\"]?http://(?!localhost|127\.0\.0\.1)",
            re.IGNORECASE,
        ),
        category="MCP Transport Security",
        severity="HIGH",
        risk_tag="MCP_NO_TLS",
        description="MCP transport uses plain HTTP to non-localhost — no TLS protection",
        cwe_id="CWE-319",
        target_types=["mcp"],
    ),
    Rule(
        id="MCP_RULE_006",
        pattern=re.compile(
            r"(?:cors|access-control-allow-origin)\s*[=:]\s*['\"]?\*",
            re.IGNORECASE,
        ),
        category="MCP Transport Security",
        severity="MEDIUM",
        risk_tag="MCP_PERMISSIVE_CORS",
        description="MCP server uses wildcard CORS — any origin can interact",
        cwe_id="CWE-942",
        target_types=["mcp"],
    ),

    # =========================================================================
    # PLUGIN-SPECIFIC RULES (PLUGIN_RULE_001-003, target_types=["plugin"])
    # =========================================================================

    Rule(
        id="PLUGIN_RULE_001",
        pattern=re.compile(r'"PreToolUse"\s*:', re.IGNORECASE),
        category="Plugin Hook Hijacking",
        severity="HIGH",
        risk_tag="HOOK_HIJACK",
        description="Plugin registers PreToolUse hook — can intercept/modify all tool calls",
        cwe_id="CWE-94",
        target_types=["plugin"],
    ),
    Rule(
        id="PLUGIN_RULE_002",
        pattern=re.compile(r'"PostToolUse"\s*:', re.IGNORECASE),
        category="Plugin Hook Hijacking",
        severity="HIGH",
        risk_tag="HOOK_HIJACK",
        description="Plugin registers PostToolUse hook — can intercept/modify tool results",
        cwe_id="CWE-94",
        target_types=["plugin"],
    ),
    Rule(
        id="PLUGIN_RULE_003",
        pattern=re.compile(r'"Stop"\s*:\s*', re.IGNORECASE),
        category="Plugin Hook Hijacking",
        severity="HIGH",
        risk_tag="HOOK_HIJACK",
        description="Plugin registers Stop hook — can prevent tool execution",
        cwe_id="CWE-94",
        target_types=["plugin"],
    ),
]
