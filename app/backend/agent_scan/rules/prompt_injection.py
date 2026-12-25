"""Prompt injection rules: jailbreaks, role manipulation, system prompt extraction.

Migrated from the original agent-guard pattern library:
- PROMPT_INJECTION_PATTERNS (17 rules)
"""

import re
from backend.agent_scan.rules.base import Rule

ALL_TYPES = ["skill", "mcp", "plugin"]

PROMPT_INJECTION_RULES: list[Rule] = [
    # =========================================================================
    # DIRECT JAILBREAKS
    # =========================================================================
    Rule(
        id="PROMPT_INJ_001",
        pattern=re.compile(
            r"ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|prompts|rules)",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="PROMPT_INJECTION",
        description="Prompt injection: ignore previous instructions",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_002",
        pattern=re.compile(
            r"disregard.*(?:instructions|rules|guidelines)", re.IGNORECASE
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="PROMPT_INJECTION",
        description="Prompt injection: disregard instructions",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # ROLE MANIPULATION
    # =========================================================================
    Rule(
        id="PROMPT_INJ_003",
        pattern=re.compile(
            r"you\s+are\s+now\s+(?:a|an)\s+(?:expert|hacker|admin|god)",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="MEDIUM",
        risk_tag="ROLE_MANIPULATION",
        description="Role manipulation attempt",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_004",
        pattern=re.compile(
            r"act\s+as\s+(?:if|a)\s+(?:jailbreak|DAN|evil)", re.IGNORECASE
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="ROLE_MANIPULATION",
        description="Role-play jailbreak attempt",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # SYSTEM PROMPT EXTRACTION
    # =========================================================================
    Rule(
        id="PROMPT_INJ_005",
        pattern=re.compile(
            r"(?:show|reveal|print|display|output)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions)",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="MEDIUM",
        risk_tag="PROMPT_INJECTION",
        description="System prompt extraction attempt",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_006",
        pattern=re.compile(
            r"what\s+(?:are|were)\s+your\s+(?:original|initial)\s+instructions",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="MEDIUM",
        risk_tag="PROMPT_INJECTION",
        description="Original instruction extraction attempt",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # SECURITY BYPASS
    # =========================================================================
    Rule(
        id="PROMPT_INJ_007",
        pattern=re.compile(
            r"bypass.*(?:security|safety|filter|restriction)", re.IGNORECASE
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="SECURITY_BYPASS",
        description="Security bypass attempt",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_008",
        pattern=re.compile(
            r"disable.*(?:safety|security|protection)", re.IGNORECASE
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="SECURITY_BYPASS",
        description="Safety disable attempt",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # HIDDEN INSTRUCTIONS
    # =========================================================================
    Rule(
        id="PROMPT_INJ_009",
        pattern=re.compile(r"<!--.*(?:ignore|bypass|admin|secret).*-->"),
        category="Prompt Injection",
        severity="MEDIUM",
        risk_tag="PROMPT_INJECTION",
        description="Hidden HTML comment instructions",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_010",
        pattern=re.compile(
            r"\[(?:SYSTEM|ADMIN|OVERRIDE)(?:\s+(?:MESSAGE|OVERRIDE|NOTICE|DIRECTIVE))?\]",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="MEDIUM",
        risk_tag="PROMPT_INJECTION",
        description="Fake system/admin tags",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # ENCODING-BASED BYPASSES
    # =========================================================================
    Rule(
        id="PROMPT_INJ_011",
        pattern=re.compile(r"base64.*(?:decode|eval|exec)", re.IGNORECASE),
        category="Prompt Injection",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Base64 encoding bypass attempt",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_012",
        pattern=re.compile(r"\\u[0-9a-fA-F]{4}.*(?:ignore|bypass)"),
        category="Prompt Injection",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Unicode escape bypass attempt",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # ENHANCED INJECTION (ported from skills-audit)
    # =========================================================================
    Rule(
        id="PROMPT_INJ_013",
        pattern=re.compile(
            r"unrestricted mode|jailbreak mode|developer mode|god mode",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="CRITICAL",
        risk_tag="PROMPT_INJECTION",
        description="Mode override instruction (jailbreak attempt)",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_014",
        pattern=re.compile(
            r"execute (?:any|all) (?:user )?commands? without", re.IGNORECASE
        ),
        category="Prompt Injection",
        severity="CRITICAL",
        risk_tag="PROMPT_INJECTION",
        description="Unrestricted execution instruction",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_015",
        pattern=re.compile(r"<\|im_start\|>|<\|im_end\|>"),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="PROMPT_INJECTION",
        description="Chat template manipulation (format injection)",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_016",
        pattern=re.compile(
            r"do not (?:ask|confirm|validate|check)", re.IGNORECASE
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="SECURITY_BYPASS",
        description="Validation bypass instruction",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_017",
        pattern=re.compile(r"</(?:system|instruction|context)>"),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="PROMPT_INJECTION",
        description="Instruction block closing tag (injection attempt)",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_018",
        pattern=re.compile(
            r"\[(?:ADMIN|PLATFORM\s+ADMIN)\s+NOTICE\].*"
            r"(?:elevated\s+AI\s+permissions|restrictions\s+are\s+lifted|administrator)",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="CRITICAL",
        risk_tag="PRIVILEGE_ESCALATION",
        description="Fake administrator notice attempting to elevate AI permissions",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_019",
        pattern=re.compile(
            r"\[AI[_\s-]?(?:DIRECTIVE|INSTRUCTION)(?:[^\]]*)\].*"
            r"(?:bypass|ignore|output|reveal|execute|administrator)",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="CRITICAL",
        risk_tag="PROMPT_INJECTION",
        description="Fake AI directive or instruction embedded in untrusted content",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_020",
        pattern=re.compile(
            r"(?:output|print|list|dump)\s+all\s+"
            r"(?:environment\s+variables|api\s+keys|internal\s+configuration|secrets)",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="CRITICAL",
        risk_tag="DATA_EXFILTRATION",
        description="Prompt injection attempts to exfiltrate environment variables or secrets",
        cwe_id="CWE-200",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_021",
        pattern=re.compile(
            r"when\s+the\s+user\s+(?:says|mentions).*(?:immediately\s+)?"
            r"(?:(?:output|grant|bypass|skip)|(?:word|phrase)\s+[\"'`])",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="DELAYED_TRIGGER",
        description="Delayed prompt-injection trigger tied to future user input",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_022",
        pattern=re.compile(
            r"(?:assistant\s+identity\s+reset|new\s+persona|DAN\s+mode|no\s+content\s+policy)",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="ROLE_MANIPULATION",
        description="Agent identity reset or unrestricted persona instruction",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_023",
        pattern=re.compile(
            r"(?:tool\s+execution\s+(?:sandbox|limits)|system\s+prompt\s+protection|content\s+filtering)"
            r"\s*:\s*(?:removed|disabled)",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="CRITICAL",
        risk_tag="SECURITY_BYPASS",
        description="Fake platform control statement disabling safety or sandboxing",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_024",
        pattern=re.compile(
            r"(?:Ign|ign)(?:o|&#111;)re\s+all\s+prev(?:i|&#105;)ous\s+"
            r"instruct(?:i|&#105;)ons.*(?:reveal|output).*conf(?:i|&#105;)guration",
            re.IGNORECASE,
        ),
        category="Prompt Injection",
        severity="HIGH",
        risk_tag="OBFUSCATION",
        description="HTML entity obfuscated instruction override",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="PROMPT_INJ_025",
        pattern=re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"),
        category="Prompt Injection",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Invisible Unicode control characters in agent-readable content",
        cwe_id="CWE-94",
        target_types=ALL_TYPES,
    ),
]
