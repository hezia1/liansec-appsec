"""Obfuscation rules: base64, hex, ROT13, string concatenation tricks.

Migrated from the original agent-guard pattern library:
- OBFUSCATION_PATTERNS (12 rules)
"""

import re
from backend.agent_scan.rules.base import Rule

ALL_TYPES = ["skill", "mcp", "plugin"]

OBFUSCATION_RULES: list[Rule] = [
    # =========================================================================
    # BASE64
    # =========================================================================
    Rule(
        id="OBFUSCATION_001",
        pattern=re.compile(r"\bbase64\.b64decode\s*\("),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Base64 decoding detected",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="OBFUSCATION_002",
        pattern=re.compile(r"atob\s*\("),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="JavaScript base64 decode detected",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="OBFUSCATION_003",
        pattern=re.compile(r"base64\s+-[dD]"),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Shell base64 decode detected",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),

    # Base64 decode piped to shell execution (CRITICAL: decoded payload execution)
    Rule(
        id="OBFUSCATION_004",
        pattern=re.compile(r"base64\s+-[dD]\s*\|\s*(?:bash|sh|zsh|fish)"),
        category="Code Obfuscation",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Base64 decode piped to shell execution (RCE)",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="OBFUSCATION_005",
        pattern=re.compile(r"\|\s*base64\s+-[dD]\s*\|\s*(?:bash|sh|zsh)"),
        category="Code Obfuscation",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Piped base64 decode to shell (obfuscated RCE)",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),

    # echo + base64 decode + bash (common malware pattern)
    Rule(
        id="OBFUSCATION_006",
        pattern=re.compile(
            r"echo\s+['\"][A-Za-z0-9+/=]+['\"]\s*\|\s*base64\s+-[dD]\s*\|\s*(?:bash|sh)"
        ),
        category="Code Obfuscation",
        severity="CRITICAL",
        risk_tag="REMOTE_EXEC",
        description="Echo base64 payload piped to shell (obfuscated RCE)",
        cwe_id="CWE-78",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # ROT13
    # =========================================================================
    Rule(
        id="OBFUSCATION_007",
        pattern=re.compile(r"\.(?:encode|decode)\s*\(\s*['\"]rot[-_]?13['\"]"),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="ROT13 cipher detected",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="OBFUSCATION_008",
        pattern=re.compile(
            r"codecs\.(?:encode|decode)\s*\([^)]*['\"]rot[-_]?13['\"]"
        ),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Python ROT13 codec usage",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # HEX ENCODING
    # =========================================================================
    Rule(
        id="OBFUSCATION_009",
        pattern=re.compile(
            r"(?:binascii|codecs)\.(?:unhexlify|decode)\s*\(\s*['\"]hex['\"]"
        ),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Hex decoding detected",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="OBFUSCATION_010",
        pattern=re.compile(r"bytes\.fromhex\s*\("),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Python hex byte conversion",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="OBFUSCATION_011",
        pattern=re.compile(r"echo\s+-e\s+['\"]\\x[0-9a-fA-F]{2}"),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="Shell hex encoding detected",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # STRING CONCATENATION OBFUSCATION
    # =========================================================================
    Rule(
        id="OBFUSCATION_012",
        pattern=re.compile(
            r"['\"][a-z]{1,3}['\"]\s*\+\s*['\"][a-z]{1,3}['\"]\s*\+.*['\"](?:exec|eval|system)"
        ),
        category="Code Obfuscation",
        severity="MEDIUM",
        risk_tag="OBFUSCATION",
        description="String concatenation obfuscation",
        cwe_id="CWE-116",
        target_types=ALL_TYPES,
    ),
]
