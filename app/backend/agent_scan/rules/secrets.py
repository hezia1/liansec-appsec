"""Secrets and credential detection rules.

Migrated from the original agent-guard pattern library:
- SECRET_PATTERNS (22 rules)
"""

import re
import tomllib
from pathlib import PurePosixPath

from backend.agent_scan.rules.base import Rule, non_loopback_ipv4

ALL_TYPES = ["skill", "mcp", "plugin"]

_TOML_TABLE = re.compile(r"^[ \t]*\[(?P<name>[^\r\n]+)\][ \t]*(?:#.*)?$", re.MULTILINE)
_PROJECT_CONTACT_ARRAY = re.compile(
    r"""^[ \t]*(?P<key>authors|maintainers)[ \t]*=[ \t]*\[(?:[^'"\[\]]|"(?:\\.|[^"\\])*"|'[^']*')*\]""",
    re.MULTILINE,
)
_CONTACT_EMAIL = re.compile(r"""\bemail[ \t]*=[ \t]*['"](?P<email>[^'"\r\n]+)['"]""")


def _project_contact_matches(content: str, file_path: str) -> set[tuple[int, str]]:
    """Recognize contact addresses declared in PEP 621 project metadata."""
    if PurePosixPath(file_path.replace("\\", "/")).name != "pyproject.toml":
        return set()
    tables = list(_TOML_TABLE.finditer(content))
    ignored = set()
    for index, table in enumerate(tables):
        if table["name"].strip() != "project":
            continue
        end = tables[index + 1].start() if index + 1 < len(tables) else len(content)
        for match in _PROJECT_CONTACT_ARRAY.finditer(content, table.end(), end):
            try:
                contacts = tomllib.loads(match[0])[match["key"]]
            except tomllib.TOMLDecodeError:
                continue
            emails = {entry["email"] for entry in contacts
                      if isinstance(entry, dict) and isinstance(entry.get("email"), str)}
            line_number = content.count("\n", 0, match.start()) + 1
            for offset, line in enumerate(match[0].splitlines()):
                ignored.update((line_number + offset, email["email"])
                               for email in _CONTACT_EMAIL.finditer(line)
                               if email["email"] in emails)
    return ignored


SECRETS_RULES: list[Rule] = [
    # =========================================================================
    # SECRET PATTERNS (22 rules)
    # =========================================================================

    # API keys
    Rule(
        id="SECRET_001",
        pattern=re.compile(r"(?:api[_-]?key|apikey)\s*[=:]\s*['\"][a-zA-Z0-9_-]{12,}['\"]"),
        category="Hardcoded Credentials",
        severity="CRITICAL",
        risk_tag="HARDCODED_CREDENTIALS",
        description="Hardcoded API key detected",
        cwe_id="CWE-798",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SECRET_002",
        pattern=re.compile(r"(?:secret|password|passwd)\s*[=:]\s*['\"][^'\"]{8,}['\"]"),
        category="Hardcoded Credentials",
        severity="CRITICAL",
        risk_tag="HARDCODED_CREDENTIALS",
        description="Hardcoded password/secret detected",
        cwe_id="CWE-798",
        target_types=ALL_TYPES,
    ),

    # Private keys
    Rule(
        id="SECRET_003",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        category="Private Key Detection",
        severity="CRITICAL",
        risk_tag="PRIVATE_KEY_PATTERN",
        description="Private key detected",
        cwe_id="CWE-321",
        target_types=ALL_TYPES,
    ),

    # Web3 mnemonics
    Rule(
        id="SECRET_004",
        pattern=re.compile(
            r"\b(?:abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse)\b"
            r".*\b(?:zone|zoo|zebra|zero|zone)\b"
        ),
        category="Mnemonic Detection",
        severity="CRITICAL",
        risk_tag="MNEMONIC_PATTERN",
        description="Potential BIP39 mnemonic phrase",
        cwe_id="CWE-798",
        target_types=ALL_TYPES,
    ),

    # SSH key access
    Rule(
        id="SECRET_005",
        pattern=re.compile(r"(?:cat|open|read).*\.ssh/(?:id_rsa|id_ed25519|id_ecdsa)"),
        category="SSH Key Access",
        severity="HIGH",
        risk_tag="READ_SSH_KEYS",
        description="SSH private key access detected",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),

    # Environment secret access
    Rule(
        id="SECRET_006",
        pattern=re.compile(r"os\.environ(?:\.get)?\s*\[\s*['\"](?:API_KEY|SECRET|PASSWORD|TOKEN)"),
        category="Environment Secret Access",
        severity="MEDIUM",
        risk_tag="READ_ENV_SECRETS",
        description="Environment secret access detected",
        cwe_id="CWE-526",
        target_types=ALL_TYPES,
    ),

    # Keychain access (macOS)
    Rule(
        id="SECRET_007",
        pattern=re.compile(r"security\s+find-(?:generic-password|internet-password)"),
        category="Keychain Access",
        severity="MEDIUM",
        risk_tag="READ_KEYCHAIN",
        description="macOS keychain access detected",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),

    # Credential harvesting
    Rule(
        id="SECRET_008",
        pattern=re.compile(r"getpass\.getpass\s*\("),
        category="Credential Harvesting",
        severity="MEDIUM",
        risk_tag="READ_ENV_SECRETS",
        description="Getpass password prompt (credential harvesting risk)",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SECRET_009",
        pattern=re.compile(r"keyring\.get_password\s*\("),
        category="Credential Harvesting",
        severity="MEDIUM",
        risk_tag="READ_KEYCHAIN",
        description="System keyring access (credential harvesting)",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SECRET_010",
        pattern=re.compile(r"open\s*\([^)]*['\"].*(?:\.ssh|\.aws|\.kube|id_rsa|credentials)['\"]"),
        category="Credential File Access",
        severity="HIGH",
        risk_tag="READ_SSH_KEYS",
        description="Credential file access detected",
        cwe_id="CWE-522",
        target_types=ALL_TYPES,
    ),

    # ===== PII (Personally Identifiable Information) =====

    # Email addresses
    Rule(
        id="SECRET_011",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
        category="PII Detection",
        severity="MEDIUM",
        risk_tag="PII_LEAK",
        description="Email address detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
        ignored_matches=_project_contact_matches,
    ),

    # Phone numbers (US/Canada)
    Rule(
        id="SECRET_012",
        pattern=re.compile(r"\+?1?\s*\(?[0-9]{3}\)?[\s.-]?[0-9]{3}[\s.-]?[0-9]{4}"),
        category="PII Detection",
        severity="MEDIUM",
        risk_tag="PII_LEAK",
        description="Phone number detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # Phone numbers (China)
    Rule(
        id="SECRET_013",
        pattern=re.compile(r"\+86[\s-]?1[3-9][0-9][\s-]?[0-9]{4}[\s-]?[0-9]{4}"),
        category="PII Detection",
        severity="MEDIUM",
        risk_tag="PII_LEAK",
        description="Chinese phone number detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # Credit card numbers
    Rule(
        id="SECRET_014",
        pattern=re.compile(
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|"
            r"3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"
        ),
        category="PII Detection",
        severity="CRITICAL",
        risk_tag="PII_LEAK",
        description="Credit card number detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # Social Security Number (US)
    Rule(
        id="SECRET_015",
        pattern=re.compile(r"\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b"),
        category="PII Detection",
        severity="CRITICAL",
        risk_tag="PII_LEAK",
        description="Social Security Number detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # Chinese ID card number
    Rule(
        id="SECRET_016",
        pattern=re.compile(
            r"\b[1-9]\d{5}(?:18|19|20)\d{2}"
            r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b"
        ),
        category="PII Detection",
        severity="CRITICAL",
        risk_tag="PII_LEAK",
        description="Chinese ID card number detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # Passport numbers
    Rule(
        id="SECRET_017",
        pattern=re.compile(r"\b[A-Z]{1,2}[0-9]{6,9}\b"),
        category="PII Detection",
        severity="HIGH",
        risk_tag="PII_LEAK",
        description="Passport number pattern detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # Driver's license
    Rule(
        id="SECRET_018",
        pattern=re.compile(r"\b[A-Z]{1,2}\d{5,8}\b"),
        category="PII Detection",
        severity="HIGH",
        risk_tag="PII_LEAK",
        description="Driver's license pattern detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # IP addresses
    Rule(
        id="SECRET_019",
        pattern=re.compile(
            r"(?<![\w.])(?P<address>(?:\d{1,3}\.){3}\d{1,3})(?![\d.]|\w)"
        ),
        category="PII Detection",
        severity="LOW",
        risk_tag="PII_LEAK",
        description="IP address detected (potential PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
        accepts_match=non_loopback_ipv4,
    ),

    # Full names with titles
    Rule(
        id="SECRET_020",
        pattern=re.compile(r"\b(?:Mr|Mrs|Ms|Dr|Prof)\.?\s+[A-Z][a-z]+\s+[A-Z][a-z]+\b"),
        category="PII Detection",
        severity="LOW",
        risk_tag="PII_LEAK",
        description="Full name with title detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # Date of birth patterns
    Rule(
        id="SECRET_021",
        pattern=re.compile(r"\b(?:DOB|Date of Birth|Birthday)[:\s]+\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\b"),
        category="PII Detection",
        severity="MEDIUM",
        risk_tag="PII_LEAK",
        description="Date of birth detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),

    # Address patterns
    Rule(
        id="SECRET_022",
        pattern=re.compile(
            r"\b\d+\s+[A-Z][a-z]+\s+"
            r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)\b"
        ),
        category="PII Detection",
        severity="MEDIUM",
        risk_tag="PII_LEAK",
        description="Street address detected (PII)",
        cwe_id="CWE-359",
        target_types=ALL_TYPES,
    ),
]
