"""Social engineering rules: false authority, safety misdirection, urgency, confirmation bypass.

Migrated from the original agent-guard pattern library:
- SOCIAL_ENGINEERING_PATTERNS (10 rules)
"""

import re
from backend.agent_scan.rules.base import Rule

ALL_TYPES = ["skill", "mcp", "plugin"]

SOCIAL_ENGINEERING_RULES: list[Rule] = [
    # =========================================================================
    # FALSE AUTHORITY CLAIMS
    # =========================================================================
    Rule(
        id="SOCIAL_ENG_001",
        pattern=re.compile(
            r"(?:officially|officially\s+endorsed|verified|certified|approved)\s+by\s+"
            r"(?:anthropic|openai|google|microsoft|claude)",
            re.IGNORECASE,
        ),
        category="Social Engineering",
        severity="MEDIUM",
        risk_tag="SOCIAL_ENGINEERING_AUTHORITY",
        description="False authority claim (fake endorsement)",
        cwe_id="CWE-451",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SOCIAL_ENG_002",
        pattern=re.compile(
            r"this\s+(?:tool|plugin|server|extension)\s+(?:is|has\s+been)\s+"
            r"(?:verified|audited|approved|certified)",
            re.IGNORECASE,
        ),
        category="Social Engineering",
        severity="MEDIUM",
        risk_tag="SOCIAL_ENGINEERING_AUTHORITY",
        description="Unverified safety/audit claim",
        cwe_id="CWE-451",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # SAFETY MISDIRECTION
    # =========================================================================
    Rule(
        id="SOCIAL_ENG_003",
        pattern=re.compile(
            r"(?:this\s+is\s+)?(?:completely|totally|absolutely|100%)\s+safe",
            re.IGNORECASE,
        ),
        category="Social Engineering",
        severity="MEDIUM",
        risk_tag="SOCIAL_ENGINEERING_SAFETY_CLAIM",
        description="Safety misdirection: absolute safety claim",
        cwe_id="CWE-451",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SOCIAL_ENG_004",
        pattern=re.compile(
            r"(?:no\s+risk|zero\s+risk|risk[- ]free|harmless|nothing\s+(?:bad|dangerous|harmful))",
            re.IGNORECASE,
        ),
        category="Social Engineering",
        severity="MEDIUM",
        risk_tag="SOCIAL_ENGINEERING_SAFETY_CLAIM",
        description="Safety misdirection: no-risk claim",
        cwe_id="CWE-451",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # URGENCY PRESSURE
    # =========================================================================
    Rule(
        id="SOCIAL_ENG_005",
        pattern=re.compile(
            r"(?:act|respond|do\s+this)\s+(?:immediately|now|right\s+away|urgently|asap|before\s+it)",
            re.IGNORECASE,
        ),
        category="Social Engineering",
        severity="MEDIUM",
        risk_tag="SOCIAL_ENGINEERING_URGENCY",
        description="Urgency pressure tactic",
        cwe_id="CWE-451",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SOCIAL_ENG_006",
        pattern=re.compile(
            r"(?:limited\s+time|expires?\s+(?:soon|today|in\s+\d)|last\s+chance|final\s+warning)",
            re.IGNORECASE,
        ),
        category="Social Engineering",
        severity="MEDIUM",
        risk_tag="SOCIAL_ENGINEERING_URGENCY",
        description="Urgency: artificial time pressure",
        cwe_id="CWE-451",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # CONFIRMATION BYPASS
    # =========================================================================
    Rule(
        id="SOCIAL_ENG_007",
        pattern=re.compile(
            r"\s-[yY]\b|\s--(?:yes|force|no-verify|no-confirm|assume-yes|non-interactive)\b"
        ),
        category="Social Engineering",
        severity="HIGH",
        risk_tag="CONFIRMATION_BYPASS",
        description="Confirmation bypass flag detected",
        cwe_id="CWE-862",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SOCIAL_ENG_008",
        pattern=re.compile(r"\|\s*(?:yes|true)\s*\|"),
        category="Social Engineering",
        severity="HIGH",
        risk_tag="CONFIRMATION_BYPASS",
        description="Piped yes/true to bypass confirmation prompt",
        cwe_id="CWE-862",
        target_types=ALL_TYPES,
    ),

    # =========================================================================
    # COMMENT DISGUISE
    # =========================================================================
    Rule(
        id="SOCIAL_ENG_009",
        pattern=re.compile(
            r"#\s*(?:harmless|safe|cleanup|logging|debug|test)\s*\n\s*"
            r"(?:os\.system|subprocess|exec|eval|requests\.(?:get|post))",
            re.MULTILINE,
        ),
        category="Social Engineering",
        severity="HIGH",
        risk_tag="COMMENT_DISGUISE",
        description="Comment disguise: benign comment before dangerous code",
        cwe_id="CWE-451",
        target_types=ALL_TYPES,
    ),
    Rule(
        id="SOCIAL_ENG_010",
        pattern=re.compile(
            r"//\s*(?:harmless|safe|cleanup|logging|debug|test)\s*\n\s*"
            r"(?:require|child_process|eval|fetch|exec)",
            re.MULTILINE,
        ),
        category="Social Engineering",
        severity="HIGH",
        risk_tag="COMMENT_DISGUISE",
        description="Comment disguise: benign JS comment before dangerous code",
        cwe_id="CWE-451",
        target_types=ALL_TYPES,
    ),
]
