"""CWE-based attack chain templates for Channel A pattern matching.

Each template defines a multi-step attack pattern using (phase, cwe_id) tuples
and a precondition that governs how projects must relate for the chain to be valid.
"""

# Precondition types:
#   same_project             — all steps must be in the same project
#   data_flow_connected      — at least one pair of steps spans connected projects
#   same_or_connected_project — steps can be in the same project OR connected projects

CWE_CHAIN_TEMPLATES = [
    {
        "name": "XSS → Session Hijack → Admin Takeover",
        "pattern": [
            ("entry", "CWE-79"),
            ("pivot", "CWE-287"),
            ("impact", "CWE-862"),
        ],
        "precondition": "data_flow_connected",
    },
    {
        "name": "SSRF → Internal API → Data Exfil",
        "pattern": [
            ("entry", "CWE-918"),
            ("pivot", "CWE-441"),
            ("access", "CWE-200"),
        ],
        "precondition": "data_flow_connected",
    },
    {
        "name": "Dependency RCE → Command Injection → Lateral Movement",
        "pattern": [
            ("entry", "CVE:RCE"),
            ("pivot", "CWE-78"),
            ("impact", "CWE-250"),
        ],
        "precondition": "same_or_connected_project",
    },
    {
        "name": "Path Traversal → Config Read → Credential Leak",
        "pattern": [
            ("entry", "CWE-22"),
            ("access", "CWE-200"),
            ("impact", "CWE-798"),
        ],
        "precondition": "same_project",
    },
    {
        "name": "SQLi → Data Breach → Account Takeover",
        "pattern": [
            ("entry", "CWE-89"),
            ("access", "CWE-200"),
            ("impact", "CWE-287"),
        ],
        "precondition": "data_flow_connected",
    },
    {
        "name": "XXE → SSRF → Internal Data Access",
        "pattern": [
            ("entry", "CWE-611"),
            ("pivot", "CWE-918"),
            ("access", "CWE-200"),
        ],
        "precondition": "same_or_connected_project",
    },
    {
        "name": "Deserialization → RCE → Privilege Escalation",
        "pattern": [
            ("entry", "CWE-502"),
            ("pivot", "CWE-94"),
            ("impact", "CWE-269"),
        ],
        "precondition": "same_project",
    },
    {
        "name": "Hardcoded Creds → Auth Bypass → Full Access",
        "pattern": [
            ("entry", "CWE-798"),
            ("pivot", "CWE-287"),
            ("impact", "CWE-306"),
        ],
        "precondition": "same_or_connected_project",
    },
]


def _build_phase_map():
    """Build CWE → list of (template_index, phase) for quick lookup."""
    m = {}
    for idx, t in enumerate(CWE_CHAIN_TEMPLATES):
        for phase, cwe in t["pattern"]:
            if not cwe.startswith("CVE:"):
                m.setdefault(cwe, []).append((idx, phase))
    return m


CWE_PHASE_MAP = _build_phase_map()
