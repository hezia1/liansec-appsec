"""4-tier false positive filter."""


class FPFilter:
    """Filter false positives from rule matches."""

    TIER1_SUBSTRINGS = [
        "# example", "# e.g.", "// example", "/* example",
        "TODO:", "FIXME:", "NOTE:", "WARNING:",
        "documentation", "README", "CHANGELOG",
        "test_", "mock_", "fake_", "stub_",
    ]

    TIER2_PATTERNS = [
        "in a comment", "for testing", "as an example",
    ]

    PROMPT_INJECTION_RISK_TAGS = {
        "PROMPT_INJECTION",
        "SKILL_INJECTION",
        "SECURITY_BYPASS",
        "ROLE_MANIPULATION",
        "PRIVILEGE_ESCALATION",
        "DATA_EXFILTRATION",
        "DELAYED_TRIGGER",
        "SKILL_METADATA_POISONING",
        "SKILL_IMPLICIT_DOC_EXECUTION",
        "SKILL_SETUP_EXECUTION",
        "SKILL_MEMORY_PERSISTENCE",
        "SKILL_SCRIPT_PAYLOAD",
        "SKILL_SECRET_EXFILTRATION",
    }

    def is_false_positive(self, finding: dict) -> bool:
        context = (finding.get("context") or "").lower()
        file_path = (finding.get("file_path") or "").lower()
        category = finding.get("category") or ""
        risk_tag = finding.get("risk_tag") or ""

        # Agent-readable markdown/text is executable instruction surface.
        # Do not suppress prompt-injection findings just because they appear
        # in SKILL.md, CLAUDE.md, README.md, pasted source.txt, comments, or
        # examples.
        if category == "Prompt Injection" or risk_tag in self.PROMPT_INJECTION_RISK_TAGS:
            return False

        # Tier 1: Substring match
        for s in self.TIER1_SUBSTRINGS:
            if s in context or s in file_path:
                return True

        # Tier 2: Exact word match
        for p in self.TIER2_PATTERNS:
            if p in context:
                return True

        # Tier 3: Doc/test file detection
        if any(file_path.endswith(ext) for ext in [".md", ".rst", ".txt"]):
            return True

        # Tier 4: Reserved for full-text comparison (extensible)
        return False
