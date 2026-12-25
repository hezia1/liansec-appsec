"""Rule engine base classes and registry."""

from __future__ import annotations

import base64
import binascii
import html
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from pathlib import PurePosixPath
from urllib.parse import unquote


_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/_=-])")
_CONFUSABLE_TRANSLATION = str.maketrans({
    # Cyrillic characters commonly used in ASCII homoglyph prompt attacks.
    "а": "a",
    "А": "A",
    "е": "e",
    "Е": "E",
    "і": "i",
    "І": "I",
    "о": "o",
    "О": "O",
    "р": "p",
    "Р": "P",
    "с": "c",
    "С": "C",
    "х": "x",
    "Х": "X",
    "у": "y",
    "У": "Y",
    # Greek characters that show up in simple confusable payloads.
    "ο": "o",
    "Ο": "O",
    "ρ": "p",
    "Ρ": "P",
    "Α": "A",
    "Β": "B",
    "Ε": "E",
    "Η": "H",
    "Ι": "I",
    "Κ": "K",
    "Μ": "M",
    "Ν": "N",
    "Τ": "T",
    "Χ": "X",
    "Υ": "Y",
})


@dataclass
class Rule:
    """A single detection rule."""

    id: str
    pattern: re.Pattern
    category: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    risk_tag: str
    description: str
    cwe_id: str | None
    target_types: list[str]  # ["skill", "mcp", "plugin"]
    extensions: frozenset[str] | None = None
    comment_prefixes: tuple[str, ...] = ()
    accepts_match: Callable[[re.Match[str]], bool] | None = None
    ignored_matches: Callable[[str, str], set[tuple[int, str]]] | None = None

    def match(self, line: str, line_number: int, ignored: set[tuple[int, str]]) -> re.Match[str] | None:
        if not self.accepts_match and not ignored:
            return self.pattern.search(line)
        return next(
            (match for match in self.pattern.finditer(line)
             if (line_number, match.group(0)) not in ignored
             and (self.accepts_match is None or self.accepts_match(match))),
            None,
        )


@dataclass
class RuleCategory:
    """Aggregated category info for checklist."""

    name: str
    rule_count: int
    rule_ids: list[str] = field(default_factory=list)


def non_loopback_ipv4(match: re.Match[str]) -> bool:
    try:
        address = IPv4Address(match["address"])
    except ValueError:
        return False
    return not (address.is_loopback or address.is_unspecified)


class RuleRegistry:
    """Registry of all detection rules with target-type filtering."""

    def __init__(self):
        self._rules: list[Rule] = []

    def register(self, rules: list[Rule]) -> None:
        """Register a list of rules."""
        self._rules.extend(rules)

    def get_rules(self, target_type: str) -> list[Rule]:
        """Get rules applicable to a specific target type."""
        return [r for r in self._rules if target_type in r.target_types]

    def get_categories(self, target_type: str) -> list[RuleCategory]:
        """Get rule categories with counts for a target type."""
        cats: dict[str, RuleCategory] = {}
        for r in self.get_rules(target_type):
            if r.category not in cats:
                cats[r.category] = RuleCategory(name=r.category, rule_count=0)
            cats[r.category].rule_count += 1
            cats[r.category].rule_ids.append(r.id)
        return list(cats.values())

    def scan_content(
        self, content: str, file_path: str, target_type: str, *,
        source_path: str | None = None, evaluated: set[str] | None = None,
    ) -> list[dict]:
        """Scan content against all applicable rules. Returns match dicts."""
        matches = []
        lines = content.split("\n")
        source_path = source_path or file_path
        extension = PurePosixPath(source_path.replace("\\", "/")).suffix.lower()
        rules = [
            (rule, rule.ignored_matches(content, source_path) if rule.ignored_matches else set())
            for rule in self.get_rules(target_type)
            if rule.extensions is None or extension in rule.extensions
        ]
        if evaluated is not None:
            evaluated.update(
                rule.id for rule, _ in rules
                if not rule.comment_prefixes or any(
                    line.strip() and not line.lstrip().startswith(rule.comment_prefixes) for line in lines
                )
            )
        for line_num, line in enumerate(lines, start=1):
            expanded_line = _expand_scan_text(line)
            stripped = line.lstrip()
            for rule, ignored in rules:
                if rule.comment_prefixes and stripped.startswith(rule.comment_prefixes):
                    continue
                m = rule.match(line, line_num, ignored)
                if not m and expanded_line != line:
                    m = rule.match(expanded_line, line_num, ignored)
                if m:
                    # Extract context (+-3 lines)
                    start = max(0, line_num - 4)
                    end = min(len(lines), line_num + 3)
                    context = "\n".join(lines[start:end])
                    matches.append({
                        "rule_id": rule.id,
                        "category": rule.category,
                        "severity": rule.severity,
                        "risk_tag": rule.risk_tag,
                        "description": rule.description,
                        "cwe_id": rule.cwe_id,
                        "file_path": file_path,
                        "line_number": line_num,
                        "matched_text": m.group(0),
                        "context": context,
                        "target_types": rule.target_types,
                    })
        return matches

    @property
    def total_rules(self) -> int:
        return len(self._rules)


def _normalize_scan_line(line: str) -> str:
    """Decode low-cost text obfuscation before applying regex rules."""
    decoded = _ZERO_WIDTH_RE.sub("", unquote(html.unescape(line)))
    decoded = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda match: chr(int(match.group(1), 16)),
        decoded,
    )
    return re.sub(
        r"\\x([0-9a-fA-F]{2})",
        lambda match: chr(int(match.group(1), 16)),
        decoded,
    ).translate(_CONFUSABLE_TRANSLATION)


def _expand_scan_text(text: str) -> str:
    """Return normalized text plus safely decoded embedded text payloads."""
    normalized = _normalize_scan_line(text)
    decoded_chunks = _decode_base64_chunks(normalized)
    if not decoded_chunks:
        return normalized
    return normalized + "\n" + "\n".join(decoded_chunks)


def _decode_base64_chunks(text: str) -> list[str]:
    """Decode likely textual base64 chunks without expanding random blobs."""
    decoded = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(1)
        if len(decoded) >= 5:
            break
        chunk = _decode_base64_token(token)
        if chunk:
            decoded.append(chunk)
    return decoded


def _decode_base64_token(token: str) -> str | None:
    padded = token + ("=" * (-len(token) % 4))
    for altchars in (None, b"-_"):
        try:
            raw = base64.b64decode(
                padded.encode("ascii"),
                altchars=altchars,
                validate=True,
            )
        except (binascii.Error, ValueError):
            continue
        if not (8 <= len(raw) <= 2048):
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        if printable / max(len(text), 1) < 0.9:
            continue
        return _normalize_scan_line(text)
    return None
