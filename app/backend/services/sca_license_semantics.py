"""Shared CycloneDX license projection and SPDX expression semantics."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import logging
import re
from typing import Literal, TypedDict

from backend.core.config import get_setting
from backend.services.license_classifier import classify_license, normalize_license

logger = logging.getLogger(__name__)


class LicenseEntry(TypedDict, total=False):
    kind: Literal["license", "expression"]
    id: str
    name: str
    expression: str
    acknowledgement: Literal["declared", "concluded"]


@dataclass(frozen=True)
class LicenseProjection:
    entries: list[LicenseEntry]
    display: str | None


@dataclass(frozen=True)
class LicenseBudgets:
    max_entries: int
    max_value_chars: int
    max_display_chars: int
    max_malformed_diagnostics: int
    max_expression_chars: int
    max_tokens: int
    max_ast_nodes: int
    max_parentheses_depth: int


@dataclass(frozen=True)
class LicenseAtom:
    value: str


@dataclass(frozen=True)
class LicenseWith:
    license: LicenseAtom
    exception: str


@dataclass(frozen=True)
class LicenseAnd:
    children: tuple["SPDXNode", ...]


@dataclass(frozen=True)
class LicenseOr:
    children: tuple["SPDXNode", ...]


SPDXNode = LicenseAtom | LicenseWith | LicenseAnd | LicenseOr


class SPDXExpressionError(ValueError):
    """Raised when an SPDX expression is invalid or exceeds a safety budget."""

    def __init__(self, message: str, *, budget_name: str | None = None) -> None:
        super().__init__(message)
        self.budget_name = budget_name


class _ProjectionBudgetExceeded(ValueError):
    def __init__(self, budget_name: str) -> None:
        super().__init__(budget_name)
        self.budget_name = budget_name


_ACKNOWLEDGEMENTS = frozenset({"declared", "concluded"})
_OPERATORS = frozenset({"AND", "OR", "WITH"})
_EXPRESSION_CANDIDATE_RE = re.compile(r"\b(?:AND|OR|WITH)\b|[()]")
_IDENTIFIER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*\+?")
_DOCUMENT_REF_RE = re.compile(
    r"DocumentRef-[A-Za-z0-9][A-Za-z0-9.-]*:"
    r"LicenseRef-[A-Za-z0-9][A-Za-z0-9.-]*\+?"
)
LICENSE_PROJECTION_OVERFLOW_DISPLAY = (
    "License data exceeds configured safety limits"
)
_LICENSE_PROJECTION_OVERFLOW_ENTRY: LicenseEntry = {
    "kind": "license",
    "name": LICENSE_PROJECTION_OVERFLOW_DISPLAY,
}

_DEFAULT_MAX_ENTRIES = 128
_DEFAULT_MAX_VALUE_CHARS = 4096
_DEFAULT_MAX_DISPLAY_CHARS = 16384
_DEFAULT_MAX_MALFORMED_DIAGNOSTICS = 8
_DEFAULT_MAX_EXPRESSION_CHARS = 4096
_DEFAULT_MAX_TOKENS = 1024
_DEFAULT_MAX_AST_NODES = 1024
_DEFAULT_MAX_PARENTHESES_DEPTH = 64


def _positive_setting(key: str, default: int) -> int:
    raw_value = get_setting(key, str(default))
    try:
        value = int(raw_value)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def get_license_budgets() -> LicenseBudgets:
    """Load runtime SCA license budgets from Settings with safe defaults."""
    return LicenseBudgets(
        max_entries=_positive_setting(
            "sca_license_max_entries_per_component",
            _DEFAULT_MAX_ENTRIES,
        ),
        max_value_chars=_positive_setting(
            "sca_license_max_value_chars",
            _DEFAULT_MAX_VALUE_CHARS,
        ),
        max_display_chars=_positive_setting(
            "sca_license_max_display_chars",
            _DEFAULT_MAX_DISPLAY_CHARS,
        ),
        max_malformed_diagnostics=_positive_setting(
            "sca_license_max_malformed_diagnostics",
            _DEFAULT_MAX_MALFORMED_DIAGNOSTICS,
        ),
        max_expression_chars=_positive_setting(
            "sca_license_spdx_max_expression_chars",
            _DEFAULT_MAX_EXPRESSION_CHARS,
        ),
        max_tokens=_positive_setting(
            "sca_license_spdx_max_tokens",
            _DEFAULT_MAX_TOKENS,
        ),
        max_ast_nodes=_positive_setting(
            "sca_license_spdx_max_ast_nodes",
            _DEFAULT_MAX_AST_NODES,
        ),
        max_parentheses_depth=_positive_setting(
            "sca_license_spdx_max_parentheses_depth",
            _DEFAULT_MAX_PARENTHESES_DEPTH,
        ),
    )


def _overflow_projection(budget_name: str) -> LicenseProjection:
    logger.warning(
        "Rejected license projection: configured %s budget exceeded",
        budget_name,
    )
    return LicenseProjection(
        [dict(_LICENSE_PROJECTION_OVERFLOW_ENTRY)],
        LICENSE_PROJECTION_OVERFLOW_DISPLAY,
    )


def is_license_projection_overflow(entries: object) -> bool:
    return (
        isinstance(entries, Sequence)
        and not isinstance(entries, (str, bytes))
        and len(entries) == 1
        and isinstance(entries[0], Mapping)
        and entries[0].get("kind") == "license"
        and entries[0].get("name") == LICENSE_PROJECTION_OVERFLOW_DISPLAY
        and not entries[0].get("id")
        and not entries[0].get("expression")
    )


@dataclass
class _MalformedDiagnostics:
    limit: int
    emitted: int = 0
    suppression_emitted: bool = False

    def report(self, index: int, reason: str) -> None:
        if self.emitted < self.limit:
            logger.warning(
                "Skipped malformed CycloneDX license entry at index %d: %s",
                index,
                reason,
            )
            self.emitted += 1
            return
        if not self.suppression_emitted:
            logger.warning(
                "Additional malformed CycloneDX license diagnostics suppressed"
            )
            self.suppression_emitted = True


def _ensure_text_within_budget(value: object, budgets: LicenseBudgets) -> None:
    if isinstance(value, str) and len(value) > budgets.max_value_chars:
        raise _ProjectionBudgetExceeded("license-value-characters")


def _ensure_entry_fields_within_budget(
    value: Mapping[object, object],
    budgets: LicenseBudgets,
) -> None:
    for key in ("kind", "id", "name", "expression", "acknowledgement"):
        _ensure_text_within_budget(value.get(key), budgets)
    nested_license = value.get("license")
    if isinstance(nested_license, Mapping):
        for key in ("id", "name", "acknowledgement"):
            _ensure_text_within_budget(nested_license.get(key), budgets)


def _is_spdx_atom(value: str) -> bool:
    return bool(_IDENTIFIER_RE.fullmatch(value) or _DOCUMENT_REF_RE.fullmatch(value))


def _is_expression_candidate(value: str) -> bool:
    return bool(_EXPRESSION_CANDIDATE_RE.search(value))


def _display_value(entry: LicenseEntry) -> str:
    if entry.get("kind") == "expression":
        return entry["expression"]
    return normalize_license(entry.get("id") or entry.get("name") or "")


def _projection(
    entries: list[LicenseEntry],
    budgets: LicenseBudgets,
) -> LicenseProjection:
    if len(entries) > budgets.max_entries:
        raise _ProjectionBudgetExceeded("license-entry-count")
    unique: list[LicenseEntry] = []
    seen: set[tuple[tuple[str, str], ...]] = set()
    for entry in entries:
        _ensure_entry_fields_within_budget(entry, budgets)
        signature = tuple(sorted(entry.items()))
        if signature not in seen:
            seen.add(signature)
            unique.append(entry)
    display_values: list[str] = []
    display_chars = 0
    for entry in unique:
        display_value = _display_value(entry)
        next_chars = display_chars + len(display_value)
        if display_values:
            next_chars += 2
        if next_chars > budgets.max_display_chars:
            raise _ProjectionBudgetExceeded("license-display-characters")
        display_values.append(display_value)
        display_chars = next_chars
    return LicenseProjection(unique, "; ".join(display_values) or None)


def _valid_acknowledgement(value: object) -> str | None:
    return value if isinstance(value, str) and value in _ACKNOWLEDGEMENTS else None


def _project_cyclonedx_entries(
    raw_entries: Sequence,
    budgets: LicenseBudgets,
    diagnostics: _MalformedDiagnostics,
    *,
    source_index_offset: int = 0,
) -> list[LicenseEntry]:
    entries: list[LicenseEntry] = []
    for index, raw_entry in enumerate(raw_entries):
        entry: LicenseEntry | None = None
        reason = "entry is not an object"
        if isinstance(raw_entry, Mapping):
            _ensure_entry_fields_within_budget(raw_entry, budgets)
            expression = raw_entry.get("expression")
            nested_license = raw_entry.get("license")
            if isinstance(expression, str) and expression.strip() and nested_license is None:
                entry = {"kind": "expression", "expression": expression.strip()}
                acknowledgement = _valid_acknowledgement(raw_entry.get("acknowledgement"))
                if acknowledgement:
                    entry["acknowledgement"] = acknowledgement
            elif isinstance(nested_license, Mapping) and expression is None:
                license_id = nested_license.get("id")
                license_name = nested_license.get("name")
                if isinstance(license_id, str) and license_id.strip() and not license_name:
                    entry = {"kind": "license", "id": license_id.strip()}
                elif isinstance(license_name, str) and license_name.strip() and not license_id:
                    entry = {"kind": "license", "name": license_name.strip()}
                else:
                    reason = "license must contain exactly one non-empty id or name"
                if entry:
                    acknowledgement = _valid_acknowledgement(
                        nested_license.get("acknowledgement")
                    )
                    if acknowledgement:
                        entry["acknowledgement"] = acknowledgement
            else:
                reason = "entry must contain one license choice"
        if entry is None:
            diagnostics.report(source_index_offset + index, reason)
            continue
        entries.append(entry)
    return entries


def project_cyclonedx_licenses(
    raw_entries: object,
    *,
    budgets: LicenseBudgets | None = None,
) -> LicenseProjection:
    """Project CycloneDX license choices without inventing a relationship."""
    budgets = budgets or get_license_budgets()
    if not isinstance(raw_entries, Sequence) or isinstance(raw_entries, (str, bytes)):
        return LicenseProjection([], None)
    if len(raw_entries) > budgets.max_entries:
        return _overflow_projection("license-entry-count")
    diagnostics = _MalformedDiagnostics(budgets.max_malformed_diagnostics)
    try:
        entries = _project_cyclonedx_entries(raw_entries, budgets, diagnostics)
        return _projection(entries, budgets)
    except _ProjectionBudgetExceeded as exc:
        return _overflow_projection(exc.budget_name)


def _project_license_text_entry(
    value: object,
    budgets: LicenseBudgets,
) -> LicenseEntry | None:
    if not isinstance(value, str):
        return None
    _ensure_text_within_budget(value, budgets)
    if not value.strip():
        return None
    text = value.strip()
    normalized = normalize_license(text)
    if _is_expression_candidate(text) and normalized == text:
        return {"kind": "expression", "expression": text}
    if _is_spdx_atom(text):
        return {"kind": "license", "id": text}
    return {"kind": "license", "name": text}


def project_license_text(
    value: str | None,
    *,
    budgets: LicenseBudgets | None = None,
) -> LicenseProjection:
    """Project a legacy or registry license value to one structured choice."""
    budgets = budgets or get_license_budgets()
    try:
        entry = _project_license_text_entry(value, budgets)
        return _projection([entry] if entry else [], budgets)
    except _ProjectionBudgetExceeded as exc:
        return _overflow_projection(exc.budget_name)


def project_license_values(
    values: object,
    *,
    budgets: LicenseBudgets | None = None,
) -> LicenseProjection:
    """Project independent registry values while preserving their order."""
    budgets = budgets or get_license_budgets()
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, Sequence) or isinstance(values, bytes):
        return LicenseProjection([], None)
    if len(values) > budgets.max_entries:
        return _overflow_projection("license-entry-count")
    try:
        entries = [
            entry
            for value in values
            if (entry := _project_license_text_entry(value, budgets)) is not None
        ]
        return _projection(entries, budgets)
    except _ProjectionBudgetExceeded as exc:
        return _overflow_projection(exc.budget_name)


class _SPDXParser:
    def __init__(self, expression: str, budgets: LicenseBudgets) -> None:
        self.budgets = budgets
        self.tokens = self._tokenize(expression)
        self.index = 0
        self.depth = 0
        self.node_count = 0

    def _tokenize(self, expression: str) -> list[str]:
        if not isinstance(expression, str) or not expression:
            raise SPDXExpressionError("SPDX expression is empty")
        if len(expression) > self.budgets.max_expression_chars:
            raise SPDXExpressionError(
                "SPDX expression character budget exceeded",
                budget_name="spdx-expression-characters",
            )
        if not expression.strip():
            raise SPDXExpressionError("SPDX expression is empty")
        tokens: list[str] = []
        position = 0
        while position < len(expression):
            if expression[position].isspace():
                position += 1
                continue
            if expression[position] in "()":
                if len(tokens) >= self.budgets.max_tokens:
                    raise SPDXExpressionError(
                        "SPDX expression token budget exceeded",
                        budget_name="spdx-token-count",
                    )
                tokens.append(expression[position])
                position += 1
                continue
            end = position
            while (
                end < len(expression)
                and not expression[end].isspace()
                and expression[end] not in "()"
            ):
                end += 1
            if len(tokens) >= self.budgets.max_tokens:
                raise SPDXExpressionError(
                    "SPDX expression token budget exceeded",
                    budget_name="spdx-token-count",
                )
            tokens.append(expression[position:end])
            position = end
        return tokens

    def _reserve_node(self) -> None:
        if self.node_count >= self.budgets.max_ast_nodes:
            raise SPDXExpressionError(
                "SPDX expression AST node budget exceeded",
                budget_name="spdx-ast-node-count",
            )
        self.node_count += 1

    def _peek(self) -> str | None:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index]

    def _consume(self, expected: str | None = None) -> str:
        token = self._peek()
        if token is None or (expected is not None and token != expected):
            raise SPDXExpressionError("SPDX expression is malformed")
        self.index += 1
        return token

    def parse(self) -> SPDXNode:
        node = self._parse_or()
        if self._peek() is not None:
            raise SPDXExpressionError("SPDX expression has trailing tokens")
        return node

    def _parse_or(self) -> SPDXNode:
        children = [self._parse_and()]
        while self._peek() == "OR":
            self._consume("OR")
            children.append(self._parse_and())
        if len(children) == 1:
            return children[0]
        self._reserve_node()
        return LicenseOr(tuple(children))

    def _parse_and(self) -> SPDXNode:
        children = [self._parse_primary()]
        while self._peek() == "AND":
            self._consume("AND")
            children.append(self._parse_primary())
        if len(children) == 1:
            return children[0]
        self._reserve_node()
        return LicenseAnd(tuple(children))

    def _parse_primary(self) -> SPDXNode:
        token = self._peek()
        if token == "(":
            self.depth += 1
            if self.depth > self.budgets.max_parentheses_depth:
                raise SPDXExpressionError(
                    "SPDX expression nesting is too deep",
                    budget_name="spdx-parentheses-depth",
                )
            self._consume("(")
            node = self._parse_or()
            self._consume(")")
            self.depth -= 1
            return node
        if token is None or token in _OPERATORS or token == ")" or not _is_spdx_atom(token):
            raise SPDXExpressionError("SPDX expression has an invalid license atom")
        self._reserve_node()
        license_atom = LicenseAtom(self._consume())
        if self._peek() != "WITH":
            return license_atom
        self._consume("WITH")
        exception = self._peek()
        if exception is None or exception in _OPERATORS or not _is_spdx_atom(exception):
            raise SPDXExpressionError("SPDX expression has an invalid exception atom")
        self._reserve_node()
        return LicenseWith(license_atom, self._consume())


def parse_spdx_expression(
    expression: str,
    *,
    budgets: LicenseBudgets | None = None,
) -> SPDXNode:
    """Parse a syntactically strict SPDX expression into a small AST."""
    budgets = budgets or get_license_budgets()
    try:
        return _SPDXParser(expression, budgets).parse()
    except SPDXExpressionError:
        raise
    except (RecursionError, RuntimeError) as exc:
        raise SPDXExpressionError(
            "SPDX expression could not be parsed safely",
            budget_name="spdx-parser-recursion",
        ) from exc


def _coerce_compact_entry(
    value: Mapping[object, object],
    budgets: LicenseBudgets,
) -> LicenseEntry | None:
    _ensure_entry_fields_within_budget(value, budgets)
    kind = value.get("kind")
    acknowledgement = _valid_acknowledgement(value.get("acknowledgement"))
    if kind == "expression":
        expression = value.get("expression")
        if not isinstance(expression, str) or not expression.strip():
            return None
        entry: LicenseEntry = {"kind": "expression", "expression": expression.strip()}
    elif kind == "license":
        license_id = value.get("id")
        license_name = value.get("name")
        if isinstance(license_id, str) and license_id.strip() and not license_name:
            entry = {"kind": "license", "id": license_id.strip()}
        elif isinstance(license_name, str) and license_name.strip() and not license_id:
            entry = {"kind": "license", "name": license_name.strip()}
        else:
            return None
    else:
        return None
    if acknowledgement:
        entry["acknowledgement"] = acknowledgement
    return entry


def coerce_license_entries(
    value: object,
    *,
    budgets: LicenseBudgets | None = None,
) -> list[LicenseEntry]:
    """Accept compact entries, CycloneDX choices, and legacy values."""
    budgets = budgets or get_license_budgets()
    if is_license_projection_overflow(value):
        return [dict(_LICENSE_PROJECTION_OVERFLOW_ENTRY)]
    if isinstance(value, str):
        return project_license_text(value, budgets=budgets).entries
    if isinstance(value, Mapping):
        values: Sequence = [value]
    elif isinstance(value, Sequence) and not isinstance(value, bytes):
        values = value
    else:
        return []
    if len(values) > budgets.max_entries:
        return _overflow_projection("license-entry-count").entries

    diagnostics = _MalformedDiagnostics(budgets.max_malformed_diagnostics)
    entries: list[LicenseEntry] = []
    try:
        for index, item in enumerate(values):
            if isinstance(item, str):
                entry = _project_license_text_entry(item, budgets)
                if entry is not None:
                    entries.append(entry)
                continue
            if not isinstance(item, Mapping):
                diagnostics.report(index, "entry is not an object")
                continue
            compact = _coerce_compact_entry(item, budgets)
            if compact is not None:
                entries.append(compact)
                continue
            entries.extend(
                _project_cyclonedx_entries(
                    [item],
                    budgets,
                    diagnostics,
                    source_index_offset=index,
                )
            )
        return _projection(entries, budgets).entries
    except _ProjectionBudgetExceeded as exc:
        return _overflow_projection(exc.budget_name).entries


def bounded_license_projection(
    entries: object,
    fallback_license: str | None,
    *,
    budgets: LicenseBudgets | None = None,
) -> LicenseProjection:
    """Coerce stored data to one bounded read-time license projection."""
    budgets = budgets or get_license_budgets()
    normalized = coerce_license_entries(entries, budgets=budgets)
    if is_license_projection_overflow(normalized):
        return LicenseProjection(
            normalized,
            LICENSE_PROJECTION_OVERFLOW_DISPLAY,
        )
    if fallback_license is None:
        try:
            return _projection(normalized, budgets)
        except _ProjectionBudgetExceeded as exc:
            return _overflow_projection(exc.budget_name)
    if not isinstance(fallback_license, str):
        return _overflow_projection("license-display-characters")
    limit = budgets.max_display_chars
    if not normalized:
        limit = min(limit, budgets.max_value_chars)
    if len(fallback_license) > limit:
        return _overflow_projection("license-display-characters")
    return LicenseProjection(normalized, fallback_license)


def safe_license_display(
    entries: object,
    fallback_license: str | None,
    *,
    budgets: LicenseBudgets | None = None,
) -> str | None:
    """Return a bounded scalar display for persisted/read-time license data."""
    return bounded_license_projection(
        entries,
        fallback_license,
        budgets=budgets,
    ).display


def cyclonedx_licenses_from_entries(
    entries: object,
    fallback_license: str | None = None,
    *,
    budgets: LicenseBudgets | None = None,
) -> list[dict]:
    """Restore valid CycloneDX license choices from compact entries."""
    budgets = budgets or get_license_budgets()
    normalized = coerce_license_entries(entries, budgets=budgets)
    if not normalized and fallback_license:
        normalized = project_license_text(
            fallback_license,
            budgets=budgets,
        ).entries
    expression_entries = [
        entry for entry in normalized if entry.get("kind") == "expression"
    ]
    if expression_entries and (
        len(normalized) != 1 or len(expression_entries) != 1
    ):
        logger.warning("cannot represent mixed/multiple expression choices as CycloneDX")
        return []
    result: list[dict] = []
    for entry in normalized:
        if entry.get("kind") == "expression" and entry.get("expression"):
            projected: dict = {"expression": entry["expression"]}
            if entry.get("acknowledgement"):
                projected["acknowledgement"] = entry["acknowledgement"]
        elif entry.get("id"):
            license_data: dict = {"id": entry["id"]}
            if entry.get("acknowledgement"):
                license_data["acknowledgement"] = entry["acknowledgement"]
            projected = {"license": license_data}
        elif entry.get("name"):
            license_data = {"name": entry["name"]}
            if entry.get("acknowledgement"):
                license_data["acknowledgement"] = entry["acknowledgement"]
            projected = {"license": license_data}
        else:
            continue
        result.append(projected)
    return result


def classify_generic_license_entries(
    entries: object,
    fallback_license: str | None,
    policy: dict | None,
    *,
    budgets: LicenseBudgets | None = None,
) -> str:
    """Classify independent license choices by their highest generic risk."""
    budgets = budgets or get_license_budgets()
    normalized = coerce_license_entries(entries, budgets=budgets)
    if is_license_projection_overflow(normalized):
        return "unknown"
    if not normalized:
        fallback_projection = project_license_text(
            fallback_license,
            budgets=budgets,
        )
        if is_license_projection_overflow(fallback_projection.entries):
            return "unknown"
        return classify_license(fallback_license, policy)
    for entry in normalized:
        expression = entry.get("expression")
        if expression:
            try:
                parse_spdx_expression(expression, budgets=budgets)
            except SPDXExpressionError:
                return "unknown"
    order = {"unknown": 0, "low_risk": 1, "medium_risk": 2, "high_risk": 3}
    risks = [
        classify_license(
            entry.get("expression") or entry.get("id") or entry.get("name"), policy
        )
        for entry in normalized
    ]
    return max(risks, key=lambda risk: order[risk])


def spdx_export_fields(
    raw_entries: object,
    *,
    budgets: LicenseBudgets | None = None,
) -> tuple[str, str | None]:
    """Return SPDX ``licenseDeclared`` and optional explanatory comments."""
    budgets = budgets or get_license_budgets()
    entries = coerce_license_entries(raw_entries, budgets=budgets)
    if is_license_projection_overflow(entries):
        return (
            "NOASSERTION",
            "CycloneDX license data exceeded configured safety limits.",
        )
    if not entries:
        return "NOASSERTION", None
    try:
        projection = _projection(entries, budgets)
    except _ProjectionBudgetExceeded:
        return (
            "NOASSERTION",
            "CycloneDX license data exceeded configured safety limits.",
        )
    if len(entries) == 1:
        entry = entries[0]
        expression = entry.get("expression")
        if expression:
            try:
                parse_spdx_expression(expression, budgets=budgets)
            except SPDXExpressionError as exc:
                if exc.budget_name:
                    return (
                        "NOASSERTION",
                        "CycloneDX license data exceeded configured safety limits.",
                    )
                return (
                    "NOASSERTION",
                    f"CycloneDX reported malformed SPDX expression: {expression}",
                )
            return expression, None
        license_id = entry.get("id")
        if license_id and _is_spdx_atom(license_id):
            return license_id, None
        name = entry.get("name") or license_id
        return "NOASSERTION", f"CycloneDX reported non-SPDX license: {name}"
    return (
        "NOASSERTION",
        "CycloneDX reported independent licenses without an explicit SPDX "
        f"relationship: {projection.display}",
    )
