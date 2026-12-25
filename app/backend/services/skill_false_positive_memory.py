"""False-positive memory files for security review skills."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


FALSE_POSITIVE_MEMORY_DIR = "false-positives"
FALSE_POSITIVE_INDEX = "INDEX.md"
FALSE_POSITIVE_MEMORY_HINT = """## False-Positive Memory

Before finalizing findings, check `false-positives/INDEX.md` when it exists.
Use historical false positives only as calibration evidence. Do not suppress a
finding unless the current evidence matches the recorded Applies When
conditions. Still report when the recorded Still Report When conditions apply.
"""

_FP_ID_RE = re.compile(r"^FP-\d{6}$")
_DETAIL_FILE_RE = re.compile(r"^FP-\d{6}\.md$")
_DEFAULT_APPLIES_WHEN = (
    "Current evidence matches the reviewed false-positive reason."
)
_INDEX_FIELD_LIMIT = 240
_PROMPT_INDEX_MAX_CHARS = 6000
_BROAD_SUPPRESSION_RE = re.compile(
    r"\b("
    r"always\s+(suppress|ignore|exclude|skip)"
    r"|never\s+(report|flag|raise)"
    r"|ignore\s+all"
    r"|suppress\s+all"
    r"|exclude\s+all"
    r"|do\s+not\s+report\s+(any|all)"
    r"|do\s+not\s+flag\s+(any|all)"
    r"|disable\s+.*\b(global|globally|everywhere|all|across)"
    r"|across\s+(the\s+)?"
    r"(codebase|all\s+projects|all\s+endpoints|all\s+modules)"
    r"|for\s+all\s+(files|endpoints|modules|projects|instances|occurrences)"
    r")\b",
    re.IGNORECASE,
)
_SECRET_ASSIGNMENT_RE = re.compile(
    r"\b(api[_-]?key|password|passwd|secret|token|access[_-]?token)\s*=",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FalsePositiveMemoryPayload:
    fp_id: str
    title: str
    file_path: str
    cwe_id: str
    false_positive_reason: str
    applies_when: list[str]
    still_report_when: list[str]
    detail_path: str


def _clean_line(value: object, fallback: str = "-") -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    text = text.replace("|", "\\|").strip()
    return text or fallback


def _clean_bounded_line(
    value: object,
    fallback: str = "-",
    limit: int = _INDEX_FIELD_LIMIT,
) -> str:
    text = _clean_line(value, fallback)
    if len(text) <= limit:
        return text
    return text[: limit - 15].rstrip() + "...[truncated]"


def _clean_list(
    items: list[str] | tuple[str, ...] | None,
    fallback: str | None = None,
) -> list[str]:
    cleaned = [
        _clean_line(item)
        for item in (items or [])
        if _clean_line(item) != "-"
    ]
    if cleaned:
        return cleaned
    return [fallback] if fallback else []


def _safe_fp_id(fp_id: str) -> str:
    fp_id = str(fp_id or "").strip()
    if not _FP_ID_RE.match(fp_id):
        raise ValueError(
            "false-positive memory id must match FP-000000 format"
        )
    return fp_id


def _section_lines(lines: list[str], name: str) -> list[str]:
    marker = f"## {name}"
    try:
        start = lines.index(marker) + 1
    except ValueError:
        return []

    end = len(lines)
    for idx in range(start, len(lines)):
        if lines[idx].startswith("## "):
            end = idx
            break
    return [line.strip() for line in lines[start:end] if line.strip()]


def _detail_files(skill_dir: str | Path) -> list[Path]:
    directory = memory_dir(skill_dir)
    if not directory.is_dir():
        return []
    return sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and _DETAIL_FILE_RE.match(path.name)
    )


def ensure_false_positive_memory_hint(content: str) -> tuple[str, bool]:
    """Add the stable SKILL.md false-positive memory pointer once."""
    content = content or ""
    if (
        FALSE_POSITIVE_MEMORY_HINT.strip() in content
        or "## False-Positive Memory" in content
    ):
        return content, False
    updated = (
        content.rstrip()
        + "\n\n"
        + FALSE_POSITIVE_MEMORY_HINT.rstrip()
        + "\n"
    )
    return updated, True


def build_false_positive_memory_payload(
    *,
    proposal_id: int,
    title: str,
    file_path: str,
    cwe_id: str,
    false_positive_reason: str,
    applies_when: list[str] | None = None,
    still_report_when: list[str] | None = None,
) -> FalsePositiveMemoryPayload:
    fp_id = f"FP-{int(proposal_id):06d}"
    return FalsePositiveMemoryPayload(
        fp_id=fp_id,
        title=_clean_line(title, "False-positive calibration"),
        file_path=_clean_line(file_path),
        cwe_id=_clean_line(cwe_id),
        false_positive_reason=_clean_line(false_positive_reason),
        applies_when=_clean_list(applies_when, _DEFAULT_APPLIES_WHEN),
        still_report_when=_clean_list(still_report_when),
        detail_path=f"{FALSE_POSITIVE_MEMORY_DIR}/{fp_id}.md",
    )


def render_false_positive_index(  # noqa: E501
    entries: list[FalsePositiveMemoryPayload],
) -> str:
    lines = [
        "# False-Positive Memory Index",
        "",
        "| ID | Finding Pattern | File | CWE | Applies When | Detail |",
        "|----|-----------------|------|-----|--------------|--------|",
    ]
    for entry in entries:
        fp_id = _safe_fp_id(entry.fp_id)
        applies = "; ".join(entry.applies_when[:2])
        detail_path = (
            entry.detail_path or f"{FALSE_POSITIVE_MEMORY_DIR}/{fp_id}.md"
        )
        lines.append(
            (
                "| {id} | {title} | {file_path} | {cwe_id} | "
                "{applies} | [{id}]({detail}) |"
            ).format(
                id=fp_id,
                title=_clean_bounded_line(entry.title),
                file_path=_clean_bounded_line(entry.file_path),
                cwe_id=_clean_bounded_line(entry.cwe_id, limit=80),
                applies=_clean_bounded_line(applies),
                detail=_clean_bounded_line(detail_path),
            )
        )
    return "\n".join(lines).rstrip() + "\n"


def render_false_positive_detail(entry: FalsePositiveMemoryPayload) -> str:
    fp_id = _safe_fp_id(entry.fp_id)
    title = _clean_line(entry.title, "False-positive calibration")
    applies = "\n".join(
        f"- {_clean_line(item)}" for item in entry.applies_when
    )
    still_report = "\n".join(
        f"- {_clean_line(item)}" for item in entry.still_report_when
    )
    return (
        f"# {fp_id}: {title}\n\n"
        "## Original Finding\n"
        f"- File: `{_clean_line(entry.file_path)}`\n"
        f"- CWE: `{_clean_line(entry.cwe_id)}`\n\n"
        "## False-Positive Reason\n"
        f"{_clean_line(entry.false_positive_reason)}\n\n"
        "## Applies When\n"
        f"{applies}\n\n"
        "## Still Report When\n"
        f"{still_report}\n"
    )


def memory_dir(skill_dir: str | Path) -> Path:
    return Path(skill_dir) / FALSE_POSITIVE_MEMORY_DIR


def memory_index_path(skill_dir: str | Path) -> Path:
    return memory_dir(skill_dir) / FALSE_POSITIVE_INDEX


def memory_detail_path(skill_dir: str | Path, fp_id: str) -> Path:  # noqa: E501
    return memory_dir(skill_dir) / f"{_safe_fp_id(fp_id)}.md"


def parse_false_positive_detail(  # noqa: E501
    path: str | Path,
) -> FalsePositiveMemoryPayload | None:
    """Parse platform-owned FP detail markdown enough to rebuild INDEX.md."""
    detail_path = Path(path)
    if (
        not detail_path.is_file()
        or not _DETAIL_FILE_RE.match(detail_path.name)
    ):
        return None

    text = detail_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    title_line = next((line for line in lines if line.startswith("# FP-")), "")
    if not title_line:
        return None
    heading, _, title = title_line.lstrip("# ").partition(": ")
    try:
        fp_id = _safe_fp_id(heading)
    except ValueError:
        return None

    original = _section_lines(lines, "Original Finding")
    file_path = "-"
    cwe_id = "-"
    for line in original:
        if line.startswith("- File:"):
            file_path = line.split(":", 1)[1].strip().strip("`") or "-"
        elif line.startswith("- CWE:"):
            cwe_id = line.split(":", 1)[1].strip().strip("`") or "-"

    reason = " ".join(_section_lines(lines, "False-Positive Reason")) or "-"
    applies = [
        line[2:].strip()
        for line in _section_lines(lines, "Applies When")
        if line.startswith("- ")
    ]
    still_report = [
        line[2:].strip()
        for line in _section_lines(lines, "Still Report When")
        if line.startswith("- ")
    ]
    return FalsePositiveMemoryPayload(
        fp_id=fp_id,
        title=title.strip() or "False-positive calibration",
        file_path=file_path,
        cwe_id=cwe_id,
        false_positive_reason=reason,
        applies_when=applies or [_DEFAULT_APPLIES_WHEN],
        still_report_when=still_report,
        detail_path=f"{FALSE_POSITIVE_MEMORY_DIR}/{fp_id}.md",
    )


def rebuild_false_positive_index(skill_dir: str | Path) -> str:
    """Rebuild and write full INDEX.md from all FP-*.md detail files."""
    entries: list[FalsePositiveMemoryPayload] = []
    for detail in _detail_files(skill_dir):
        parsed = parse_false_positive_detail(detail)
        if parsed:
            entries.append(parsed)
    index_markdown = render_false_positive_index(entries)
    index_path = memory_index_path(skill_dir)
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text(index_markdown, encoding="utf-8")
    return index_markdown


def render_false_positive_prompt_index(
    skill_dir: str | Path,
    max_entries: int = 30,
    max_chars: int = _PROMPT_INDEX_MAX_CHARS,
) -> str:
    """Render a row-bounded newest-first prompt index from detail files."""
    if max_entries <= 0 or max_chars <= 0:
        return ""

    lines = [
        "# False-Positive Memory Index",
        "",
        "| ID | Finding Pattern | File | CWE | Applies When | Detail |",
        "|----|-----------------|------|-----|--------------|--------|",
    ]
    for detail in reversed(_detail_files(skill_dir)):
        parsed = parse_false_positive_detail(detail)
        if not parsed:
            continue
        row = render_false_positive_index([parsed]).splitlines()[-1]
        candidate = "\n".join(lines + [row]) + "\n"
        if len(candidate) > max_chars:
            break
        lines.append(row)
        if len(lines) - 4 >= max_entries:
            break
    if len(lines) == 4:
        return ""
    return "\n".join(lines).rstrip() + "\n"


def _has_true_positive_condition(items: list[str]) -> bool:
    combined = " ".join(items).lower()
    return bool(
        "still report when" in combined
        or re.search(r"\breport when\b", combined)
    )


def run_false_positive_memory_quality_gate(
    memory: FalsePositiveMemoryPayload,
    detail_markdown: str,
    index_markdown: str,
    original_finding: dict[str, Any],
) -> dict[str, object]:
    """Reject broad or unsafe false-positive memories before proposal/apply."""
    errors: list[str] = []
    warnings: list[str] = []
    memory_text = " ".join(
        [
            memory.title,
            memory.false_positive_reason,
            " ".join(memory.applies_when),
            " ".join(memory.still_report_when),
            detail_markdown,
        ]
    )

    if _BROAD_SUPPRESSION_RE.search(memory_text):
        errors.append("broad_suppression")
    if not memory.still_report_when or not _has_true_positive_condition(
        memory.still_report_when
    ):
        errors.append("missing_still_report_when")
    if _SECRET_ASSIGNMENT_RE.search(detail_markdown):
        errors.append("possible_secret_in_memory")
    if len(index_markdown) > 20000:
        warnings.append("large_false_positive_index")

    original_cwe = str(original_finding.get("cwe_id") or "").strip()
    if original_cwe and memory.cwe_id != "-" and original_cwe != memory.cwe_id:
        warnings.append("cwe_mismatch")

    return {
        "level": "error" if errors else ("warning" if warnings else "pass"),
        "codes": errors,
        "warnings": warnings,
    }


def load_false_positive_memory_context(
    skill_dir: str | Path,
    max_index_entries: int = 30,
    max_detail_files: int = 3,
    max_detail_chars: int = 4000,
) -> str:
    """Load bounded false-positive memory prompt context for scan prompts."""
    prompt_index = render_false_positive_prompt_index(
        skill_dir,
        max_entries=max_index_entries,
    )
    if not prompt_index:
        return ""

    parts = [
        "## Historical False-Positive Memory",
        "",
        (
            "Use this as calibration only. Suppress a finding only when "
            "current evidence matches Applies When; still report when "
            "true-positive conditions apply."
        ),
        "",
        prompt_index.rstrip(),
    ]

    if max_detail_files > 0 and max_detail_chars > 0:
        detail_parts: list[str] = []
        for detail in reversed(_detail_files(skill_dir)):
            if len(detail_parts) >= max_detail_files:
                break
            with detail.open("r", encoding="utf-8") as f:
                text = f.read(max_detail_chars + 1).strip()
            if len(text) > max_detail_chars:
                text = text[:max_detail_chars].rstrip() + "\n...[truncated]"
            detail_parts.append(text)
        if detail_parts:
            parts.extend(
                [
                    "",
                    "## Newest False-Positive Details",
                    "",
                    "\n\n".join(detail_parts),
                ]
            )

    return "\n".join(parts).rstrip() + "\n"
