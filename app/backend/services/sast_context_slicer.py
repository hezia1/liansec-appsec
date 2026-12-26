"""Semantic source context slicing for SAST independent (blue-team) review.

Replaces fixed +/-5-line windows with AST/brace-aware enclosing function,
annotation, class header, file-level middleware, and optional 1-hop callee
context while preserving strict path safety and line/character budgets.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Callable, Iterable

DEFAULT_CONTEXT_MAX_LINES = 120
DEFAULT_CONTEXT_MAX_CHARS = 14_000
SHORT_FUNCTION_MAX_LINES = 60
LONG_FUNCTION_HEAD_LINES = 15
ANCHOR_LOCAL_RADIUS = 10
FALLBACK_RADIUS = 15
CLASS_HEADER_MAX_LINES = 15
MIDDLEWARE_MAX_LINES = 10
CALLEE_SNIPPET_MAX_LINES = 20

_BRACE_SUFFIXES = {
    ".java", ".kt", ".kts", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".go", ".rs", ".cs", ".php", ".c", ".cpp", ".cc", ".h", ".hpp",
    ".scala", ".swift", ".sol",
}
_JS_TS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}

_ANNOTATION_LINE_RE = re.compile(
    r"^\s*(?:@[A-Za-z_][\w.$]*|\[[A-Za-z_][\w.,\s()\"'=]*\]|#\[[A-Za-z_]|//\s*@)"
)
_CLASS_HEADER_RE = re.compile(
    r"\b(?:class|interface|record|enum|struct|trait|impl|object)\s+[A-Za-z_][\w$]*"
)
_METHOD_SIGNATURE_HINT_RE = re.compile(
    r"(?:\bfunc\b|\bfn\b|\bfunction\b|\bdef\b|\bpublic\b|\bprivate\b|\bprotected\b|"
    r"\bstatic\b|\basync\b|\bexport\b|=>|\([^)]*\)\s*(?::\s*[\w.<>\[\]|?,\s]+)?\s*(?:throws\b[^{]*)?\{)"
)
_MIDDLEWARE_LINE_RE = re.compile(
    r"^\s*(?:[A-Za-z_$][\w$]*\.)?(?:app|router|server|fastify)\.(?:use|addHook|beforeEach|all)\s*\("
)
_EXIT_STMT_RE = re.compile(r"^\s*(?:return\b|throw\b|raise\b)")
_LEXICAL_MASK_RE = re.compile(
    r'/\*[\s\S]*?\*/|//[^\n]*|"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|'
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`'
)


def _clamp_range(start: int, end: int, total: int) -> range:
    return range(max(1, start), min(total, end) + 1)


def _mask_lines(source: str) -> list[str]:
    """Replace strings and comments with spaces while keeping newlines 1:1."""
    masked = _LEXICAL_MASK_RE.sub(
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        source,
    )
    return masked.splitlines()


def slice_python_context(source: str, lines: list[str], anchor_line: int) -> list[int]:
    """Return sorted 1-based line numbers for semantic context in Python files."""
    total = len(lines)
    if not (1 <= anchor_line <= total):
        return []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return list(_clamp_range(anchor_line - FALLBACK_RADIUS, anchor_line + FALLBACK_RADIUS, total))

    enclosing_funcs: list[ast.AST] = []
    enclosing_classes: list[ast.ClassDef] = []

    def _visit(node: ast.AST) -> None:
        start = getattr(node, "lineno", None)
        end = getattr(node, "end_lineno", None)
        if isinstance(start, int) and isinstance(end, int):
            dec_list = getattr(node, "decorator_list", None) or []
            if dec_list:
                dec_starts = [getattr(d, "lineno", start) for d in dec_list if isinstance(getattr(d, "lineno", None), int)]
                if dec_starts:
                    start = min(start, min(dec_starts))
            if not (start <= anchor_line <= end):
                return
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                enclosing_funcs.append(node)
            elif isinstance(node, ast.ClassDef):
                enclosing_classes.append(node)
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)

    selected: set[int] = {anchor_line}

    if enclosing_funcs:
        func = enclosing_funcs[-1]
        func_start = func.lineno
        if getattr(func, "decorator_list", None):
            dec_lines = [d.lineno for d in func.decorator_list if isinstance(getattr(d, "lineno", None), int)]
            if dec_lines:
                func_start = min(func_start, min(dec_lines))
        func_end = getattr(func, "end_lineno", None) or min(total, anchor_line + FALLBACK_RADIUS)
        body_start = func.body[0].lineno if getattr(func, "body", None) else func.lineno + 1

        if func_end - func_start + 1 <= SHORT_FUNCTION_MAX_LINES:
            selected.update(_clamp_range(func_start, func_end, total))
        else:
            # Always keep decorators, full signature, and function head (auth/guards)
            head_end = min(func_end, body_start + LONG_FUNCTION_HEAD_LINES - 1)
            selected.update(_clamp_range(func_start, head_end, total))
            selected.update(_clamp_range(max(func_start, anchor_line - ANCHOR_LOCAL_RADIUS),
                                         min(func_end, anchor_line + ANCHOR_LOCAL_RADIUS), total))
            # Include up to 6 return/raise exit lines inside the function for flow clarity
            exit_lines: list[int] = []
            for sub in ast.walk(func):
                if isinstance(sub, (ast.Return, ast.Raise)) and isinstance(getattr(sub, "lineno", None), int):
                    exit_lines.append(sub.lineno)
            for ln in sorted(set(exit_lines))[:6]:
                selected.add(ln)
    else:
        selected.update(_clamp_range(anchor_line - FALLBACK_RADIUS, anchor_line + FALLBACK_RADIUS, total))

    if enclosing_classes:
        cls = enclosing_classes[-1]
        cls_start = cls.lineno
        if cls.decorator_list:
            dec_lines = [d.lineno for d in cls.decorator_list if isinstance(getattr(d, "lineno", None), int)]
            if dec_lines:
                cls_start = min(cls_start, min(dec_lines))
        # Include class decorators, class header, and class-level attributes before first method
        first_method_line = None
        for stmt in cls.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                first_method_line = stmt.lineno
                if stmt.decorator_list:
                    first_method_line = min(first_method_line, min(d.lineno for d in stmt.decorator_list))
                break
        cls_header_end = min(
            (first_method_line - 1) if first_method_line else cls.lineno + CLASS_HEADER_MAX_LINES,
            cls_start + CLASS_HEADER_MAX_LINES - 1,
        )
        selected.update(_clamp_range(cls_start, cls_header_end, total))

    return sorted(selected)


def _is_comment_or_javadoc_line(stripped: str) -> bool:
    return (
        stripped.startswith(("//", "/*", "*", "*/", "#"))
        or stripped.endswith("*/")
    )


def _walk_up_annotations_and_sig(lines: list[str], open_brace_line: int) -> int:
    """Walk upward from a block's opening brace line to include signature, annotations,
    and any leading Javadoc/blank gap back to the preceding member boundary (``}``/``;``/``{``)
    so blue-team reviewers can verify absence of security annotations without missing lines.
    """
    start = open_brace_line
    # Walk up multi-line signature (up to 8 lines) until a blank line, semicolon, or closing brace
    idx = open_brace_line - 1
    sig_steps = 0
    while idx >= 1 and sig_steps < 8:
        stripped = lines[idx - 1].strip()
        if not stripped:
            break
        if stripped.endswith((";", "}")) and not _ANNOTATION_LINE_RE.match(lines[idx - 1]):
            break
        if stripped.endswith("{"):
            break
        start = idx
        sig_steps += 1
        if _ANNOTATION_LINE_RE.match(lines[idx - 1]):
            idx -= 1
            break
        idx -= 1

    # Walk up annotations, multi-line annotation args, blank lines, and Javadoc/comments
    # up to 16 lines until hitting the preceding member boundary ('}', ';', '{') or unrelated code.
    ann_steps = 0
    gap_steps = 0
    while idx >= 1 and ann_steps < 16:
        raw = lines[idx - 1]
        stripped = raw.strip()
        if not stripped:
            if gap_steps >= 6:
                break
            idx -= 1
            ann_steps += 1
            gap_steps += 1
            continue
        if stripped.endswith(("}", ";", "{")) and not _ANNOTATION_LINE_RE.match(raw) and not _is_comment_or_javadoc_line(stripped):
            # Include the closing brace / boundary line itself so there is zero uninspected gap
            # between the previous member and this method's annotations.
            start = idx
            break
        if _ANNOTATION_LINE_RE.match(raw) or stripped.startswith(("@", "[", "#[")):
            start = idx
            idx -= 1
            ann_steps += 1
            gap_steps = 0
            continue
        if _is_comment_or_javadoc_line(stripped):
            if gap_steps >= 8:
                break
            start = idx
            idx -= 1
            ann_steps += 1
            gap_steps += 1
            continue
        if stripped.endswith(")"):
            # Allow multi-line annotation arguments only if an annotation starts above
            look = idx - 1
            found_ann = False
            while look >= max(1, idx - 4):
                if _ANNOTATION_LINE_RE.match(lines[look - 1]):
                    found_ann = True
                    break
                look -= 1
            if found_ann:
                start = idx
                idx -= 1
                ann_steps += 1
                gap_steps = 0
                continue
        break
    return start


def _find_enclosing_brace_blocks(masked_lines: list[str], anchor_line: int) -> list[tuple[int, int]]:
    """Return enclosing ``(open_line, close_line)`` brace pairs from innermost to outermost."""
    total = len(masked_lines)
    if not (1 <= anchor_line <= total):
        return []

    stack: list[int] = []
    blocks: list[tuple[int, int]] = []
    for lineno, text in enumerate(masked_lines, 1):
        for ch in text:
            if ch == "{":
                stack.append(lineno)
            elif ch == "}" and stack:
                open_ln = stack.pop()
                if open_ln <= anchor_line <= lineno:
                    blocks.append((open_ln, lineno))
    # Unclosed blocks still on stack (e.g., partial/truncated file)
    for open_ln in reversed(stack):
        if open_ln <= anchor_line:
            blocks.append((open_ln, total))

    # Sort innermost first (largest open_ln, smallest span)
    blocks.sort(key=lambda pair: (pair[1] - pair[0], -pair[0]))
    return blocks


def slice_brace_language_context(source: str, lines: list[str], anchor_line: int, suffix: str) -> list[int]:
    """Return sorted 1-based line numbers for brace-structured languages (Java/JS/TS/Go/Rust/C#/PHP)."""
    total = len(lines)
    if not (1 <= anchor_line <= total):
        return []

    masked = _mask_lines(source)
    blocks = _find_enclosing_brace_blocks(masked, anchor_line)
    selected: set[int] = {anchor_line}

    func_block: tuple[int, int] | None = None
    class_block: tuple[int, int] | None = None

    for open_ln, close_ln in blocks:
        header_window = "\n".join(lines[max(0, open_ln - 4):open_ln])
        is_class = bool(_CLASS_HEADER_RE.search(header_window))
        if is_class:
            if class_block is None:
                class_block = (open_ln, close_ln)
            continue
        if func_block is None:
            # Prefer a method/function block over an inner if/for/try block
            if _METHOD_SIGNATURE_HINT_RE.search(header_window) or (close_ln - open_ln >= 4):
                # Skip tiny control-flow blocks (if/else/try/catch/for/while/switch)
                first_tok = lines[open_ln - 1].lstrip()
                if re.match(r"^(?:if|else|for|while|switch|try|catch|finally)\b", first_tok):
                    continue
                func_block = (open_ln, close_ln)

    # Handle case where anchor itself sits on a method annotation or signature line above '{'
    if func_block is None:
        for probe in range(anchor_line, min(total, anchor_line + 8) + 1):
            if "{" in masked[probe - 1]:
                probe_blocks = _find_enclosing_brace_blocks(masked, probe)
                for open_ln, close_ln in probe_blocks:
                    if open_ln == probe:
                        header_window = "\n".join(lines[max(0, open_ln - 4):open_ln])
                        if not _CLASS_HEADER_RE.search(header_window):
                            func_block = (open_ln, close_ln)
                            break
                if func_block:
                    break

    if func_block is not None:
        open_ln, close_ln = func_block
        func_start = _walk_up_annotations_and_sig(lines, open_ln)
        if close_ln - func_start + 1 <= SHORT_FUNCTION_MAX_LINES:
            selected.update(_clamp_range(func_start, close_ln, total))
        else:
            head_end = min(close_ln, open_ln + LONG_FUNCTION_HEAD_LINES)
            selected.update(_clamp_range(func_start, head_end, total))
            selected.update(_clamp_range(max(func_start, anchor_line - ANCHOR_LOCAL_RADIUS),
                                         min(close_ln, anchor_line + ANCHOR_LOCAL_RADIUS), total))
            # Capture early return/throw lines inside the method (up to 6)
            exits = [ln for ln in range(open_ln + 1, close_ln) if _EXIT_STMT_RE.match(lines[ln - 1])]
            for ln in exits[:6]:
                selected.add(ln)
    else:
        selected.update(_clamp_range(anchor_line - FALLBACK_RADIUS, anchor_line + FALLBACK_RADIUS, total))

    if class_block is not None:
        cls_open, cls_close = class_block
        cls_start = _walk_up_annotations_and_sig(lines, cls_open)
        cls_head_end = min(cls_close, cls_open + CLASS_HEADER_MAX_LINES - 1)
        if func_block is not None:
            cls_head_end = min(cls_head_end, max(cls_open, func_block[0] - 1))
        selected.update(_clamp_range(cls_start, cls_head_end, total))

    # For Java entity/DTO classes: pair field declaration <-> getter/setter with annotations
    # so blue-team reviewers checking serialization exposure (e.g. SysUser.password / getPassword)
    # see both the field annotations and getter/setter annotations together.
    if suffix == ".java":
        anchor_text = lines[anchor_line - 1] if 1 <= anchor_line <= total else ""
        # Case A: anchor is on a field declaration -> find matching getXxx / isXxx / setXxx
        field_m = re.match(
            r"^\s*(?:private|protected|public)\s+(?:static\s+)?(?:final\s+)?[\w.<>\[\]?,\s]+\s+([a-z][A-Za-z0-9_]*)\s*(?:=|;)",
            anchor_text,
        )
        # Case B: anchor is inside a getter/setter method -> find matching field declaration
        accessor_field: str | None = None
        if func_block is not None:
            sig_line = lines[func_block[0] - 1]
            acc_m = re.search(r"\b(?:get|set|is)([A-Z][A-Za-z0-9_]*)\s*\(", sig_line)
            if acc_m:
                raw_name = acc_m.group(1)
                accessor_field = raw_name[0].lower() + raw_name[1:]

        if field_m:
            fname = field_m.group(1)
            cap = fname[0].upper() + fname[1:]
            # Include leading annotations above the field itself
            selected.update(_clamp_range(_walk_up_annotations_and_sig(lines, anchor_line), anchor_line, total))
            acc_pat = re.compile(rf"\b(?:get|set|is){re.escape(cap)}\s*\(")
            for ln, text in enumerate(lines, 1):
                if acc_pat.search(text) and "{" in (text + (lines[ln] if ln < total else "")):
                    open_ln = ln if "{" in text else ln + 1
                    start_ln = _walk_up_annotations_and_sig(lines, open_ln)
                    selected.update(_clamp_range(start_ln, min(total, open_ln + 5), total))
                    break
        elif accessor_field:
            fld_pat = re.compile(
                rf"^\s*(?:private|protected|public)\s+(?:static\s+)?(?:final\s+)?[\w.<>\[\]?,\s]+\s+{re.escape(accessor_field)}\s*(?:=|;)"
            )
            for ln, text in enumerate(lines, 1):
                if fld_pat.match(text):
                    start_ln = _walk_up_annotations_and_sig(lines, ln)
                    selected.update(_clamp_range(start_ln, ln, total))
                    break

    # For JS/TS Express/Fastify/Koa files, include file-level auth/global middleware lines
    if suffix in _JS_TS_SUFFIXES:
        mw_added = 0
        for lineno, text in enumerate(lines, 1):
            if _MIDDLEWARE_LINE_RE.match(text):
                selected.add(lineno)
                mw_added += 1
                if mw_added >= MIDDLEWARE_MAX_LINES:
                    break

    return sorted(selected)


_XML_BLOCK_OPEN_RE = re.compile(
    r"<\s*(select|insert|update|delete|resultMap|sql|bean|http|intercept-url|filter-mapping)\b([^>]*)(/?)>",
    re.IGNORECASE,
)
_XML_MAPPER_HEADER_RE = re.compile(r"<\s*(?:mapper|beans|configuration)\b", re.IGNORECASE)


def slice_xml_context(source: str, lines: list[str], anchor_line: int) -> list[int]:
    """Return enclosing XML statement/resultMap block lines (e.g. MyBatis <select id=...>)."""
    total = len(lines)
    if not (1 <= anchor_line <= total):
        return []

    selected: set[int] = {anchor_line}
    # Always include top-level <mapper namespace="..."> header if present in first 15 lines
    for ln in range(1, min(total, 15) + 1):
        if _XML_MAPPER_HEADER_RE.search(lines[ln - 1]):
            selected.add(ln)
            break

    # Scan for enclosing MyBatis / Spring XML block containing anchor_line
    stack: list[tuple[str, int]] = []
    enclosing: tuple[int, int] | None = None
    for ln, text in enumerate(lines, 1):
        for m in _XML_BLOCK_OPEN_RE.finditer(text):
            tag = m.group(1).lower()
            self_closing = bool(m.group(3)) or f"</{tag}>" in text[m.end():].lower()
            if self_closing:
                if ln == anchor_line:
                    enclosing = (ln, ln)
            else:
                stack.append((tag, ln))
        # Check closing tags
        for cm in re.finditer(r"</\s*(select|insert|update|delete|resultMap|sql|bean|http|intercept-url|filter-mapping)\s*>", text, re.IGNORECASE):
            ctag = cm.group(1).lower()
            for s_idx in range(len(stack) - 1, -1, -1):
                if stack[s_idx][0] == ctag:
                    _, open_ln = stack.pop(s_idx)
                    if open_ln <= anchor_line <= ln:
                        if enclosing is None or (ln - open_ln) < (enclosing[1] - enclosing[0]):
                            enclosing = (open_ln, ln)
                    break

    if enclosing is not None:
        open_ln, close_ln = enclosing
        if close_ln - open_ln + 1 <= SHORT_FUNCTION_MAX_LINES:
            selected.update(_clamp_range(open_ln, close_ln, total))
        else:
            selected.update(_clamp_range(open_ln, min(close_ln, open_ln + 12), total))
            selected.update(_clamp_range(max(open_ln, anchor_line - ANCHOR_LOCAL_RADIUS),
                                         min(close_ln, anchor_line + ANCHOR_LOCAL_RADIUS), total))
            selected.add(close_ln)
    else:
        selected.update(_clamp_range(anchor_line - FALLBACK_RADIUS, anchor_line + FALLBACK_RADIUS, total))

    return sorted(selected)


def _slice_file_lines(path: Path, source: str, lines: list[str], anchor_line: int) -> list[int]:
    suffix = path.suffix.lower()
    if suffix == ".py":
        return slice_python_context(source, lines, anchor_line)
    if suffix in _BRACE_SUFFIXES:
        return slice_brace_language_context(source, lines, anchor_line, suffix)
    if suffix == ".xml":
        return slice_xml_context(source, lines, anchor_line)
    return list(_clamp_range(anchor_line - FALLBACK_RADIUS, anchor_line + FALLBACK_RADIUS, len(lines)))


def build_semantic_source_context(
    root: Path,
    anchors: list[dict],
    *,
    callee_defs: Iterable[dict] | None = None,
    safe_file_checker: Callable[[Path, str], Path | None] | None = None,
    max_lines: int = DEFAULT_CONTEXT_MAX_LINES,
    max_chars: int = DEFAULT_CONTEXT_MAX_CHARS,
) -> list[dict]:
    """Build prioritized semantic source_context for SAST blue-team adjudication.

    Ordering invariant:
    1. Matched red-team anchor lines ALWAYS come first (in anchor order).
    2. Semantic enclosing function/annotation/class/middleware lines follow in
       deterministic ``(file, line)`` order.
    3. Optional 1-hop callee definitions (validated via ``safe_file_checker``)
       fill any remaining line/character budget.
    """
    file_cache: dict[str, tuple[str, list[str]]] = {}

    def _load(rel_path: str, *, require_checker: bool = False) -> tuple[str, list[str]] | None:
        if rel_path in file_cache:
            return file_cache[rel_path]
        target: Path | None
        if require_checker and safe_file_checker is not None:
            target = safe_file_checker(root, rel_path)
            if target is None:
                return None
        else:
            target = root / rel_path
        try:
            text = target.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError):
            return None
        loaded = (text, text.splitlines())
        file_cache[rel_path] = loaded
        return loaded

    anchor_keys: list[tuple[str, int]] = []
    priority_semantic_by_file: dict[str, list[tuple[str, int]]] = {}
    semantic_by_file: dict[str, list[tuple[str, int]]] = {}
    line_records: dict[tuple[str, int], dict] = {}

    def _register(rel_path: str, lineno: int, raw_line: str) -> bool:
        quote = raw_line.strip()
        if not quote or len(quote) > 600:
            return False
        key = (rel_path, lineno)
        if key not in line_records:
            line_records[key] = {"file": rel_path, "line": lineno, "quote": quote}
        return True

    # 1. Process matched red-team anchors (files already validated by verify_citation)
    for anchor in anchors:
        if not anchor.get("matched"):
            continue
        rel_path = anchor.get("file")
        center = anchor.get("line")
        if not isinstance(rel_path, str) or type(center) is not int or center < 1:
            continue
        loaded = _load(rel_path, require_checker=False)
        if loaded is None:
            continue
        source, lines = loaded
        if center <= len(lines) and _register(rel_path, center, lines[center - 1]):
            anchor_keys.append((rel_path, center))
        sliced = _slice_file_lines(Path(rel_path), source, lines, center)
        prio_bucket = priority_semantic_by_file.setdefault(rel_path, [])
        full_bucket = semantic_by_file.setdefault(rel_path, [])
        for ln in sliced:
            if 1 <= ln <= len(lines) and _register(rel_path, ln, lines[ln - 1]):
                key = (rel_path, ln)
                # Guarantee immediate surrounding/annotation lines around every anchor across all files
                # before any single file consumes the remaining budget.
                if abs(ln - center) <= 6:
                    prio_bucket.append(key)
                full_bucket.append(key)

    # 2. Optional 1-hop callee definitions from code graph (strictly path-checked)
    callee_keys: list[tuple[str, int]] = []
    for callee in callee_defs or ():
        if not isinstance(callee, dict):
            continue
        rel_path = callee.get("file")
        start_ln = callee.get("line_start")
        end_ln = callee.get("line_end")
        if not isinstance(rel_path, str) or type(start_ln) is not int or start_ln < 1:
            continue
        loaded = _load(rel_path, require_checker=True)
        if loaded is None:
            continue
        _src, lines = loaded
        stop = min(
            len(lines),
            end_ln if isinstance(end_ln, int) and end_ln >= start_ln else start_ln + CALLEE_SNIPPET_MAX_LINES - 1,
            start_ln + CALLEE_SNIPPET_MAX_LINES - 1,
        )
        for ln in range(start_ln, stop + 1):
            if _register(rel_path, ln, lines[ln - 1]):
                callee_keys.append((rel_path, ln))

    def _round_robin_keys(by_file: dict[str, list[tuple[str, int]]], excluded: set[tuple[str, int]]) -> list[tuple[str, int]]:
        """Interleave lines across files so earlier alphabetical files cannot starve later ones."""
        queues: list[list[tuple[str, int]]] = []
        for fname in sorted(by_file.keys()):
            deduped = sorted({k for k in by_file[fname] if k not in excluded})
            if deduped:
                queues.append(deduped)
        out: list[tuple[str, int]] = []
        idx = 0
        while queues:
            next_queues: list[list[tuple[str, int]]] = []
            for q in queues:
                if idx < len(q):
                    out.append(q[idx])
                    if idx + 1 < len(q):
                        next_queues.append(q)
            queues = next_queues
            idx += 1
        return out

    # 3. Assemble final ordered context within line and character budgets
    ordered_anchors = list(dict.fromkeys(anchor_keys))
    anchor_set = set(ordered_anchors)
    ordered_prio = _round_robin_keys(priority_semantic_by_file, anchor_set)
    prio_set = anchor_set | set(ordered_prio)
    ordered_semantic = _round_robin_keys(semantic_by_file, prio_set)
    semantic_set = prio_set | set(ordered_semantic)
    ordered_callees = [k for k in dict.fromkeys(callee_keys) if k not in semantic_set]

    result: list[dict] = []
    used_chars = 0

    # Never drop matched red-team anchor lines
    for key in ordered_anchors:
        rec = line_records.get(key)
        if rec is not None:
            result.append(rec)
            used_chars += len(rec["quote"]) + len(rec["file"]) + 16

    selected_extra: list[tuple[str, int]] = []
    for key in (*ordered_prio, *ordered_semantic, *ordered_callees):
        if len(result) + len(selected_extra) >= max_lines:
            break
        rec = line_records.get(key)
        if rec is None:
            continue
        cost = len(rec["quote"]) + len(rec["file"]) + 16
        if used_chars + cost > max_chars and (len(result) + len(selected_extra)) >= len(ordered_anchors):
            break
        selected_extra.append(key)
        used_chars += cost

    # Present extra semantic/callee lines in readable (file, line) order after anchors
    for key in sorted(selected_extra):
        rec = line_records.get(key)
        if rec is not None:
            result.append(rec)

    return result
