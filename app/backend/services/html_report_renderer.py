"""Sanitized HTML renderer for shareable security reports."""

from __future__ import annotations

from html import escape
from typing import Any


def _text(value: Any) -> str:
    if value is None or value == "":
        return "-"
    return escape(str(value), quote=True)


def _severity(value: Any) -> str:
    text = str(value or "info").strip().lower()
    return text if text in {"critical", "high", "medium", "low", "info", "unknown"} else "unknown"


def _summary_cards(summary: dict[str, Any]) -> str:
    if not summary:
        return ""
    cards = "".join(
        f'<div class="metric"><span>{_text(key)}</span><strong>{_text(value)}</strong></div>'
        for key, value in summary.items()
    )
    return f'<section class="metrics">{cards}</section>'


def _meta_pairs(meta: dict[str, Any]) -> str:
    pairs = [
        f'<div class="pair"><dt>{_text(key)}</dt><dd>{_text(value)}</dd></div>'
        for key, value in meta.items()
        if value is not None and value != ""
    ]
    if not pairs:
        return ""
    return '<dl class="meta-grid">' + "".join(pairs) + "</dl>"


def _detail_block(block: dict[str, Any]) -> str:
    title = _text(block.get("title"))
    content = block.get("content")
    if content is None or content == "":
        return ""
    kind = "pre" if block.get("kind") in {"code", "json", "pre"} else "text"
    if kind == "pre":
        body = f"<pre>{_text(content)}</pre>"
    else:
        body = f'<p class="preline">{_text(content)}</p>'
    return f'<div class="detail-block"><h4>{title}</h4>{body}</div>'


def _code_block(block: dict[str, Any]) -> str:
    title = _text(block.get("title") or "Code")
    language = _text(block.get("language") or "")
    content = block.get("content")
    if not content:
        return ""
    return (
        '<div class="code-block">'
        f'<div class="code-head"><span>{title}</span><em>{language}</em></div>'
        f"<pre>{_text(content)}</pre>"
        "</div>"
    )


def _finding_card(finding: dict[str, Any], index: int) -> str:
    severity = _severity(finding.get("severity"))
    details = "".join(_detail_block(block) for block in finding.get("details") or [])
    code = "".join(_code_block(block) for block in finding.get("code_blocks") or [])
    meta = _meta_pairs(finding.get("meta") or {})
    location = finding.get("location")
    return f"""
<article class="finding severity-border-{severity}">
  <div class="finding-head">
    <div>
      <div class="finding-index">Finding #{index}</div>
      <h3>{_text(finding.get("title"))}</h3>
      <div class="location">{_text(location)}</div>
    </div>
    <span class="badge severity-{severity}">{_text(finding.get("severity", "info"))}</span>
  </div>
  {meta}
  {details}
  {code}
</article>"""


def _table(table: dict[str, Any]) -> str:
    rows = table.get("rows") or []
    columns = table.get("columns") or []
    if not rows or not columns:
        return ""
    head = "".join(f"<th>{_text(column.get('label') or column.get('key'))}</th>" for column in columns)
    body = ""
    for row in rows:
        body += "<tr>" + "".join(
            f"<td>{_text(row.get(column.get('key')))}</td>"
            for column in columns
        ) + "</tr>"
    note = f'<p class="table-note">{_text(table.get("note"))}</p>' if table.get("note") else ""
    return (
        f'<section class="panel"><div class="section-head"><h2>{_text(table.get("title"))}</h2>'
        f'<span>{len(rows)} rows</span></div>{note}<div class="table-wrap"><table><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div></section>"
    )


def _section(section: dict[str, Any]) -> str:
    title = _text(section.get("title"))
    items = section.get("items") or []
    if isinstance(items, dict):
        body = _meta_pairs(items)
    else:
        body = "<ul>" + "".join(f"<li>{_text(item)}</li>" for item in items) + "</ul>"
    return f'<section class="panel"><h2>{title}</h2>{body}</section>'


def render_html_report(payload: dict[str, Any]) -> str:
    """Render a self-contained report from already-redacted structured data."""
    findings = payload.get("findings") or []
    tables = payload.get("tables") or []
    sections = payload.get("sections") or []
    filter_summary = payload.get("filter_summary")
    filter_note = (
        f'<div class="filter-note">{_text(filter_summary)}</div>'
        if filter_summary
        else ""
    )
    finding_html = "".join(
        _finding_card(finding, idx)
        for idx, finding in enumerate(findings, 1)
    ) or '<section class="panel empty">暂无发现。</section>'
    table_html = "".join(_table(table) for table in tables)
    section_html = "".join(_section(section) for section in sections)
    report_type = str(payload.get("report_type") or "").lower()
    if report_type in {"sbom", "project_vuln"}:
        body_html = f"""
  {section_html}
  {table_html}
  <section class="panel"><div class="section-head"><h2>Findings</h2><span>{len(findings)} items</span></div></section>
  {finding_html}"""
    else:
        body_html = f"""
  <section class="panel"><div class="section-head"><h2>Findings</h2><span>{len(findings)} items</span></div></section>
  {finding_html}
  {section_html}
  {table_html}"""
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>{_text(payload.get("title"))}</title>
  <style>
    :root {{
      --bg: #f5f7fb;
      --panel: #ffffff;
      --line: #e5e7eb;
      --text: #111827;
      --muted: #667085;
      --soft: #f8fafc;
      --brand: #2563eb;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
    main {{ max-width: 1480px; margin: 0 auto; padding: 28px 32px 56px; }}
    .hero {{ background: linear-gradient(180deg, #fff, #f8fbff); border: 1px solid var(--line); border-radius: 10px; padding: 24px; margin-bottom: 18px; }}
    .eyebrow {{ color: var(--brand); font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }}
    h1 {{ margin: 6px 0 8px; font-size: 30px; line-height: 1.2; }}
    h2 {{ margin: 0; font-size: 20px; }}
    h3 {{ margin: 4px 0 8px; font-size: 18px; line-height: 1.35; }}
    h4 {{ margin: 0 0 6px; font-size: 13px; color: #344054; }}
    .subtitle, .location, .table-note {{ color: var(--muted); }}
    .filter-note {{ display: inline-block; margin-top: 10px; border: 1px solid #bfdbfe; border-radius: 8px; background: #eff6ff; color: #1d4ed8; padding: 6px 10px; font-size: 13px; font-weight: 600; }}
    .metrics {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin: 16px 0 0; }}
    .metric {{ background: var(--soft); border: 1px solid var(--line); border-radius: 8px; padding: 12px; min-height: 72px; }}
    .metric span {{ display: block; color: var(--muted); font-size: 12px; margin-bottom: 6px; }}
    .metric strong {{ font-size: 18px; word-break: break-word; }}
    .panel, .finding {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 18px; margin: 14px 0; }}
    .section-head, .finding-head {{ display: flex; justify-content: space-between; gap: 16px; align-items: flex-start; }}
    .section-head span {{ color: var(--muted); font-size: 12px; }}
    .finding-index {{ color: var(--muted); font-size: 12px; font-weight: 700; text-transform: uppercase; }}
    .badge {{ border-radius: 999px; padding: 4px 10px; font-size: 12px; font-weight: 700; text-transform: uppercase; white-space: nowrap; }}
    .severity-critical {{ background: #7f1d1d; color: #fff; }}
    .severity-high {{ background: #fee2e2; color: #991b1b; }}
    .severity-medium {{ background: #fef3c7; color: #92400e; }}
    .severity-low {{ background: #dbeafe; color: #1e40af; }}
    .severity-info, .severity-unknown {{ background: #e5e7eb; color: #374151; }}
    .severity-border-critical {{ border-left: 5px solid #7f1d1d; }}
    .severity-border-high {{ border-left: 5px solid #ef4444; }}
    .severity-border-medium {{ border-left: 5px solid #f59e0b; }}
    .severity-border-low {{ border-left: 5px solid #3b82f6; }}
    .severity-border-info, .severity-border-unknown {{ border-left: 5px solid #94a3b8; }}
    .finding h3, .location, .pair, .detail-block, .preline {{ overflow-wrap: anywhere; word-break: break-word; }}
    .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px 14px; margin: 12px 0 4px; }}
    .pair {{ background: #fafafa; border: 1px solid #edf0f4; border-radius: 8px; padding: 8px 10px; }}
    dt {{ color: var(--muted); font-size: 12px; margin-bottom: 4px; }}
    dd {{ margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; }}
    .detail-block {{ border-left: 3px solid #d0d5dd; background: #fcfcfd; border-radius: 0 8px 8px 0; padding: 10px 12px; margin: 12px 0; }}
    .preline {{ white-space: pre-wrap; margin: 0; line-height: 1.6; overflow-wrap: anywhere; word-break: break-word; }}
    .code-block {{ margin: 12px 0; border-radius: 8px; overflow: hidden; border: 1px solid #273449; background: #111827; }}
    .code-head {{ display: flex; justify-content: space-between; padding: 8px 12px; background: #1f2937; color: #e5e7eb; font-size: 12px; }}
    .code-head em {{ color: #9ca3af; font-style: normal; }}
    pre {{ margin: 0; padding: 12px; white-space: pre-wrap; overflow-x: auto; overflow-y: auto; overflow-wrap: anywhere; line-height: 1.55; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }}
    .code-block pre {{ color: #d1d5db; }}
    .table-wrap {{ overflow-x: auto; margin-top: 12px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; background: #fff; }}
    th, td {{ border-bottom: 1px solid #edf2f7; padding: 9px 10px; text-align: left; vertical-align: top; }}
    th {{ position: sticky; top: 0; background: #f8fafc; color: #475569; font-weight: 700; }}
    td {{ word-break: break-word; }}
    ul {{ margin: 10px 0 0; padding-left: 20px; }}
    .empty {{ color: var(--muted); }}
  </style>
</head>
<body><main>
  <section class="hero">
    <div class="eyebrow">{_text(payload.get("report_type_label") or "Security Report")}</div>
    <h1>{_text(payload.get("title"))}</h1>
    <div class="subtitle">{_text(payload.get("subtitle"))}</div>
    {filter_note}
    {_summary_cards(payload.get("summary") or {})}
  </section>
  {body_html}
</main></body>
</html>"""
