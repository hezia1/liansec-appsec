"""Notification dispatcher (callback, Bitbucket PR comment, etc.)."""

import html
import json
import logging
from typing import Any
from backend.services.service_url import normalize_service_url as _normalize_service_url

import httpx

logger = logging.getLogger(__name__)


def _markdown_text(value: Any, *, max_len: int = 300) -> str:
    text = str(value if value is not None else "").replace("\r", " ").strip()
    text = " ".join(part.strip() for part in text.splitlines() if part.strip())
    if len(text) > max_len:
        text = text[: max_len - 3].rstrip() + "..."
    escaped = html.escape(text, quote=False).replace("`", "&#96;")
    for char in ("[", "]", "(", ")"):
        escaped = escaped.replace(char, f"\\{char}")
    return escaped.replace("|", "\\|")


def _raw_json_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}
        if isinstance(parsed, dict):
            return parsed
    return {}


def _first_finding_text(
    finding: dict[str, Any],
    keys: tuple[str, ...],
) -> Any:
    raw = _raw_json_dict(finding.get("raw_json"))
    for key in keys:
        value = finding.get(key)
        if value not in (None, ""):
            return value
    for key in keys:
        value = raw.get(key)
        if value not in (None, ""):
            return value
    return ""


def _finding_metadata_text(finding: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, label in (
        ("source", "Source"),
        ("priority", "Priority"),
        ("cwe_id", "CWE"),
        ("cve_id", "CVE"),
        ("package_name", "Package"),
    ):
        value = finding.get(key)
        if value not in (None, ""):
            parts.append(f"{label}: {_markdown_text(value, max_len=80)}")
    return " | ".join(parts)


def _format_finding_detail_lines(finding: dict[str, Any]) -> list[str]:
    details: list[tuple[str, Any, int]] = [
        (
            "Description",
            _first_finding_text(
                finding,
                ("description", "details", "message", "summary", "attack_scenario"),
            ),
            520,
        ),
        (
            "Impact",
            _first_finding_text(
                finding,
                ("impact", "risk", "exploitability", "defense_analysis"),
            ),
            380,
        ),
        (
            "Evidence",
            _first_finding_text(
                finding,
                (
                    "evidence",
                    "matched_text",
                    "vulnerable_code",
                    "code_snippet",
                    "data_flow",
                    "reachability",
                ),
            ),
            520,
        ),
        (
            "Recommendation",
            _first_finding_text(
                finding,
                (
                    "recommendation",
                    "remediation",
                    "fix",
                    "suggestion",
                    "mitigation",
                    "fix_strategy",
                ),
            ),
            420,
        ),
    ]
    lines: list[str] = []
    for label, value, max_len in details:
        if value in (None, ""):
            continue
        lines.append(f"   {label}: {_markdown_text(value, max_len=max_len)}")
    return lines


async def send_callback(callback_url: str, scan_id: int, status: str, summary: dict, service_url: str = ""):
    """POST scan result to callback URL."""
    normalized_service_url = _normalize_service_url(service_url)
    payload = {
        "scan_id": scan_id,
        "status": status,
        "summary": summary,
        "url": (
            f"{normalized_service_url}/scans/{scan_id}"
            if normalized_service_url
            else ""
        ),
    }
    try:
        async with httpx.AsyncClient(timeout=30, verify=False) as client:
            resp = await client.post(callback_url, json=payload)
            logger.info(f"Callback sent to {callback_url}: status={resp.status_code}")
            return 200 <= resp.status_code < 300
    except Exception as e:
        logger.error(f"Callback failed for {callback_url}: {e}")
    return False


async def post_bitbucket_pr_comment(
    project_key: str,
    repo_slug: str,
    pr_id: str,
    comment_text: str,
):
    """Post a comment on a Bitbucket PR."""
    from backend.core.config import config, get_setting

    bb_base = get_setting("bitbucket_base_url", "") or config.BITBUCKET_BASE_URL
    bb_username = get_setting("bitbucket_username", "") or config.BITBUCKET_USERNAME
    bb_token = get_setting("bitbucket_token", "") or config.BITBUCKET_TOKEN
    if not bb_base or not bb_token:
        logger.warning("Bitbucket not configured, skipping PR comment")
        return False

    url = (
        f"{bb_base}/rest/api/1.0"
        f"/projects/{project_key}/repos/{repo_slug}/pull-requests/{pr_id}/comments"
    )
    headers = {}
    auth = (bb_username, bb_token) if bb_username else None
    if not auth:
        headers["Authorization"] = f"Bearer {bb_token}"
    payload = {"text": comment_text}

    try:
        async with httpx.AsyncClient(timeout=30, verify=False) as client:
            resp = await client.post(url, json=payload, headers=headers, auth=auth)
            if resp.status_code in (200, 201):
                logger.info(f"PR comment posted: {project_key}/{repo_slug} PR#{pr_id}")
                return True
            else:
                logger.error(f"PR comment failed ({resp.status_code}): {resp.text}")
    except Exception as e:
        logger.error(f"PR comment error: {e}")
    return False


async def post_gitlab_mr_note(
    project_id: int,
    mr_iid: str,
    note_text: str,
):
    """Post a note (comment) on a GitLab Merge Request."""
    from backend.core.config import config, get_setting

    gl_base = get_setting("gitlab_base_url", "") or config.GITLAB_BASE_URL
    gl_token = get_setting("gitlab_token", "") or config.GITLAB_TOKEN
    if not gl_base or not gl_token:
        logger.warning("GitLab not configured, skipping MR note")
        return False

    url = f"{gl_base}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"
    headers = {"PRIVATE-TOKEN": gl_token}
    payload = {"body": note_text}

    try:
        async with httpx.AsyncClient(timeout=30, verify=False) as client:
            resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code in (200, 201):
                logger.info(f"GitLab MR note posted: project={project_id} MR!{mr_iid}")
                return True
            else:
                logger.error(f"GitLab MR note failed ({resp.status_code}): {resp.text}")
    except Exception as e:
        logger.error(f"GitLab MR note error: {e}")
    return False


async def post_github_pr_comment(
    owner: str,
    repo: str,
    pr_number: str,
    comment_text: str,
):
    """Post a comment on a GitHub Pull Request."""
    from backend.core.config import get_setting

    token = get_setting("github_token", "")
    if not token:
        logger.warning("GitHub not configured, skipping PR comment")
        return False

    base_url = get_setting("github_base_url", "https://api.github.com")
    url = f"{base_url}/repos/{owner}/{repo}/issues/{pr_number}/comments"
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
    }
    payload = {"body": comment_text}

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code in (200, 201):
                logger.info(f"GitHub PR comment posted: {owner}/{repo} PR#{pr_number}")
                return True
            else:
                logger.error(f"GitHub PR comment failed ({resp.status_code}): {resp.text[:200]}")
    except Exception as e:
        logger.error(f"GitHub PR comment error: {e}")
    return False


async def send_lark_notification(
    webhook_url: str,
    scan_id: int,
    summary: dict,
    project_name: str = "",
    service_url: str = "",
):
    """Send scan result notification to a Lark webhook (bot).

    Uses Lark's incoming webhook card format.
    """
    total = summary.get("total", 0)
    high = summary.get("high", 0) + summary.get("critical", 0)

    title = f"Security Scan #{scan_id} — {project_name}" if project_name else f"Security Scan #{scan_id}"

    severity_lines = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = summary.get(sev, 0)
        if count > 0:
            severity_lines.append(f"**{sev.upper()}**: {count}")

    content = f"**Total findings: {total}**\n" + "\n".join(severity_lines)
    if high > 0:
        content = f"⚠️ {high} HIGH/CRITICAL issues found!\n\n" + content

    normalized_service_url = _normalize_service_url(service_url)
    if normalized_service_url:
        content += f"\n\n[View Details]({normalized_service_url}/scans/{scan_id})"

    payload = {
        "msg_type": "interactive",
        "card": {
            "header": {
                "title": {"tag": "plain_text", "content": title},
                "template": "red" if high > 0 else "green",
            },
            "elements": [
                {"tag": "markdown", "content": content},
            ],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=30, verify=False) as client:
            resp = await client.post(webhook_url, json=payload)
            if resp.status_code == 200:
                logger.info(f"Lark notification sent for scan #{scan_id}")
                return True
            else:
                logger.error(f"Lark notification failed ({resp.status_code}): {resp.text}")
    except Exception as e:
        logger.error(f"Lark notification error: {e}")
    return False


def format_findings_as_markdown(findings: list, summary: dict, scan_id: int) -> str:
    """Format scan findings as Markdown for PR comments."""
    total = summary.get("total", 0)
    high = summary.get("high", 0) + summary.get("critical", 0)

    lines = [f"## Security Scan Results (#{scan_id})\n"]
    lines.append(f"**Total findings: {total}**")
    if high > 0:
        lines.append(f"WARNING: **{high} HIGH/CRITICAL issues found**\n")

    # Summary table
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = summary.get(sev, 0)
        if count > 0:
            lines.append(f"| {sev.upper()} | {count} |")

    # Top findings (limit to 10)
    if findings:
        lines.append("\n### Findings\n")
        for i, f in enumerate(findings[:10]):
            sev = _markdown_text(f.get("severity") or "?", max_len=20).upper()
            title = _markdown_text(f.get("title", "Untitled"), max_len=160)
            file_path = f.get("file_path") or f.get("file", "")
            line = f.get("line_number") or f.get("line", "")
            loc = f"{file_path}:{line}" if line else file_path
            lines.append(f"{i+1}. **[{sev}]** {title}")
            metadata = _finding_metadata_text(f)
            if metadata:
                lines.append(f"   {metadata}")
            if loc:
                lines.append(f"   Location: `{_markdown_text(loc, max_len=180)}`")
            lines.extend(_format_finding_detail_lines(f))

        if len(findings) > 10:
            lines.append(f"\n... and {len(findings) - 10} more findings")

    return "\n".join(lines)
