#!/usr/bin/env python3
"""
MCD SRC MCP Server — 麦当劳中国安全应急响应中心 MCP Bridge

LianSec 内置 MCP 服务器，运行于 worker 容器内，通过 HTTP 对接麦当劳 SRC 管理后台。

功能工具 (全部只读):
- list_reports      — 获取漏洞报告列表（支持分页和类型筛选）
- get_report        — 获取单个报告完整详情（含原始内容）
- search_reports    — 按关键字/状态/分类搜索报告
- get_categories    — 获取漏洞分类层级目录
- get_members       — 获取漏洞提交者/白帽子列表
- get_statistics    — 获取报告统计概览

自动管理: 验证码识别(ddddocr) → 登录 → session 维护 → CSRF token 提取

Usage:
    python3 backend/services/mcd_src_mcp.py
    # 或通过 Claude Code MCP config 自动启动

环境变量:
    MCD_SRC_BASE_URL  — 目标站点 URL (默认 http://10.126.156.14:30151)
    MCD_SRC_EMAIL     — 登录邮箱 (默认 admin@mcd.cn)
    MCD_SRC_PASSWORD  — 登录密码 (默认 Abc12345@plm)
    MCD_SRC_LOG_LEVEL — 日志级别 (默认 WARNING，调试时设为 DEBUG)
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Optional

import ddddocr
import requests
import urllib3

urllib3.disable_warnings()

# ── Logging ──
logging.basicConfig(
    level=getattr(logging, os.getenv("MCD_SRC_LOG_LEVEL", "WARNING").upper()),
    format="%(asctime)s [MCD-SRC] %(levelname)s %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("mcd-src")

# ── Configuration ──
BASE_URL = os.getenv("MCD_SRC_BASE_URL", "http://10.126.156.14:30151")
LOGIN_EMAIL = os.getenv("MCD_SRC_EMAIL", "admin@mcd.cn")
LOGIN_PASSWORD = os.getenv("MCD_SRC_PASSWORD", "Abc12345@plm")
SESSION_TTL = int(os.getenv("MCD_SRC_SESSION_TTL", "1800"))
MAX_LOGIN_RETRIES = int(os.getenv("MCD_SRC_LOGIN_RETRIES", "20"))

# ── FastMCP — ensure system mcp takes priority over backend/mcp ──
import site
for _sp in site.getsitepackages():
    if _sp not in sys.path:
        sys.path.insert(0, _sp)
from mcp.server import FastMCP

mcp = FastMCP(
    name="mcd-src",
    instructions="""麦当劳中国安全应急响应中心 (MCD SRC) 管理后台 — 只读接口。

可用工具（全部只读）:
- list_reports        — 漏洞报告列表（支持类型筛选/分页）
- get_report          — 单个报告完整详情（含原始提交内容）
- search_reports      — 关键字搜索/状态筛选/分类筛选
- get_categories      — 漏洞分类层级目录树
- get_members         — 白帽子/提交者列表
- get_statistics      — 报告统计概览（按状态/分类分布）

认证: 自动验证码识别 + 登录，Session 过期后自动刷新。
""",
)

# ── Global state ──
_ocr: Any = None
_session: Optional[requests.Session] = None
_session_created: float = 0.0


def _now() -> float:
    return time.time()


def _get_ocr():
    global _ocr
    if _ocr is None:
        _ocr = ddddocr.DdddOcr(beta=True, show_ad=False)
    return _ocr


# ═══════════════════════════════════════════════════════════
# Session Management
# ═══════════════════════════════════════════════════════════


def _ensure_session() -> requests.Session:
    global _session, _session_created

    if _session is not None and (_now() - _session_created) < SESSION_TTL:
        return _session

    _session = _do_login()
    _session_created = _now()
    logger.info("Session refreshed (TTL=%ds)", SESSION_TTL)
    return _session


def _do_login() -> requests.Session:
    """Full login flow with captcha OCR and retry loop."""
    sess = requests.Session()
    sess.verify = False
    sess.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    })

    login_page = f"{BASE_URL}/admin.php?m=&c=login&a=index"
    login_url = f"{BASE_URL}/admin.php?m=&c=login&a=login"
    captcha_url = f"{BASE_URL}/admin.php?m=&c=login&a=verify"

    # Step 1: Get login page + cookie
    resp = sess.get(login_page, timeout=15)
    if resp.status_code != 200:
        raise RuntimeError(f"无法访问登录页 (HTTP {resp.status_code})")

    ocr = _get_ocr()
    last_error = ""

    for attempt in range(1, MAX_LOGIN_RETRIES + 1):
        # Step 2: Fetch captcha
        try:
            captcha_resp = sess.get(
                f"{captcha_url}&random={int(time.time() * 1000)}", timeout=10
            )
            if captcha_resp.status_code != 200:
                logger.debug("[%d/%d] Captcha fetch failed: HTTP %d", attempt, MAX_LOGIN_RETRIES, captcha_resp.status_code)
                continue
        except Exception as e:
            logger.debug("[%d/%d] Captcha fetch error: %s", attempt, MAX_LOGIN_RETRIES, e)
            continue

        # Step 3: OCR
        result = ocr.classification(captcha_resp.content).strip()
        if len(result) < 4:
            logger.debug("[%d/%d] Captcha too short: '%s'", attempt, MAX_LOGIN_RETRIES, result)
            continue
        verify_code = result[:4]
        logger.debug("[%d/%d] Captcha: '%s' -> '%s'", attempt, MAX_LOGIN_RETRIES, result, verify_code)

        # Step 4: Submit login
        try:
            login_data = {"email": LOGIN_EMAIL, "password": LOGIN_PASSWORD, "verify": verify_code}
            login_resp = sess.post(login_url, data=login_data, timeout=15, allow_redirects=False)

            # Success: redirect away from login
            if login_resp.status_code in (301, 302):
                loc = login_resp.headers.get("Location", "")
                if "login" not in loc.lower():
                    logger.info("Login success on attempt %d", attempt)
                    return sess

            # Failure analysis
            body = login_resp.text
            if "验证码" in body and "错误" in body:
                last_error = "验证码错误"
                continue
            elif "密码" in body and "错误" in body:
                raise RuntimeError("密码错误 — 请检查 MCD_SRC_PASSWORD")
            elif "账户" in body and ("不存在" in body or "错误" in body):
                raise RuntimeError(f"账户不存在: {LOGIN_EMAIL} — 请检查 MCD_SRC_EMAIL")

            # Check final URL
            if login_resp.url != login_url and "login" not in login_resp.url.lower():
                logger.info("Login success on attempt %d (url: %s)", attempt, login_resp.url)
                return sess

        except requests.RequestException as e:
            last_error = str(e)
            logger.debug("[%d/%d] Network error: %s", attempt, MAX_LOGIN_RETRIES, e)
            continue

    raise RuntimeError(f"登录失败: 重试 {MAX_LOGIN_RETRIES} 次后仍未成功 ({last_error})")


def _fetch_page(url: str, timeout: int = 15) -> str:
    """Fetch a page with auto session management."""
    sess = _ensure_session()
    resp = sess.get(url, timeout=timeout)
    if resp.status_code == 200:
        return resp.text
    # If we got redirected to login, re-login and retry once
    if "login" in resp.url.lower() or resp.status_code in (301, 302):
        global _session, _session_created
        _session = _do_login()
        _session_created = _now()
        resp = sess.get(url, timeout=timeout)
        if resp.status_code == 200:
            return resp.text
    return resp.text


# ═══════════════════════════════════════════════════════════
# HTML Parsing Helpers
# ═══════════════════════════════════════════════════════════


def _extract_token(html: str) -> str:
    """Extract CSRF token from admin page."""
    m = re.search(r'name="token"\s+value="([a-f0-9]{32})"', html)
    if m:
        return m.group(1)
    m = re.search(r'token=([a-f0-9]{32})', html)
    return m.group(1) if m else ""


def _extract_input(html: str, name: str) -> str:
    m = re.search(rf'<input[^>]*name="{name}"[^>]*value="([^"]*)"', html)
    return m.group(1) if m else ""


def _strip_tags(text: str) -> str:
    return re.sub(r'<[^>]+>', '', text).strip()


def _parse_table_rows(html: str, min_cols: int = 5) -> list[list[str]]:
    """Parse HTML table rows, returning list of cleaned cell texts."""
    rows = []
    tbody = re.search(r'<tbody[^>]*>(.*?)</tbody>', html, re.DOTALL)
    if not tbody:
        # Log a snippet so transient HTML structure changes can be diagnosed.
        logger.warning(
            "_parse_table_rows: no <tbody> in HTML (%d chars, first 300: %r)",
            len(html),
            html[:300],
        )
        return rows

    trs = re.findall(r'<tr[^>]*>(.*?)</tr>', tbody.group(1), re.DOTALL)
    for tr_html in trs:
        cells = re.findall(r'<td[^>]*>(.*?)</td>', tr_html, re.DOTALL)
        cleaned = [_strip_tags(c) for c in cells]
        if len(cleaned) >= min_cols and cleaned[0].isdigit():
            rows.append(cleaned)
    if trs and not rows:
        logger.warning(
            "_parse_table_rows: %d <tr> rows found but 0 parsed (min_cols=%d). "
            "First row cells=%r",
            len(trs),
            min_cols,
            [
                _strip_tags(c)[:40]
                for c in re.findall(
                    r"<td[^>]*>(.*?)</td>", trs[0], re.DOTALL
                )
            ][:8] if trs else [],
        )
    return rows


# ═══════════════════════════════════════════════════════════
# MCP Tools — Read-only Report Retrieval
# ═══════════════════════════════════════════════════════════


@mcp.tool()
def _parse_submit_time(ts: str) -> datetime | None:
    """Parse submit_time from MCD SRC format: 'YYYY/MM/DD HH:MM:SS'."""
    if not ts or not ts.strip():
        return None
    for fmt in ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d"):
        try:
            return datetime.strptime(ts.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _report_rows_to_dicts(rows: list[list[str]], status_label: str = "") -> list[dict]:
    """Convert parsed table rows to report dicts."""
    reports = []
    for cells in rows:
        r = {
            "report_id": cells[0],
            "title": cells[1] if len(cells) > 1 else "",
            "status": status_label or (cells[2] if len(cells) > 2 else ""),
            "submit_time": cells[3] if len(cells) > 3 else "",
            "submitter": cells[4] if len(cells) > 4 else "",
            "vuln_type": cells[5] if len(cells) > 5 else "",
            "system": cells[6] if len(cells) > 6 else "",
            "owner": cells[7] if len(cells) > 7 else "",
        }
        reports.append(r)
    return reports


def _filter_since(reports: list[dict], since: str) -> list[dict]:
    """Client-side filter: keep only reports submitted after `since` (ISO timestamp)."""
    if not since:
        return reports
    try:
        cutoff = datetime.fromisoformat(since.replace("Z", "+00:00"))
    except ValueError:
        return reports
    return [
        r for r in reports
        if (ts := _parse_submit_time(r.get("submit_time", ""))) and ts > cutoff
    ]


@mcp.tool()
def list_reports(
    report_type: str = "",
    page: int = 1,
    since_id: str = "",
) -> dict:
    """获取漏洞报告列表（支持增量拉取）。

    Args:
        report_type: 报告类型筛选。1=待审核 2=已通过 3=已驳回 4=待补充 5=已忽略。留空=全部。
        page: 页码（从 1 开始）
        since_id: 增量拉取起始报告编号。只返回 report_id 大于此值的报告。留空返回全部。

    Returns:
        dict with reports list and total count.
        Each report has: report_id, title, status, submit_time, submitter, vuln_type, system, owner
    """
    url = f"{BASE_URL}/admin.php?m=&c=post&a=index"
    if report_type:
        url += f"&type={report_type}"
    url += f"&p={page}"

    html = _fetch_page(url)
    rows = _parse_table_rows(html, min_cols=5)
    reports = _report_rows_to_dicts(rows)

    if since_id and since_id.isdigit():
        reports = [r for r in reports if int(r.get("report_id", 0)) > int(since_id)]

    return {
        "reports": reports,
        "total": len(reports),
        "page": page,
        "report_type": report_type or "all",
        "since_id": since_id or None,
    }


@mcp.tool()
def get_report(report_id: int) -> dict:
    """获取单个漏洞报告完整详情。

    自动合并正文内容和附件文本（下载非图片附件并提取文字）。
    包括: 标题、状态、漏洞分类、所属系统、Owner、原始报告内容。

    Args:
        report_id: 报告 ID

    Returns:
        dict with full report details including raw content and merged attachment text.
    """
    html = _fetch_page(f"{BASE_URL}/admin.php?m=&c=post&a=update&id={report_id}")

    title = _extract_input(html, "title")
    system = _extract_input(html, "system")
    status = _extract_input(html, "valid")
    owner = _extract_input(html, "owner")
    sys_owner = _extract_input(html, "sysowner")

    # Selected category
    cat_match = re.search(r'<option[^>]*selected[^>]*value="(\d+)"[^>]*>([^<]+)</option>', html)
    category_id = cat_match.group(1) if cat_match else ""
    category_name = cat_match.group(2).strip() if cat_match else ""

    # ── Text content from editor ──
    content = ""
    # UEditor: <script id="post-content" name="content" type="text/plain">...</script>
    m = re.search(
        r'<script[^>]*id="post-content"[^>]*type="text/plain"[^>]*>(.*?)</script>',
        html, re.DOTALL,
    )
    if m and m.group(1).strip():
        content = m.group(1).strip()
    # Summernote / standard textarea
    if not content:
        for name in ("content", "description", "report_body"):
            m = re.search(
                rf'<textarea[^>]*name="{name}"[^>]*>(.*?)</textarea>',
                html, re.DOTALL | re.IGNORECASE,
            )
            if m and m.group(1).strip():
                content = m.group(1).strip()
                break
    # Summernote div fallback
    if not content:
        m = re.search(r'<div[^>]*class="[^"]*note-editable[^"]*"[^>]*>(.*?)</div>', html, re.DOTALL)
        if m and m.group(1).strip():
            content = m.group(1).strip()
    # Clean HTML
    if content:
        content = re.sub(r'<br\s*/?>', '\n', content)
        content = _strip_tags(content)

    # ── Attachments: find and download non-image files ──
    # Check both update page (editor content) and review page (download links)
    review_html = _fetch_page(
        f"{BASE_URL}/admin.php?m=&c=post&a=review&id={report_id}"
    )
    attachments = _find_attachment_urls(html) + _find_attachment_urls(review_html)
    attach_texts = []
    downloaded_files = []
    skipped_images = []

    for url in attachments:
        _, ext = os.path.splitext(url.split("?")[0])
        ext = ext.lower()
        if ext in _IMAGE_EXTS:
            skipped_images.append(url)
            continue
        text = _download_and_extract_text(url)
        if text:
            attach_texts.append(text)
            downloaded_files.append(url)
        else:
            skipped_images.append(url)

    # ── Merge: content + attachment texts ──
    logger.info(
        "get_report(%d): downloaded=%d/%d, merged_len=%d",
        report_id, len(downloaded_files), len(attachments),
        len(content or "") + sum(len(t) for t in attach_texts),
    )
    merged_content = content or ""
    if attach_texts:
        if merged_content:
            merged_content += "\n\n"
        merged_content += "\n\n---\n\n".join(attach_texts)

    return {
        "report_id": report_id,
        "title": title,
        "status": status,
        "category_id": category_id,
        "category_name": category_name,
        "system": system,
        "owner": owner,
        "system_owner": sys_owner,
        "content": merged_content[:50000] if merged_content else "",
        "content_length": len(merged_content),
        "editor_text_length": len(content or ""),
        "attachments_total": len(attachments),
        "attachments_downloaded": len(downloaded_files),
        "attachments_skipped": len(skipped_images),
    }


@mcp.tool()
def search_reports(
    keyword: str = "",
    status: str = "",
    category: str = "",
    since_id: str = "",
    limit: int = 50,
) -> dict:
    """搜索/筛选漏洞报告，支持增量拉取。

    Args:
        keyword: 搜索关键字（匹配标题、漏洞类型、提交者）
        status: 状态筛选 (pending/approved/rejected/supplement/ignored)
        category: 漏洞分类筛选（如 SQL注入, XSS, CSRF）
        since_id: 增量拉取起始报告编号。只返回 report_id 大于此值的报告。
        limit: 返回数量上限

    Returns:
        dict with filtered reports.
    """
    status_map = {
        "pending": "1", "approved": "2", "rejected": "3",
        "supplement": "4", "ignored": "5", "": "",
    }
    report_type = status_map.get(status, "")

    url = f"{BASE_URL}/admin.php?m=&c=post&a=index"
    if report_type:
        url += f"&type={report_type}"

    html = _fetch_page(url)
    rows = _parse_table_rows(html, min_cols=5)

    all_reports = []
    for cells in rows:
        r = {
            "report_id": cells[0],
            "title": cells[1] if len(cells) > 1 else "",
            "status": cells[2] if len(cells) > 2 else "",
            "submit_time": cells[3] if len(cells) > 3 else "",
            "submitter": cells[4] if len(cells) > 4 else "",
            "vuln_type": cells[5] if len(cells) > 5 else "",
            "system": cells[6] if len(cells) > 6 else "",
        }
        all_reports.append(r)

    # Filter
    if keyword:
        kw = keyword.lower()
        all_reports = [
            r for r in all_reports
            if kw in (r.get("title", "") or "").lower()
            or kw in (r.get("vuln_type", "") or "").lower()
            or kw in (r.get("submitter", "") or "").lower()
        ]
    if category:
        cl = category.lower()
        all_reports = [
            r for r in all_reports
            if cl in (r.get("vuln_type", "") or "").lower()
        ]

    if since_id and since_id.isdigit():
        all_reports = [r for r in all_reports if int(r.get("report_id", 0)) > int(since_id)]

    return {
        "reports": all_reports[:limit],
        "total_matched": len(all_reports),
        "keyword": keyword,
        "status": status,
        "category": category,
        "since_id": since_id or None,
    }


@mcp.tool()
def get_categories() -> dict:
    """获取漏洞分类层级目录树。

    返回完整的漏洞分类体系，含父子层级关系。

    Returns:
        dict with flat list and hierarchical tree.
    """
    html = _fetch_page(f"{BASE_URL}/admin.php?m=&c=category&a=index")
    rows = _parse_table_rows(html, min_cols=3)

    flat = []
    for cells in rows:
        name = cells[1]
        depth = 0
        if name.startswith("|---"):
            depth = name.count("|")
            name = name.replace("|---", "").strip()
        flat.append({
            "id": int(cells[0]),
            "name": name,
            "slug": cells[2] if len(cells) > 2 else "",
            "depth": depth,
        })

    return {
        "categories": flat,
        "total": len(flat),
        "tree": _build_tree(flat),
    }


@mcp.tool()
def get_members(page: int = 1) -> dict:
    """获取白帽子/漏洞提交者列表。

    Args:
        page: 页码

    Returns:
        dict with members list (username, email, level, status, etc.)
    """
    html = _fetch_page(f"{BASE_URL}/admin.php?m=&c=member&a=index")
    rows = _parse_table_rows(html, min_cols=9)

    members = []
    for cells in rows:
        members.append({
            "id": int(cells[0]),
            "username": cells[1],
            "email": cells[2],
            "registered_at": cells[3],
            "last_login": cells[4],
            "login_ip": cells[5],
            "level": cells[6],
            "status": cells[7],
        })

    return {
        "members": members,
        "total": len(members),
        "page": page,
    }


@mcp.tool()
def get_statistics() -> dict:
    """获取报告统计概览。

    按状态分布和漏洞分类统计报告数量。

    Returns:
        dict with status_counts and category_counts.
    """
    status_counts = {}
    category_counts = {}

    for status_name, type_val in [
        ("pending", "1"), ("approved", "2"), ("rejected", "3"),
        ("supplement", "4"), ("ignored", "5"),
    ]:
        html = _fetch_page(
            f"{BASE_URL}/admin.php?m=&c=post&a=index&type={type_val}"
        )
        rows = _parse_table_rows(html, min_cols=5)
        status_counts[status_name] = len(rows)

        for cells in rows:
            cat = cells[5] if len(cells) > 5 else "unknown"
            category_counts[cat] = category_counts.get(cat, 0) + 1

    total = sum(status_counts.values())

    # Also get ALL reports count
    html = _fetch_page(f"{BASE_URL}/admin.php?m=&c=post&a=index")
    all_rows = _parse_table_rows(html, min_cols=5)
    if len(all_rows) > total:
        total = len(all_rows)

    return {
        "total_reports": total,
        "by_status": status_counts,
        "by_category": dict(
            sorted(category_counts.items(), key=lambda x: -x[1])
        ),
    }


@mcp.tool()
def list_all_reports(since_id: str = "") -> dict:
    """获取所有类型的报告（遍历全部 5 种类型后合并），支持增量拉取。

    用于周期任务取数。自动聚合待审核/已通过/已驳回/待补充/已忽略。

    Args:
        since_id: 增量拉取起始报告编号。只返回 report_id 大于此值的报告。
                  留空返回全部。

    Returns:
        dict with all reports across all types, filtered by since_id if provided.
    """
    all_reports = []
    seen_ids: set[str] = set()
    # Only pull 审核中/待审核 (pending) reports — not approved/rejected/etc.
    type_labels = {"1": "pending"}

    # Paginate over every page so pending reports beyond the first page are
    # reachable. Stop on an empty page OR a page that adds no new ids (some
    # backends repeat the last page past the end). A hard cap prevents an
    # endless loop if the backend ever echoes page content indefinitely.
    max_pages = int(os.getenv("MCD_SRC_LIST_MAX_PAGES", "500"))
    for type_val, label in type_labels.items():
        for page in range(1, max_pages + 1):
            html = _fetch_page(
                f"{BASE_URL}/admin.php?m=&c=post&a=index&type={type_val}&p={page}"
            )
            rows = _parse_table_rows(html, min_cols=5)
            reports = _report_rows_to_dicts(rows, status_label=label)
            fresh = [
                r for r in reports if str(r.get("report_id") or "") not in seen_ids
            ]
            if not reports or not fresh:
                break
            for r in fresh:
                seen_ids.add(str(r.get("report_id") or ""))
            all_reports.extend(fresh)

    if since_id and since_id.isdigit():
        all_reports = [r for r in all_reports if int(r.get("report_id", 0)) > int(since_id)]

    return {
        "reports": all_reports,
        "total": len(all_reports),
        "since_id": since_id or None,
    }


# ═══════════════════════════════════════════════════════════
# Write Tools — SRC 平台审计回写
# ═══════════════════════════════════════════════════════════

# MCD SRC severity rank: 1=无影响 2=低危 3=中危 4=高危 5=严重
_SEVERITY_RANK_MAP = {
    "EXTREME": "5", "CRITICAL": "5", "严重": "5",
    "HIGH": "4", "高危": "4",
    "MEDIUM": "3", "中危": "3",
    "LOW": "2", "低危": "2",
    "INFORMATIONAL": "1", "INFO": "1", "提示": "1", "无影响": "1",
}

# MCD SRC repair deadline (day): 1=无影响 2=10天 3=3天 4=2天
# 映射：高危/严重=2天(4)，中危=3天(3)，低危=10天(2)，无影响=1
_DAY_RANK_MAP = {
    "EXTREME": "4", "CRITICAL": "4", "严重": "4",
    "HIGH": "4", "高危": "4",
    "MEDIUM": "3", "中危": "3",
    "LOW": "2", "低危": "2",
    "INFORMATIONAL": "1", "INFO": "1", "提示": "1", "无影响": "1",
}


def _mcd_severity_rank(action: str, severity: str | None) -> str:
    """把提案 severity 映射为 MCD SRC 风险等级 rank。

    规则：驳回/无效（type=2 已忽略）的漏洞风险等级一律回写为无影响(1)；
    无映射或缺失的等级（如 INFORMATIONAL/提示）同样属于无影响(1)，等级过低不接收。
    """
    if str(action or "").lower() == "reject":
        return "1"
    if not severity:
        return "1"
    return _SEVERITY_RANK_MAP.get(str(severity).upper(), "1")


def _mcd_repair_day(severity: str | None) -> str:
    """按提案 severity 映射 MCD SRC 修补限期 day 值。

    规则：高危/严重=2天(4)，中危=3天(3)，低危=10天(2)，无影响=1。
    与 _mcd_severity_rank 共用同一 severity 输入，保证评级与限期一致。
    """
    if not severity:
        return "1"
    return _DAY_RANK_MAP.get(str(severity).upper(), "1")


@mcp.tool()
def triage_report(
    report_id: str,
    action: str,
    points: int = 0,
    coins: int = 0,
    category_id: str = "",
    comment: str = "",
    severity: str = "",
) -> dict:
    """向 SRC 平台提交报告审核结果（通过或驳回），包含评论、奖励和审核三个步骤。

    用于周期任务验证完成后的自动回写，或人工审核后的手动回写。
    该工具被 LianSec 分类为 write 工具，需要人工确认后才实际发送。

    Args:
        report_id: SRC 平台的报告编号
        action: 审核操作 — "approve"(通过) 或 "reject"(驳回)
        points: 奖励积分（通过时使用）
        coins: 奖励金币（通过时使用）
        category_id: 修正后的漏洞分类 ID（可选，默认 7=XSS）
        comment: 审核备注，应包含每个漏洞的复核结果和证据

    Returns:
        dict with success status and SRC response
    """
    sess = _ensure_session()

    # Get review page for CSRF token
    resp = sess.get(
        f"{BASE_URL}/admin.php?m=&c=post&a=review&id={report_id}", timeout=15
    )
    token = _extract_token(resp.text)
    if not token:
        return {"success": False, "error": "无法获取 CSRF token"}

    # MCD SRC type: 2=已忽略 3=已确认
    review_type = "3" if action == "approve" else "2"

    rank = _mcd_severity_rank(action, severity)

    # Step 1: Submit review — id (GET), type (int), rank (int), token
    review_resp = sess.post(
        f"{BASE_URL}/admin.php?m=&c=post&a=review&id={report_id}",
        data={
            "type": review_type,
            "rank": rank,
            "day": _mcd_repair_day(severity),
            "token": token,
        },
        timeout=15,
        allow_redirects=False,
    )
    review_ok = review_resp.status_code == 302

    # Each POST consumes the CSRF token — re-fetch before subsequent steps.
    def _refresh_token() -> str | None:
        r = sess.get(
            f"{BASE_URL}/admin.php?m=&c=post&a=review&id={report_id}", timeout=15
        )
        new_tok = _extract_token(r.text)
        if not new_tok:
            logger.warning(
                "triage_report(%s): cannot re-extract CSRF token", report_id,
            )
        return new_tok

    # Step 2: Submit points/reward (jifen) — only if points > 0 or coins > 0
    jifen_ok = True  # skip if no bounty
    if points > 0 or coins > 0:
        new_token = _refresh_token()
        if new_token:
            token = new_token
        # The report's reward form carries the target member id in its action
        # URL: /admin.php?m=&c=post&a=jifen&uid=<member_id>. The review page's
        # three forms (review / jifen / comment) are independent — only jifen
        # needs this uid, and it must come from the jifen form action, NOT the
        # member-update link (which does not exist on this page and caused the
        # reward to be awarded to admin uid=61).
        uid_match = re.search(
            r'/admin\.php\?m=&c=post&a=jifen&uid=(\d+)',
            resp.text,
        )
        if not uid_match:
            logger.error(
                "triage_report(%s): cannot determine reward uid from jifen "
                "form action — skipping bounty to avoid mis-awarding",
                report_id,
            )
            jifen_ok = False
        else:
            uid = uid_match.group(1)
            jifen_resp = sess.post(
                f"{BASE_URL}/admin.php?m=&c=post&a=jifen&uid={uid}",
                data={
                    "jifen": str(points),
                    "jinbi": str(coins),
                    "pid": report_id,
                    "token": token,
                },
                timeout=15,
                allow_redirects=False,
            )
            jifen_ok = jifen_resp.status_code == 302

    # Step 3: Submit comment with token refresh retries
    _max_comment_len = 255
    comment_text = comment or (
        "[LianSec自动审核] 复核完成。"
        if action == "reject" else "[LianSec自动审核] 漏洞确认有效。"
    )
    if len(comment_text) > _max_comment_len:
        logger.warning(
            "triage_report(%s): truncating comment from %d to %d chars",
            report_id, len(comment_text), _max_comment_len,
        )
        comment_text = comment_text[:_max_comment_len]
    comment_ok = False
    last_comment_status = None
    last_comment_body = ""
    max_retries = 3

    for attempt in range(1, max_retries + 1):
        new_token = _refresh_token()
        if new_token:
            token = new_token
            logger.warning(
                "triage_report(%s): comment attempt %d/%d — fresh token obtained",
                report_id, attempt, max_retries,
            )
        else:
            logger.warning(
                "triage_report(%s): comment attempt %d/%d — token refresh returned None, reusing existing token",
                report_id, attempt, max_retries,
            )

        comment_resp = sess.post(
            f"{BASE_URL}/admin.php?m=&c=post&a=comment",
            data={
                "content": comment_text,
                "post_id": report_id,
                "token": token,
            },
            timeout=15,
            allow_redirects=False,
        )
        last_comment_status = comment_resp.status_code
        last_comment_body = comment_resp.text[:500]
        comment_ok = comment_resp.status_code == 200 and "添加成功" in comment_resp.text

        logger.warning(
            "triage_report(%s): comment attempt %d/%d — status=%d ok=%s",
            report_id, attempt, max_retries,
            comment_resp.status_code, comment_ok,
        )

        if comment_ok:
            break

        if attempt < max_retries:
            import time as _time
            _time.sleep(1)

    success = review_ok and jifen_ok and comment_ok

    import sys
    print(
        f"[triage_report] report={report_id} action={action} "
        f"review={review_ok} jifen={jifen_ok} comment={comment_ok} "
        f"success={success} comment_len={len(comment_text)}",
        file=sys.stderr, flush=True,
    )
    if not comment_ok:
        logger.error(
            "triage_report(%s): COMMENT FAILED after %d attempts — "
            "status=%s body=%s",
            report_id, max_retries, last_comment_status, last_comment_body,
        )
        print(
            f"[triage_report] COMMENT FAILED report={report_id} "
            f"status={last_comment_status} body={last_comment_body}",
            file=sys.stderr, flush=True,
        )

    return {
        "success": success,
        "report_id": report_id,
        "action": action,
        "points_awarded": points,
        "coins_awarded": coins,
        "comment": comment[:500],
        "steps": {
            "review": review_ok,
            "jifen": jifen_ok,
            "comment": comment_ok,
        },
    }


# ═══════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════


# ── Attachment text extraction ──

_IMAGE_EXTS = {'.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp', '.svg', '.ico'}
_ARCHIVE_EXTS = {'.zip', '.7z'}


def _find_attachment_urls(html: str) -> list[str]:
    """Find attachment file URLs in a report detail page.

    MCD SRC admin review page uses:
      <a href="/admin.php?m=&c=post&a=attachment_view&rid=N">点击下载</a>
    """
    urls = set()
    # Pattern: attachment_view download link on admin review page
    for m in re.finditer(
        r'href="(/admin\.php\?m=&c=post&a=attachment_view&rid=\d+)"', html
    ):
        urls.add(BASE_URL + m.group(1))
    return list(urls)


def _download_and_extract_text(url: str) -> str:
    """Download attachment, detect type from filename, extract text."""
    try:
        sess = _ensure_session()
        resp = sess.get(url, timeout=30)
        if resp.status_code != 200:
            logger.debug("Attachment download failed: HTTP %d for %s", resp.status_code, url[:120])
            return ""
        ct = resp.headers.get("Content-Type", "").lower()
        if 'text/html' in ct:
            logger.debug("Attachment skipped: HTML response for %s", url[:120])
            return ""
        data = resp.content
        if not data:
            return ""

        # Determine filename from Content-Disposition first, then URL path
        disp = resp.headers.get("Content-Disposition", "")
        filename = ""
        if m := re.search(r'filename[^=]*="?([^";\n]+)"?', disp, re.IGNORECASE):
            filename = m.group(1)
        if not filename:
            filename = url.split("?")[0].rsplit("/", 1)[-1]
        _, ext = os.path.splitext(filename.lower())

        if ext in _ARCHIVE_EXTS:
            return _extract_archive_text(data, ext)
        if ext == '.pdf':
            return _extract_pdf_text(data)
        if ext == '.docx':
            return _extract_docx_text(data)
        if ext == '.doc':
            return _extract_doc_text(data)
        if ext in ('.txt', '.md', '.rst', '.log', '.csv', '.json', '.xml', '.yaml', '.yml'):
            try:
                return data.decode('utf-8', errors='replace')[:50000]
            except Exception:
                return ""
        if ext in ('.html', '.htm'):
            return _strip_tags(data.decode('utf-8', errors='replace'))

        # Unknown extension — try as archive, then as plain text
        archive_text = _extract_archive_text(data, ext)
        if archive_text:
            return archive_text
        try:
            return data.decode('utf-8', errors='replace')[:50000]
        except Exception:
            return ""
    except Exception:
        logger.warning("Attachment download/extract failed for %s", url, exc_info=True)
        return ""


def _extract_archive_text(data: bytes, ext: str) -> str:
    """Extract and concatenate text from all supported files inside a ZIP/7z archive."""
    import io, zipfile, tempfile, subprocess
    text_parts = []

    def _process_file(name: str, content: bytes) -> None:
        _, fext = os.path.splitext(name.lower())
        if fext in _IMAGE_EXTS:
            return
        if fext in _ARCHIVE_EXTS:
            # Nested archive — recurse
            text_parts.append(_extract_archive_text(content, fext))
            return
        if fext not in {'.docx', '.doc', '.txt', '.html', '.htm', '.md', '.rst'}:
            return
        if fext == '.docx':
            text_parts.append(_extract_docx_text(content))
        elif fext == '.doc':
            text_parts.append(_extract_doc_text(content))
        elif fext in ('.txt', '.md', '.rst'):
            try:
                text_parts.append(content.decode('utf-8', errors='replace'))
            except Exception:
                pass
        elif fext in ('.html', '.htm'):
            try:
                text_parts.append(_strip_tags(content.decode('utf-8', errors='replace')))
            except Exception:
                pass

    try:
        if ext == '.zip':
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for name in zf.namelist():
                    if name.endswith('/'):
                        continue
                    try:
                        _process_file(name, zf.read(name))
                    except Exception:
                        continue
        elif ext == '.7z':
            with tempfile.NamedTemporaryFile(suffix='.7z', delete=False) as tmp:
                tmp.write(data)
                tmp_path = tmp.name
            try:
                result = subprocess.run(
                    ['7z', 'l', '-slt', tmp_path],
                    capture_output=True, text=True, timeout=30,
                )
                if result.returncode == 0:
                    # Extract to temp dir
                    out_dir = tempfile.mkdtemp(prefix='mcd-extract-')
                    subprocess.run(
                        ['7z', 'x', tmp_path, f'-o{out_dir}', '-y'],
                        capture_output=True, timeout=60,
                    )
                    for root, _dirs, files in os.walk(out_dir):
                        for fname in files:
                            fpath = os.path.join(root, fname)
                            try:
                                with open(fpath, 'rb') as f:
                                    _process_file(fname, f.read())
                            except Exception:
                                continue
                    import shutil
                    shutil.rmtree(out_dir, ignore_errors=True)
            except FileNotFoundError:
                logger.warning("7z command not found — .7z attachment extraction skipped (install p7zip-full)")
            finally:
                os.unlink(tmp_path)
    except Exception:
        pass

    return "\n\n".join(text_parts)[:10000]


def _extract_pdf_text(data: bytes) -> str:
    """Extract text from PDF bytes."""
    import io
    try:
        import pdfplumber
        text_parts = []
        with pdfplumber.open(io.BytesIO(data)) as pdf:
            for page in pdf.pages[:20]:  # max 20 pages
                t = page.extract_text()
                if t:
                    text_parts.append(t)
        return "\n".join(text_parts)[:10000]
    except ImportError:
        logger.warning("pdfplumber not installed — PDF attachment extraction skipped")
    except Exception as e:
        logger.warning("PDF extraction failed: %s", e)
    return ""


def _extract_docx_text(data: bytes) -> str:
    """Extract text from DOCX bytes."""
    import io
    try:
        from docx import Document
        doc = Document(io.BytesIO(data))
        return "\n".join(p.text for p in doc.paragraphs if p.text)[:10000]
    except ImportError:
        logger.warning("python-docx not installed — DOCX attachment extraction skipped")
    except Exception as e:
        logger.warning("DOCX extraction failed: %s", e)
    return ""


def _extract_doc_text(data: bytes) -> str:
    """Extract text from DOC bytes using antiword or catdoc."""
    import subprocess, tempfile
    tmp = None
    try:
        tmp = tempfile.NamedTemporaryFile(suffix='.doc', delete=False)
        tmp.write(data)
        tmp.close()

        for cmd in (['antiword', tmp.name], ['catdoc', tmp.name]):
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                if result.returncode == 0 and result.stdout.strip():
                    return result.stdout[:10000]
            except Exception:
                continue
        logger.warning("antiword/catdoc not available — DOC attachment extraction skipped")
    except Exception as e:
        logger.warning("DOC extraction failed: %s", e)
    finally:
        if tmp and os.path.exists(tmp.name):
            os.unlink(tmp.name)
    return ""


def _build_tree(flat: list[dict]) -> list[dict]:
    """Build hierarchical tree from indentation-based flat category list."""
    tree = []
    stack: list[dict] = [{"children": tree, "depth": -1}]

    for item in flat:
        node = {
            "id": item["id"],
            "name": item["name"],
            "slug": item["slug"],
            "children": [],
        }
        depth = item["depth"]

        # Pop to parent
        while stack and stack[-1]["depth"] >= depth:
            stack.pop()

        if stack:
            stack[-1]["children"].append(node)
        else:
            tree.append(node)

        stack.append({"children": node["children"], "depth": depth})

    return tree


# ═══════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════

if __name__ == "__main__":
    import argparse, os as _os
    parser = argparse.ArgumentParser(description="MCD SRC MCP Server")
    parser.add_argument("--transport", default="streamable-http",
                        choices=["stdio", "sse", "streamable-http"],
                        help="Transport (default: streamable-http)")
    parser.add_argument("--port", type=int,
                        default=int(_os.getenv("MCD_SRC_MCP_PORT", "8890")),
                        help="Listen port for HTTP transports")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind address (default: 127.0.0.1, localhost only)")
    args = parser.parse_args()

    if args.transport == "stdio":
        logger.info("Starting MCD SRC MCP server (stdio mode)")
        mcp.run(transport="stdio")
    else:
        import uvicorn
        logger.info("Starting MCD SRC MCP server on %s:%d (%s)", args.host, args.port, args.transport)
        app = mcp.streamable_http_app() if args.transport == "streamable-http" else mcp.sse_app()
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
