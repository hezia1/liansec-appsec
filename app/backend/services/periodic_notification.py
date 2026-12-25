"""Webhook notification service for periodic SRC verification tasks."""

import logging

import requests

from backend.db.models import SRCPeriodicExecution, SRCPeriodicTask
from backend.services.credential_resolver import (
    CredentialResolutionError,
    ensure_remote_http_url_safe,
)

logger = logging.getLogger(__name__)

WEBHOOK_TIMEOUT = 15


def validate_webhook_url(url: str) -> None:
    """Reject non-HTTP and local/private webhook destinations."""
    try:
        ensure_remote_http_url_safe(url)
    except CredentialResolutionError as exc:
        raise ValueError("Webhook URL must resolve to a public HTTP(S) host") from exc


def build_summary(execution: SRCPeriodicExecution) -> dict:
    """Build notification summary payload from an execution record."""
    return {
        "reports_fetched": execution.reports_fetched or 0,
        "findings_total": (execution.findings_parsed or 0),
        "verified": (execution.findings_verified or 0),
        "valid": (execution.findings_valid or 0),
        "false_positive": (execution.findings_false_positive or 0),
        "unsupported": (execution.findings_unsupported or 0),
        "failed": (getattr(execution, "findings_error", None) or 0),
        "submitted": (execution.findings_submitted or 0),
    }


def _build_common_payload(task: SRCPeriodicTask, execution: SRCPeriodicExecution) -> dict:
    summary = build_summary(execution)
    return {
        "task_name": task.name,
        "execution_id": execution.id,
        "time": execution.completed_at.isoformat() if execution.completed_at else None,
        "summary": summary,
        "status": execution.status,
        "detail_url": f"/src-reports/periodic/{task.id}/executions/{execution.id}",
    }


def send_wecom_webhook(url: str, task: SRCPeriodicTask, execution: SRCPeriodicExecution) -> bool:
    """Send notification via WeCom (企业微信) bot webhook."""
    data = _build_common_payload(task, execution)
    s = data["summary"]

    markdown_content = (
        f"## SRC 周期验证结果\n"
        f"**任务**: {data['task_name']}\n"
        f"**执行时间**: {data['time']}\n"
        f"**状态**: {data['status']}\n\n"
        f"### 验证摘要\n"
        f"- 拉取报告: {s['reports_fetched']} 个\n"
        f"- 解析漏洞: {s['findings_total']} 个\n"
        f"- 已验证: {s['verified']} 个\n"
        f"  - 有效: {s['valid']} 个\n"
        f"  - 误报: {s['false_positive']} 个\n"
        f"  - 不支持: {s['unsupported']} 个\n"
        f"  - 失败: {s['failed']} 个\n"
        f"- 已提交审计: {s['submitted']} 个\n\n"
        f"[查看详情]({data['detail_url']})"
    )

    payload = {"msgtype": "markdown", "markdown": {"content": markdown_content}}
    try:
        resp = requests.post(url, json=payload, timeout=WEBHOOK_TIMEOUT)
        if resp.status_code == 200:
            logger.info("WeCom webhook sent successfully")
            return True
        logger.warning("WeCom webhook returned %s: %s", resp.status_code, resp.text[:200])
        return False
    except requests.RequestException as e:
        logger.error("WeCom webhook failed: %s", e)
        return False


def send_feishu_webhook(url: str, task: SRCPeriodicTask, execution: SRCPeriodicExecution) -> bool:
    """Send notification via Feishu (飞书) bot webhook."""
    data = _build_common_payload(task, execution)
    s = data["summary"]

    elements = [
        {"tag": "div", "text": {"tag": "lark_md", "content": "**SRC 周期验证结果**"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"任务: {data['task_name']}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"执行时间: {data['time']}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"状态: {data['status']}"}},
        {"tag": "hr"},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"拉取报告: {s['reports_fetched']} | 解析漏洞: {s['findings_total']} | 已验证: {s['verified']}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"有效: {s['valid']} | 误报: {s['false_positive']} | 不支持: {s['unsupported']} | 失败: {s['failed']}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"已提交审计: {s['submitted']}"}},
        {"tag": "hr"},
        {"tag": "a", "text": {"tag": "lark_md", "content": "查看详情"}, "href": data["detail_url"]},
    ]

    payload = {"msg_type": "interactive", "card": {"elements": elements}}
    try:
        resp = requests.post(url, json=payload, timeout=WEBHOOK_TIMEOUT)
        if resp.status_code == 200:
            result = resp.json()
            if result.get("code") == 0:
                logger.info("Feishu webhook sent successfully")
                return True
        logger.warning("Feishu webhook returned %s: %s", resp.status_code, resp.text[:200])
        return False
    except requests.RequestException as e:
        logger.error("Feishu webhook failed: %s", e)
        return False


def send_dingtalk_webhook(url: str, task: SRCPeriodicTask, execution: SRCPeriodicExecution) -> bool:
    """Send notification via DingTalk (钉钉) bot webhook."""
    data = _build_common_payload(task, execution)
    s = data["summary"]

    markdown_text = (
        f"## SRC 周期验证结果\n\n"
        f"**任务**: {data['task_name']}\n\n"
        f"**执行时间**: {data['time']}\n\n"
        f"**状态**: {data['status']}\n\n"
        f"---\n\n"
        f"### 验证摘要\n\n"
        f"- 拉取报告: {s['reports_fetched']} 个\n\n"
        f"- 解析漏洞: {s['findings_total']} 个\n\n"
        f"- 已验证: {s['verified']} 个\n\n"
        f"  - 有效: {s['valid']} 个\n\n"
        f"  - 误报: {s['false_positive']} 个\n\n"
        f"  - 不支持: {s['unsupported']} 个\n\n"
        f"  - 失败: {s['failed']} 个\n\n"
        f"- 已提交审计: {s['submitted']} 个\n\n"
        f"---\n\n"
        f"[查看详情]({data['detail_url']})"
    )

    payload = {"msgtype": "markdown", "markdown": {"title": "SRC周期验证结果", "text": markdown_text}}
    try:
        resp = requests.post(url, json=payload, timeout=WEBHOOK_TIMEOUT)
        if resp.status_code == 200:
            logger.info("DingTalk webhook sent successfully")
            return True
        logger.warning("DingTalk webhook returned %s: %s", resp.status_code, resp.text[:200])
        return False
    except requests.RequestException as e:
        logger.error("DingTalk webhook failed: %s", e)
        return False


def send_custom_webhook(url: str, task: SRCPeriodicTask, execution: SRCPeriodicExecution) -> bool:
    """Send notification via custom webhook — posts the summary JSON payload."""
    data = _build_common_payload(task, execution)
    try:
        resp = requests.post(url, json=data, timeout=WEBHOOK_TIMEOUT)
        if resp.status_code < 400:
            logger.info("Custom webhook sent successfully (status=%s)", resp.status_code)
            return True
        logger.warning("Custom webhook returned %s: %s", resp.status_code, resp.text[:200])
        return False
    except requests.RequestException as e:
        logger.error("Custom webhook failed: %s", e)
        return False


_WEBHOOK_SENDERS = {
    "wecom": send_wecom_webhook,
    "feishu": send_feishu_webhook,
    "dingtalk": send_dingtalk_webhook,
    "custom": send_custom_webhook,
}


def send_notification(task: SRCPeriodicTask, execution: SRCPeriodicExecution) -> bool:
    """Send execution digest notification. Returns True on success.

    Digest is opt-in via notify_config.digest (default off) — event-driven
    alerts (see notify_* functions below) are the primary channel now.
    Notification failures are logged but do not propagate — the execution
    continues regardless of delivery status.
    """
    if not task.webhook_type or not task.webhook_url:
        logger.info("No webhook configured for periodic task %s", task.id)
        return True

    if not get_notify_config(task)["digest"]:
        logger.info(
            "Digest notification disabled for task %s (event alerts only)",
            task.id,
        )
        return True

    sender = _WEBHOOK_SENDERS.get(task.webhook_type)
    if not sender:
        logger.warning("Unknown webhook type '%s' for task %s", task.webhook_type, task.id)
        return False

    try:
        validate_webhook_url(task.webhook_url)
        success = sender(task.webhook_url, task, execution)
        return success
    except ValueError as exc:
        logger.warning("Blocked unsafe webhook for task %s: %s", task.id, exc)
        return False
    except Exception:
        logger.exception("Unexpected error sending notification for task %s", task.id)
        return False


# ---------------------------------------------------------------------------
# Event-driven alerts
# ---------------------------------------------------------------------------

DEFAULT_NOTIFY_EVENTS = {
    "empty_report": True,
    "unsupported": True,
    "credential_missing": True,
}
DEFAULT_SEVERITY_LEVELS = [
    "严重", "CRITICAL", "EXTREME", "高危", "HIGH",
]


def get_notify_config(task: SRCPeriodicTask) -> dict:
    """Read task notify_config with defaults applied."""
    raw = getattr(task, "notify_config", None) or {}
    events = dict(DEFAULT_NOTIFY_EVENTS)
    events.update(raw.get("events") or {})
    levels = raw.get("severity_levels")
    if levels is None:
        levels = list(DEFAULT_SEVERITY_LEVELS)
    try:
        threshold = float(raw["report_bounty_threshold"])
    except (KeyError, TypeError, ValueError):
        threshold = None
    return {
        "events": events,
        "severity_levels": [str(level).strip() for level in levels if str(level).strip()],
        "report_bounty_threshold": threshold,
        "digest": bool(raw.get("digest", False)),
    }


_SEVERITY_CANONICAL = {
    "严重": "critical",
    "critical": "critical",
    "extreme": "critical",
    "高危": "high",
    "high": "high",
    "中危": "medium",
    "medium": "medium",
    "低危": "low",
    "low": "low",
}


def severity_matches(severity: str | None, levels: list[str]) -> bool:
    """Match a finding severity against configured alert levels.

    中文/英文别名与大小写归一后比较（严重==CRITICAL==critical）。
    """
    if not severity:
        return False
    target = _SEVERITY_CANONICAL.get(str(severity).strip().lower())
    if target is None:
        return False
    for level in levels:
        if _SEVERITY_CANONICAL.get(str(level).strip().lower()) == target:
            return True
    return False


def _detail_url(path: str) -> str:
    """Absolute detail URL when a public base URL is configured."""
    from backend.core.config import get_setting

    base = str(get_setting("platform_public_base_url", "") or "").strip().rstrip("/")
    return f"{base}{path}" if base else path


def dispatch_event(task: SRCPeriodicTask, event: dict) -> bool:
    """Send one event alert via the configured webhook channel."""
    if not task.webhook_type or not task.webhook_url:
        return False
    sender = _EVENT_SENDERS.get(task.webhook_type)
    if not sender:
        logger.warning(
            "Unknown webhook type '%s' for event alert, task %s",
            task.webhook_type,
            task.id,
        )
        return False
    try:
        validate_webhook_url(task.webhook_url)
        return sender(task.webhook_url, task, event)
    except ValueError as exc:
        logger.warning("Blocked unsafe event webhook for task %s: %s", task.id, exc)
        return False
    except Exception:
        logger.exception(
            "Unexpected error sending event alert for task %s", task.id
        )
        return False


def _event_markdown(event: dict) -> str:
    lines = [f"## {event['title']}", f"**任务**: {event['task_name']}", ""]
    for line in event.get("lines", []):
        lines.append(f"- {line}")
    if event.get("detail_url"):
        lines.append("")
        lines.append(f"[查看详情]({event['detail_url']})")
    return "\n".join(lines)


def _send_event_wecom(url: str, task: SRCPeriodicTask, event: dict) -> bool:
    payload = {"msgtype": "markdown", "markdown": {"content": _event_markdown(event)}}
    resp = requests.post(url, json=payload, timeout=WEBHOOK_TIMEOUT)
    if resp.status_code == 200:
        return True
    logger.warning("WeCom event alert returned %s: %s", resp.status_code, resp.text[:200])
    return False


def _send_event_dingtalk(url: str, task: SRCPeriodicTask, event: dict) -> bool:
    payload = {
        "msgtype": "markdown",
        "markdown": {"title": event["title"], "text": _event_markdown(event)},
    }
    resp = requests.post(url, json=payload, timeout=WEBHOOK_TIMEOUT)
    if resp.status_code == 200:
        return True
    logger.warning("DingTalk event alert returned %s: %s", resp.status_code, resp.text[:200])
    return False


def _send_event_feishu(url: str, task: SRCPeriodicTask, event: dict) -> bool:
    elements = [
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**{event['title']}**"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"任务: {event['task_name']}"}},
        {"tag": "hr"},
    ]
    for line in event.get("lines", []):
        elements.append(
            {"tag": "div", "text": {"tag": "lark_md", "content": line}}
        )
    if event.get("detail_url"):
        elements.append({"tag": "hr"})
        elements.append(
            {
                "tag": "a",
                "text": {"tag": "lark_md", "content": "查看详情"},
                "href": event["detail_url"],
            }
        )
    payload = {"msg_type": "interactive", "card": {"elements": elements}}
    resp = requests.post(url, json=payload, timeout=WEBHOOK_TIMEOUT)
    if resp.status_code == 200 and resp.json().get("code") == 0:
        return True
    logger.warning("Feishu event alert failed: %s", resp.text[:200])
    return False


def _send_event_custom(url: str, task: SRCPeriodicTask, event: dict) -> bool:
    resp = requests.post(url, json=event, timeout=WEBHOOK_TIMEOUT)
    if resp.status_code < 400:
        return True
    logger.warning("Custom event alert returned %s: %s", resp.status_code, resp.text[:200])
    return False


_EVENT_SENDERS = {
    "wecom": _send_event_wecom,
    "feishu": _send_event_feishu,
    "dingtalk": _send_event_dingtalk,
    "custom": _send_event_custom,
}


def _base_event(task: SRCPeriodicTask, title: str) -> dict:
    return {"title": title, "task_name": task.name, "lines": [], "detail_url": None}


def _report_ref(report) -> str:
    external = getattr(report, "external_id", None)
    title = getattr(report, "external_title", None) or getattr(report, "filename", None) or ""
    ref = f"报告 #{report.id}"
    if external:
        ref += f"（平台 ID {external}）"
    if title:
        ref += f" {str(title)[:40]}"
    return ref


def notify_report_empty(task: SRCPeriodicTask, report, reason: str) -> bool:
    """事件：报告解析漏洞数为 0（含空内容/解析失败/无漏洞）。"""
    config = get_notify_config(task)
    if not config["events"].get("empty_report", False):
        return False
    event = _base_event(task, "SRC 告警：报告解析漏洞数为 0")
    raw_len = len(report.raw_text or "")
    event["lines"] = [
        _report_ref(report),
        f"原因: {reason}",
        f"正文长度: {raw_len} 字符",
    ]
    event["detail_url"] = _detail_url(f"/src-reports/{report.id}")
    return dispatch_event(task, event)


def notify_finding_severity(task: SRCPeriodicTask, finding) -> bool:
    """事件：漏洞级别命中勾选的告警级别（单漏洞即时触发）。"""
    config = get_notify_config(task)
    if not config["severity_levels"]:
        return False
    if not severity_matches(finding.severity, config["severity_levels"]):
        return False
    event = _base_event(task, f"SRC 告警：解析出 {finding.severity} 漏洞")
    event["lines"] = [
        f"漏洞: {str(finding.title or '')[:60]}",
        f"级别: {finding.severity}",
        f"目标: {finding.target_url or '-'}",
        f"类型: {finding.vuln_type or '-'}",
        _report_ref(finding.report),
    ]
    event["detail_url"] = _detail_url(f"/src-reports/{finding.report_id}")
    return dispatch_event(task, event)


def notify_finding_unsupported(task: SRCPeriodicTask, finding, reason: str | None = None) -> bool:
    """事件：漏洞被判定为不支持自动验证（单漏洞即时触发）。"""
    config = get_notify_config(task)
    if not config["events"].get("unsupported", False):
        return False
    event = _base_event(task, "SRC 告警：漏洞不支持自动验证")
    event["lines"] = [
        f"漏洞: {str(finding.title or '')[:60]}",
        f"级别: {finding.severity or '-'}",
        f"目标: {finding.target_url or '-'}",
        f"原因: {reason or '无法自动构建验证用例'}",
        _report_ref(finding.report),
    ]
    event["detail_url"] = _detail_url(f"/src-reports/{finding.report_id}")
    return dispatch_event(task, event)


def notify_finding_credential_missing(task: SRCPeriodicTask, finding) -> bool:
    """事件：漏洞验证需要额外凭证（流水线暂停时即时触发）。"""
    config = get_notify_config(task)
    if not config["events"].get("credential_missing", False):
        return False
    event = _base_event(task, "SRC 告警：漏洞验证需要额外凭证")
    event["lines"] = [
        f"漏洞: {str(finding.title or '')[:60]}",
        f"目标: {finding.target_url or '-'}",
        "流水线已暂停等待补充凭证，请前往平台处理",
        _report_ref(finding.report),
    ]
    event["detail_url"] = _detail_url(f"/src-reports/{finding.report_id}")
    return dispatch_event(task, event)


def notify_report_bounty_threshold(task: SRCPeriodicTask, report, total_amount, items) -> bool:
    """事件：单报告赏金合计达到阈值（报告评估完成后触发）。

    ``items``: [(finding_title, severity, amount), ...]
    """
    config = get_notify_config(task)
    threshold = config["report_bounty_threshold"]
    if threshold is None:
        return False
    try:
        total = float(total_amount)
    except (TypeError, ValueError):
        return False
    if total < threshold:
        return False
    event = _base_event(task, "SRC 告警：单报告赏金达到阈值")
    event["lines"] = [
        _report_ref(report),
        f"赏金合计: {total:.2f}（阈值 {threshold:.2f}）",
        f"漏洞数: {len(items)}",
    ]
    for title, severity, amount in items[:10]:
        event["lines"].append(
            f"- [{severity}] {str(title)[:40]}: {float(amount):.2f}"
        )
    if len(items) > 10:
        event["lines"].append(f"...等共 {len(items)} 项")
    event["detail_url"] = _detail_url(f"/src-reports/{report.id}")
    return dispatch_event(task, event)
