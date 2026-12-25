"""Durable idempotent delivery outbox for terminal scan effects."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from datetime import datetime
from typing import Callable, Iterable

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from backend.core.config import get_setting
from backend.core.database import SessionLocal
from backend.db.models import Project, ScanEffectDelivery, ScanPolicy, ScanTask

logger = logging.getLogger(__name__)

EFFECT_PR_GATE = "pr_gate"
EFFECT_PR_COMMENT = "pr_comment"
EFFECT_CALLBACK = "callback"
EFFECT_LARK = "lark"
DELIVERABLE_EFFECT_STATUSES = ("pending", "failed")
SUPPORTED_EFFECTS = {
    EFFECT_PR_GATE,
    EFFECT_PR_COMMENT,
    EFFECT_CALLBACK,
    EFFECT_LARK,
}


def _bounded_int_setting(key: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def _json_digest(value: dict) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def _callback_hash(callback_url: str | None) -> str:
    if not callback_url:
        return ""
    return hashlib.sha256(str(callback_url).encode()).hexdigest()


def _load_scan_config(task: ScanTask) -> dict:
    try:
        value = json.loads(task.scan_config or "{}")
    except (TypeError, ValueError):
        value = {}
    return value if isinstance(value, dict) else {}


def _store_scan_config(task: ScanTask, config: dict) -> None:
    task.scan_config = json.dumps(config, ensure_ascii=False)


def _sanitize_finding(finding: dict | object) -> dict:
    if isinstance(finding, dict):
        getter = finding.get
    else:
        getter = lambda key, default=None: getattr(finding, key, default)
    return {
        "title": str(getter("title", "") or "Finding")[:500],
        "severity": str(getter("severity", "INFO") or "INFO").upper(),
        "file_path": str(getter("file_path", "") or "")[:500],
        "line_number": getter("line_number", None),
        "lifecycle_status": str(
            getter("lifecycle_status", "")
            or getter("status", "")
            or ""
        )[:40],
    }


def _sanitize_summary(summary: dict | None) -> dict:
    allowed = {
        "total",
        "critical",
        "high",
        "medium",
        "low",
        "info",
        "active_total",
        "fixed",
        "still_open",
        "needs_review",
        "retest",
        "status",
        "message",
    }
    result: dict = {}
    for key, value in (summary or {}).items():
        if key not in allowed:
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            result[key] = value
    return result


def _default_effect_types(
    *,
    task: ScanTask,
    notify: dict | None,
    callback_url: str | None,
) -> tuple[str, ...]:
    effects: list[str] = []
    if task.trigger_type == "pr_webhook" and task.commit_sha:
        effects.append(EFFECT_PR_GATE)
    notify = notify if isinstance(notify, dict) else {}
    if any(k in notify for k in ("github_pr", "gitlab_mr", "bitbucket_pr")):
        effects.append(EFFECT_PR_COMMENT)
    if notify.get("lark_webhook"):
        effects.append(EFFECT_LARK)
    if callback_url:
        effects.append(EFFECT_CALLBACK)
    return tuple(effects)


def _secret_free_notify(notify: dict) -> dict:
    safe_notify: dict = {}
    for key in ("github_pr", "gitlab_mr", "bitbucket_pr"):
        value = notify.get(key)
        if isinstance(value, dict):
            safe_notify[key] = dict(value)
    lark_webhook = notify.get("lark_webhook")
    if lark_webhook:
        safe_notify["lark_webhook_hash"] = _callback_hash(lark_webhook)
    return safe_notify


def _current_task_notify(task: ScanTask) -> dict:
    config = _load_scan_config(task)
    notify = config.get("notify")
    return notify if isinstance(notify, dict) else {}


def _build_projection(
    task: ScanTask,
    *,
    findings: list[dict],
    summary: dict,
    notify: dict | None,
    callback_url: str | None,
    effect_types: Iterable[str] | None,
) -> dict:
    notify = notify if isinstance(notify, dict) else {}
    safe_notify = _secret_free_notify(notify)
    selected = list(
        effect_types
        or _default_effect_types(
            task=task,
            notify=notify,
            callback_url=callback_url,
        )
    )
    selected = [effect for effect in selected if effect in SUPPORTED_EFFECTS]
    payload = {
        "version": 1,
        "scan_task_id": int(task.id),
        "status": str(task.status or ""),
        "summary": _sanitize_summary(summary),
        "findings": [_sanitize_finding(f) for f in findings[:200]],
    }
    target = {
        "version": 1,
        "provider": str(task.pr_source or ""),
        "project_id": task.project_id,
        "branch": str(task.branch or ""),
        "base_branch": str(task.base_branch or ""),
        "commit_sha": str(task.commit_sha or ""),
        "pr_id": str(task.pr_id or ""),
        "notify": safe_notify,
        "callback_url_hash": _callback_hash(callback_url),
    }
    return {
        "version": 1,
        "effect_types": selected,
        "payload": payload,
        "target": target,
    }


def _idempotency_key(task_id: int, effect_type: str) -> str:
    return f"liansec-scan-{task_id}-{effect_type}"


def _get_or_create_effect(
    db: Session,
    *,
    task_id: int,
    effect_type: str,
    payload: dict,
    target: dict,
) -> ScanEffectDelivery:
    existing = (
        db.query(ScanEffectDelivery)
        .filter_by(scan_task_id=task_id, effect_type=effect_type)
        .first()
    )
    if existing:
        return existing
    row = ScanEffectDelivery(
        scan_task_id=task_id,
        effect_type=effect_type,
        idempotency_key=_idempotency_key(task_id, effect_type),
        payload_json=payload,
        target_json=target,
        payload_hash=_json_digest(payload),
        status="pending",
        attempt_count=0,
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        row = (
            db.query(ScanEffectDelivery)
            .filter_by(scan_task_id=task_id, effect_type=effect_type)
            .one()
        )
    return row


def enqueue_scan_effects(
    db: Session,
    task: ScanTask,
    *,
    findings: list[dict],
    summary: dict,
    notify: dict | None = None,
    callback_url: str | None = None,
    effect_types: Iterable[str] | None = None,
) -> list[ScanEffectDelivery]:
    """Freeze delivery data and create idempotent pending outbox rows."""

    projection = _build_projection(
        task,
        findings=findings,
        summary=summary,
        notify=notify,
        callback_url=callback_url,
        effect_types=effect_types,
    )
    config = _load_scan_config(task)
    config["sast_delivery_projection"] = projection
    _store_scan_config(task, config)
    rows: list[ScanEffectDelivery] = []
    for effect_type in projection["effect_types"]:
        rows.append(
            _get_or_create_effect(
                db,
                task_id=task.id,
                effect_type=effect_type,
                payload=projection["payload"],
                target=projection["target"],
            )
        )
    return rows


def ensure_terminal_scan_effects(
    db: Session,
    task_id: int,
) -> list[ScanEffectDelivery]:
    """Recreate missing pending effect rows from the frozen terminal projection."""

    task = db.query(ScanTask).filter_by(id=task_id).first()
    if not task or task.status not in {"completed", "completed_partial", "failed", "timeout"}:
        return []
    config = _load_scan_config(task)
    projection = config.get("sast_delivery_projection")
    if not isinstance(projection, dict) or projection.get("version") != 1:
        return []
    payload = dict(projection.get("payload") or {})
    target = dict(projection.get("target") or {})
    payload["scan_task_id"] = task.id
    rows: list[ScanEffectDelivery] = []
    for effect_type in projection.get("effect_types") or []:
        if effect_type not in SUPPORTED_EFFECTS:
            continue
        rows.append(
            _get_or_create_effect(
                db,
                task_id=task.id,
                effect_type=effect_type,
                payload=payload,
                target=target,
            )
        )
    return rows


def dispatch_pending_scan_effects(task_id: int) -> list[dict]:
    """Dispatch all non-completed effects for a terminal task to workers."""

    db = SessionLocal()
    try:
        ensure_terminal_scan_effects(db, task_id)
        db.commit()
        rows = (
            db.query(ScanEffectDelivery)
            .filter(
                ScanEffectDelivery.scan_task_id == task_id,
                ScanEffectDelivery.status.in_(("pending", "failed")),
            )
            .all()
        )
        ids = [row.id for row in rows]
    finally:
        db.close()
    results: list[dict] = []
    for effect_id in ids:
        try:
            from backend.tasks.scan_effect_task import deliver_scan_effect_task

            deliver_scan_effect_task.delay(effect_id)
            results.append({"status": "dispatched", "effect_id": effect_id})
        except Exception as exc:
            logger.error(
                "failed to dispatch scan effect %s: %s",
                effect_id,
                exc,
                exc_info=True,
            )
            results.append({
                "status": "dispatch_failed",
                "effect_id": effect_id,
                "error": str(exc),
            })
    return results


def _verify_payload_hash(row: ScanEffectDelivery) -> None:
    digest = _json_digest(row.payload_json)
    if digest != row.payload_hash:
        raise ValueError("scan effect payload hash mismatch")


async def _deliver_async(
    db: Session,
    row: ScanEffectDelivery,
    task: ScanTask,
    project: Project | None,
) -> str:
    payload = row.payload_json
    target = row.target_json or {}
    findings = payload.get("findings") or []
    summary = payload.get("summary") or {}

    if row.effect_type == EFFECT_PR_GATE:
        from backend.services import pr_gate

        policy = db.query(ScanPolicy).filter_by(project_id=task.project_id).first()
        if not policy or not policy.severity_threshold:
            return "skipped:no_policy"
        gate_result = await pr_gate.evaluate_pr_gate(task, findings, policy)
        ok = await pr_gate.set_build_status(
            task,
            gate_result["passed"],
            gate_result["reason"],
        )
        if not ok:
            raise ValueError("PR gate delivery returned failure")
        return "completed:pr_gate"

    if row.effect_type == EFFECT_CALLBACK:
        from backend.services import notification

        expected_hash = target.get("callback_url_hash") or ""
        if expected_hash != _callback_hash(task.callback_url):
            raise ValueError("callback URL changed after delivery projection")
        ok = await notification.send_callback(
            task.callback_url or "",
            task.id,
            payload.get("status") or task.status or "",
            summary,
        )
        if not ok:
            raise ValueError("callback delivery returned failure")
        return "completed:callback"

    notify = target.get("notify") if isinstance(target.get("notify"), dict) else {}
    if row.effect_type == EFFECT_PR_COMMENT:
        from backend.services import notification

        comment = notification.format_findings_as_markdown(findings, summary, task.id)
        if notify.get("github_pr"):
            cfg = notify["github_pr"]
            ok = await notification.post_github_pr_comment(
                owner=cfg.get("owner", ""),
                repo=cfg.get("repo", ""),
                pr_number=str(cfg.get("pr_number", "")),
                comment_text=comment,
            )
            if not ok:
                raise ValueError("github PR comment delivery returned failure")
            return "completed:github_pr"
        if notify.get("gitlab_mr"):
            cfg = notify["gitlab_mr"]
            ok = await notification.post_gitlab_mr_note(
                project_id=cfg.get("project_id", 0),
                mr_iid=str(cfg.get("mr_iid", "")),
                note_text=comment,
            )
            if not ok:
                raise ValueError("gitlab MR note delivery returned failure")
            return "completed:gitlab_mr"
        if notify.get("bitbucket_pr"):
            cfg = notify["bitbucket_pr"]
            ok = await notification.post_bitbucket_pr_comment(
                project_key=cfg.get("project_key", ""),
                repo_slug=cfg.get("repo_slug", ""),
                pr_id=str(cfg.get("pr_id", "")),
                comment_text=comment,
            )
            if not ok:
                raise ValueError("bitbucket PR comment delivery returned failure")
            return "completed:bitbucket_pr"
        return "skipped:no_pr_notify"

    if row.effect_type == EFFECT_LARK:
        from backend.services import notification

        current_notify = _current_task_notify(task)
        webhook_url = current_notify.get("lark_webhook") or ""
        expected_hash = notify.get("lark_webhook_hash") or ""
        if not webhook_url or expected_hash != _callback_hash(webhook_url):
            raise ValueError("lark webhook changed after delivery projection")
        ok = await notification.send_lark_notification(
            webhook_url=webhook_url,
            scan_id=task.id,
            summary=summary,
            project_name=project.name if project else "",
        )
        if not ok:
            raise ValueError("lark delivery returned failure")
        return "completed:lark"

    raise ValueError(f"unsupported effect type: {row.effect_type}")


def deliver_scan_effect(
    effect_id: int,
    *,
    session_factory: Callable[[], Session] | sessionmaker = SessionLocal,
) -> dict:
    """Claim and deliver one effect row. Completed rows are never resent."""

    db = session_factory()
    close_db = session_factory is SessionLocal
    try:
        row = db.query(ScanEffectDelivery).filter_by(id=effect_id).first()
        if not row:
            return {"status": "missing", "effect_id": effect_id}
        if row.status == "completed":
            return {"status": "already_completed", "effect_id": effect_id}
        if row.status not in DELIVERABLE_EFFECT_STATUSES:
            return {"status": "in_progress", "effect_id": effect_id}
        max_attempts = _bounded_int_setting("scan_effect_max_attempts", 5, 1, 20)
        if row.attempt_count >= max_attempts:
            return {"status": "attempt_limit", "effect_id": effect_id}
        _verify_payload_hash(row)
        claimed = (
            db.query(ScanEffectDelivery)
            .filter(
                ScanEffectDelivery.id == effect_id,
                ScanEffectDelivery.status.in_(DELIVERABLE_EFFECT_STATUSES),
                ScanEffectDelivery.attempt_count < max_attempts,
            )
            .update(
                {
                    "status": "sending",
                    "attempt_count": ScanEffectDelivery.attempt_count + 1,
                    "updated_at": datetime.utcnow(),
                },
                synchronize_session=False,
            )
        )
        db.commit()
        if claimed != 1:
            return {"status": "in_progress", "effect_id": effect_id}
        row = db.query(ScanEffectDelivery).filter_by(id=effect_id).first()
        if not row:
            return {"status": "missing", "effect_id": effect_id}

        task = db.query(ScanTask).filter_by(id=row.scan_task_id).first()
        if not task:
            raise ValueError("scan task missing for effect")
        project = db.query(Project).filter_by(id=task.project_id).first()
        external_ref = asyncio.run(_deliver_async(db, row, task, project))
        row.status = "completed"
        row.external_ref = external_ref
        row.last_error = None
        row.updated_at = datetime.utcnow()
        db.commit()
        return {"status": "completed", "effect_id": effect_id}
    except Exception as exc:
        try:
            if "row" in locals() and row:
                row.status = "failed"
                row.last_error = str(exc)[:2000]
                row.updated_at = datetime.utcnow()
                db.commit()
            else:
                db.rollback()
        except Exception:
            db.rollback()
        logger.error("scan effect delivery failed: %s", exc, exc_info=True)
        return {"status": "failed", "effect_id": effect_id, "error": str(exc)}
    finally:
        if close_db:
            db.close()


def recover_scan_effect_deliveries() -> int:
    """Recover pending/stale effect rows by dispatching Celery tasks."""

    stale_seconds = _bounded_int_setting("scan_effect_stale_seconds", 300, 30, 86400)
    max_attempts = _bounded_int_setting("scan_effect_max_attempts", 5, 1, 20)
    now = datetime.utcnow()
    cutoff = now.timestamp() - stale_seconds
    db = SessionLocal()
    try:
        rows = (
            db.query(ScanEffectDelivery)
            .filter(
                ScanEffectDelivery.status.in_(("pending", "failed", "sending")),
                ScanEffectDelivery.attempt_count < max_attempts,
            )
            .all()
        )
        effect_ids = []
        for row in rows:
            updated_ts = (row.updated_at or row.created_at or now).timestamp()
            if row.status == "sending" and updated_ts > cutoff:
                continue
            if row.status == "sending":
                row.status = "failed"
                row.last_error = "stale sending delivery recovered for retry"
                row.updated_at = now
            effect_ids.append(row.id)
        db.commit()
    finally:
        db.close()

    dispatched = 0
    for effect_id in effect_ids:
        try:
            from backend.tasks.scan_effect_task import deliver_scan_effect_task

            deliver_scan_effect_task.delay(effect_id)
            dispatched += 1
        except Exception:
            logger.error("failed to dispatch scan effect %s", effect_id, exc_info=True)
    return dispatched
