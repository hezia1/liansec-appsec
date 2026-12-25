"""SRC external action draft and send workflow.

The schema is introduced by the SRC MCP ingestion migration. This service
keeps table access local and defensive while the feature evolves.
"""

from __future__ import annotations

import asyncio
import copy
import re
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

from sqlalchemy import and_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.core.audit import audit_logger
from backend.core.config import get_setting
from backend.db.models import (
    BountyEvaluation,
    CredentialProfile,
    SRCExternalAction,
    SRCPeriodicExecution,
    SRCPeriodicTask,
    SRCReport,
    SRCReportFinding,
    SystemSetting,
    User,
)
from backend.services.src_mcp_profiles import (
    SRCMCPProfileAccessError,
    SRCMCPProfileError,
    resolve_src_mcp_runtime_config,
)

_actions = SRCExternalAction.__table__


class ExternalOutcomeUnknown(RuntimeError):
    """Raised when the provider may have accepted a writeback request."""


def create_external_action_drafts(
    db: Session,
    task: SRCPeriodicTask,
    execution: SRCPeriodicExecution | None,
    *,
    findings: list[SRCReportFinding] | None = None,
) -> int:
    """Create/update draft external actions for findings awaiting writeback."""
    _ensure_table(db)
    if findings is None:
        findings = (
            db.query(SRCReportFinding)
            .filter_by(periodic_execution_id=execution.id)
            .filter(
                SRCReportFinding.periodic_status.in_(
                    ("已验证", "verified", "pending_submit")
                )
            )
            .all()
        )
    if not findings:
        return 0

    report_map = _report_map(db, findings)
    evaluation_map = _evaluation_map(db, findings)
    profile = _profile_for_task(db, task)
    now = _utcnow()
    drafted = 0

    by_report: dict[int, list[SRCReportFinding]] = {}
    for finding in findings:
        by_report.setdefault(finding.report_id, []).append(finding)

    for report_id, report_findings in by_report.items():
        report = report_map.get(report_id)
        if not report:
            continue
        if len(report_findings) == 1:
            primary_finding = report_findings[0]
            proposal = _build_proposal(
                primary_finding,
                evaluation_map.get(primary_finding.id),
            )
        else:
            primary_finding = report_findings[0]
            proposal = _build_aggregated_proposal(
                report_findings,
                evaluation_map,
            )
            proposal["report_id"] = report.external_id

        idempotency_key = (
            f"src-action-{task.id}-{report.external_id or report.id}-report-triage"
        )
        values = {
            "periodic_task_id": task.id,
            "periodic_execution_id": execution.id if execution else None,
            "report_id": report.id,
            "finding_id": primary_finding.id,
            "action_type": "triage",
            "status": "draft",
            "proposal_json": proposal,
            "approved_json": None,
            "mcp_tool_name": "triage_report",
            "mcp_tool_arguments_redacted": proposal,
            "credential_profile_id": getattr(
                task,
                "mcp_credential_profile_id",
                None,
            ),
            "credential_profile_updated_at": (
                profile.updated_at if profile else None
            ),
            "mcp_server_name": getattr(task, "mcp_server_name", None),
            "tool_schema_digest": "sha256:unknown",
            "external_report_id": report.external_id,
            "dry_run": True,
            "idempotency_key": idempotency_key,
            "external_action_id": None,
            "mcp_execution_result": None,
            "error_message": None,
            "created_by": task.created_by,
            "updated_at": now,
        }
        try:
            existing = db.execute(
                select(_actions.c.id, _actions.c.status).where(
                    _actions.c.idempotency_key == idempotency_key
                )
            ).first()
            if existing:
                if existing.status in ("sent", "sending"):
                    continue
                db.execute(
                    _actions.update()
                    .where(_actions.c.id == existing.id)
                    .where(_actions.c.status.notin_(("sent", "sending")))
                    .values(**values)
                )
                action_id = existing.id
            else:
                result = db.execute(
                    _actions.insert().values(**values, created_at=now)
                )
                action_id = result.inserted_primary_key[0]
            db.commit()
        except IntegrityError:
            db.rollback()
            existing = db.execute(
                select(_actions.c.id).where(
                    _actions.c.idempotency_key == idempotency_key
                )
            ).first()
            if not existing:
                raise
            db.execute(
                _actions.update()
                .where(_actions.c.id == existing.id)
                .where(_actions.c.status.notin_(("sent", "sending")))
                .values(**values)
            )
            action_id = existing.id
            db.commit()
        _audit_transition(
            "draft",
            action_id=action_id,
            user_id=task.created_by,
            task_id=task.id,
            report_id=report.id,
            finding_id=primary_finding.id,
        )
        drafted += 1

    return drafted


def list_external_actions(
    db: Session,
    *,
    periodic_execution_id: int | None = None,
    periodic_task_id: int | None = None,
    report_id: int | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    _ensure_table(db)
    query = select(_actions)
    conditions = []
    if periodic_execution_id is not None:
        conditions.append(
            _actions.c.periodic_execution_id == periodic_execution_id
        )
    if periodic_task_id is not None:
        conditions.append(_actions.c.periodic_task_id == periodic_task_id)
    if report_id is not None:
        conditions.append(_actions.c.report_id == report_id)
    if status is not None:
        conditions.append(_actions.c.status == status)
    if conditions:
        query = query.where(and_(*conditions))
    query = query.order_by(_actions.c.id.asc())
    return [_row_to_dict(row._mapping) for row in db.execute(query).all()]


def update_external_action(
    db: Session,
    action_id: int,
    *,
    proposal_json: dict | None = None,
    status: str | None = None,
    user=None,
) -> dict[str, Any]:
    _ensure_table(db)
    action = get_external_action(db, action_id)
    if not action:
        raise ValueError("External action not found")
    if action["status"] not in ("draft", "approved"):
        raise ValueError("Only draft or approved actions can be edited")
    values: dict[str, Any] = {"updated_at": _utcnow()}
    if proposal_json is not None:
        values["proposal_json"] = proposal_json
    if status is not None:
        if status not in ("draft", "approved"):
            raise ValueError("status must be draft or approved")
        values["status"] = status
        if status == "approved":
            values["approved_by"] = getattr(user, "id", None)
            values["approved_at"] = _utcnow()
    result = db.execute(
        _actions.update()
        .where(_actions.c.id == action_id)
        .where(_actions.c.status.notin_(("sent", "sending")))
        .values(**values)
    )
    if result.rowcount != 1:
        db.rollback()
        current = get_external_action(db, action_id)
        current_status = current.get("status") if current else "missing"
        raise ValueError(f"Action is {current_status}")
    db.commit()
    updated = get_external_action(db, action_id)
    if status == "approved":
        _audit_transition(
            "approve",
            action=updated,
            user=user,
        )
    return updated


def cancel_external_action(
    db: Session,
    action_id: int,
    *,
    user=None,
) -> dict[str, Any]:
    _ensure_table(db)
    action = get_external_action(db, action_id)
    if not action:
        raise ValueError("External action not found")
    if action["status"] in ("sent", "sending"):
        raise ValueError(
            f"{action['status'].title()} actions cannot be cancelled"
        )
    result = db.execute(
        _actions.update()
        .where(_actions.c.id == action_id)
        .where(_actions.c.status.notin_(("sent", "sending")))
        .values(status="cancelled", updated_at=_utcnow())
    )
    if result.rowcount != 1:
        db.rollback()
        current = get_external_action(db, action_id)
        current_status = current.get("status") if current else "missing"
        raise ValueError(
            f"{str(current_status).title()} actions cannot be cancelled"
        )
    db.commit()
    updated = get_external_action(db, action_id)
    _audit_transition("cancel", action=updated, user=user)
    return updated


def reconcile_external_action(
    db: Session,
    action_id: int,
    *,
    note: str | None = None,
    user=None,
) -> dict[str, Any]:
    """Operator-resolve an action whose provider outcome required reconciliation.

    This records the operator's reconciliation decision locally only; it does
    not call the external provider/MCP tool.
    """
    _ensure_table(db)
    action = get_external_action(db, action_id)
    if not action:
        raise ValueError("External action not found")
    if action["status"] != "reconcile_required":
        raise ValueError("Only reconcile_required actions can be reconciled")

    now = _utcnow()
    result_payload = {
        "ok": True,
        "resolved_by": "operator",
        "note": _redact_text(note or ""),
    }
    result = db.execute(
        _actions.update()
        .where(_actions.c.id == action_id)
        .where(_actions.c.status == "reconcile_required")
        .values(
            status="sent",
            result_json=result_payload,
            mcp_execution_result=result_payload,
            dry_run=False,
            sent_by=getattr(user, "id", None),
            sent_at=now,
            updated_at=now,
        )
    )
    if result.rowcount != 1:
        db.rollback()
        current = get_external_action(db, action_id)
        current_status = current.get("status") if current else "missing"
        raise ValueError(
            f"Only reconcile_required actions can be reconciled; action is {current_status}"
        )
    db.commit()
    updated = get_external_action(db, action_id)
    _audit_transition("reconcile", action=updated, user=user)
    return updated


def claim_external_action(
    db: Session,
    action_id: int,
    *,
    user=None,
) -> dict[str, Any] | None:
    """Atomically transition a draft/approved action to sending.

    Returns the claimed action when this caller wins the transition, or
    ``None`` when another worker/request has already claimed or finalized it.
    """
    _ensure_table(db)
    now = _utcnow()
    result = db.execute(
        _actions.update()
        .where(_actions.c.id == action_id)
        .where(_actions.c.status.notin_(("sent", "sending")))
        .values(status="sending", updated_at=now)
    )
    if result.rowcount != 1:
        db.rollback()
        return None
    db.commit()
    claimed = get_external_action(db, action_id)
    _audit_transition("claim", action=claimed, user=user)
    return claimed


def send_external_action(
    db: Session,
    action_id: int,
    *,
    approved_payload: dict,
    user=None,
) -> dict[str, Any]:
    _ensure_table(db)
    action = get_external_action(db, action_id)
    if not action:
        raise ValueError("External action not found")
    if action["status"] not in ("draft", "approved"):
        return {
            "status": "rejected",
            "detail": f"Action is {action['status']}",
        }
    if not _external_writeback_enabled():
        return {
            "status": "rejected",
            "detail": "External SRC writeback is disabled",
        }

    profile = (
        db.query(CredentialProfile)
        .filter_by(id=action["credential_profile_id"])
        .first()
    )
    if _profile_snapshot_is_stale(
        profile,
        action["credential_profile_updated_at"],
    ):
        stale_result = _mark_action_stale(
            db,
            action_id,
            "Profile guard is stale",
        )
        if stale_result is not None:
            return stale_result
        return {"status": "rejected", "detail": "Stale profile guard"}

    task = (
        db.query(SRCPeriodicTask)
        .filter_by(id=action["periodic_task_id"])
        .first()
    )
    if not task:
        raise ValueError("Periodic task not found")
    try:
        runtime_config = _runtime_config_for_action_send(
            db,
            action,
            profile,
            task,
            requester=user,
        )
    except PermissionError:
        raise
    except Exception as exc:
        _mark_action_failed(
            db,
            action_id,
            _redact_text(str(exc)),
            allowed_statuses=("draft", "approved"),
            user=user,
        )
        return get_external_action(db, action_id)
    try:
        current_schema_digest = _current_mcp_tool_schema_digest(
            runtime_config=runtime_config,
            server_name=action.get("mcp_server_name"),
            tool_name=action.get("mcp_tool_name"),
        )
    except Exception as exc:
        _mark_action_failed(
            db,
            action_id,
            _redact_text(str(exc)),
            allowed_statuses=("draft", "approved"),
            user=user,
        )
        return get_external_action(db, action_id)
    stored_schema_digest = action.get("tool_schema_digest")
    if (
        stored_schema_digest
        and stored_schema_digest != "sha256:unknown"
        and stored_schema_digest != current_schema_digest
    ):
        stale_result = _mark_action_stale(
            db,
            action_id,
            "MCP tool schema guard is stale",
        )
        if stale_result is not None:
            return stale_result
        return {"status": "rejected", "detail": "Stale MCP tool schema"}

    claimed_action = claim_external_action(db, action_id, user=user)
    if claimed_action is None:
        return {
            "status": "rejected",
            "detail": "Action has already been claimed",
        }

    if not _external_writeback_enabled():
        _mark_action_failed(
            db,
            action_id,
            "External SRC writeback disabled before provider dispatch",
            user=user,
        )
        return {
            "status": "rejected",
            "detail": "External SRC writeback is disabled",
        }

    send_idempotency_key = claimed_action["idempotency_key"]
    action_for_send = {
        **claimed_action,
        "runtime_config": runtime_config,
        "send_idempotency_key": send_idempotency_key,
    }
    now = _utcnow()
    try:
        result = send_approved_action_via_mcp(
            task=task,
            action=action_for_send,
            approved_payload=approved_payload,
        )
    except ExternalOutcomeUnknown as exc:
        _mark_action_reconcile_required(
            db,
            action_id,
            _redact_text(str(exc)),
            approved_payload=approved_payload,
            schema_digest=current_schema_digest,
            user=user,
        )
        return get_external_action(db, action_id)
    except Exception as exc:
        _mark_action_failed(
            db,
            action_id,
            _redact_text(str(exc)),
            approved_payload=approved_payload,
            schema_digest=current_schema_digest,
            user=user,
        )
        return get_external_action(db, action_id)

    action_obj = db.query(SRCExternalAction).filter_by(id=action_id).first()
    redacted_approved_payload = _redact_payload(approved_payload)
    action_obj.status = "sent"
    action_obj.approved_json = redacted_approved_payload
    action_obj.approved_payload_json = redacted_approved_payload
    action_obj.mcp_tool_arguments_redacted = redacted_approved_payload
    action_obj.tool_schema_digest = current_schema_digest
    action_obj.mcp_execution_result = _redact_result(result)
    action_obj.result_json = _redact_result(result)
    action_obj.dry_run = False
    action_obj.approved_by = getattr(user, "id", None)
    action_obj.sent_by = getattr(user, "id", None)
    action_obj.approved_at = now
    action_obj.sent_at = now
    action_obj.updated_at = now
    db.commit()
    sent = get_external_action(db, action_id)
    _audit_transition("send", action=sent, user=user)
    return sent


def get_external_action(
    db: Session,
    action_id: int,
) -> dict[str, Any] | None:
    _ensure_table(db)
    row = db.execute(
        select(_actions).where(_actions.c.id == action_id)
    ).first()
    return _row_to_dict(row._mapping) if row else None


def send_approved_action_via_mcp(
    *,
    task: SRCPeriodicTask,
    action: dict,
    approved_payload: dict,
) -> dict:
    """Send one approved external action through the MCP runner.

    The deterministic runner is supplied by the earlier plan task. Keeping
    the import inside this function lets tests patch this boundary and avoids
    loading MCP dependencies unless an operator explicitly sends an action.
    """
    from backend.services import src_mcp_runner

    runtime_config = action.get("runtime_config")
    if not isinstance(runtime_config, dict):
        raise ValueError("Resolved MCP runtime config is required")
    if not _external_writeback_enabled():
        raise ValueError("External SRC writeback is disabled")
    runtime_config = _runtime_config_with_idempotency_headers(
        runtime_config,
        action.get("send_idempotency_key") or action.get("idempotency_key"),
    )
    tool_name = action.get("mcp_tool_name")
    if not tool_name:
        raise ValueError("MCP write tool name is required")
    timeout = int(get_setting("src_mcp_action_timeout_seconds", "180"))
    server_name = action.get("mcp_server_name")
    discovery_config = (
        {**runtime_config, "server_name": server_name}
        if server_name
        else runtime_config
    )
    servers = src_mcp_runner._configured_mcp_servers(discovery_config)
    if not servers:
        raise ValueError(
            "No MCP server is configured for external action send"
        )
    selected_server_name, selected_server = servers[0]
    tools = asyncio.run(
        src_mcp_runner._list_server_tools(
            selected_server_name,
            selected_server,
            timeout,
        )
    )
    if not any(tool.get("name") == tool_name for tool in tools):
        raise ValueError(f"MCP write tool not found: {tool_name}")
    if not _external_writeback_enabled():
        raise ValueError("External SRC writeback is disabled")
    provider_payload = _provider_tool_arguments(action, approved_payload)
    try:
        return asyncio.run(
            src_mcp_runner._call_server_tool(
                selected_server_name,
                selected_server,
                tool_name,
                provider_payload,
                timeout,
            )
        )
    except Exception as exc:
        raise ExternalOutcomeUnknown(str(exc)) from exc


def _provider_tool_arguments(
    action: dict[str, Any],
    approved_payload: dict[str, Any],
) -> dict[str, Any]:
    """Convert operator proposal JSON into the selected provider tool schema."""
    tool_name = str(action.get("mcp_tool_name") or "")
    if tool_name != "triage_report" or not _is_mcd_action(action):
        return approved_payload

    triage = approved_payload.get("triage")
    triage = triage if isinstance(triage, dict) else {}
    status = str(
        approved_payload.get("status")
        or approved_payload.get("state")
        or triage.get("status")
        or ""
    ).lower()
    raw_action = str(approved_payload.get("action") or "").lower()
    provider_action = "approve"
    if raw_action in ("approve", "reject"):
        provider_action = raw_action
    elif status in (
        "closed_invalid",
        "duplicate",
        "rejected",
        "false_positive",
        "误报",
        "重复",
        "已驳回",
    ):
        provider_action = "reject"

    bounty = approved_payload.get("bounty")
    bounty = bounty if isinstance(bounty, dict) else {}
    coins = _int_amount(
        approved_payload.get("total_bounty")
        if approved_payload.get("total_bounty") is not None
        else bounty.get("amount")
    )
    raw_points = approved_payload.get("points")
    if raw_points is None or str(raw_points).strip() == "":
        # 贡献值默认 = 安全币 / 10（前端未显式提供时）；安全币非空时积分也不为空
        points = int(coins / 10) if coins else 0
    else:
        # 前端显式提供的积分以用户填写的值为准（含 0）
        points = _int_amount(raw_points)
    comment = (
        approved_payload.get("comment")
        or approved_payload.get("reply")
        or triage.get("comment")
        or ""
    )
    severity = approved_payload.get("severity") or triage.get("severity") or ""
    return {
        "report_id": str(
            approved_payload.get("report_id")
            or action.get("external_report_id")
            or ""
        ),
        "action": provider_action,
        "points": points,
        "coins": coins,
        "category_id": str(approved_payload.get("category_id") or ""),
        "comment": str(comment or ""),
        "severity": str(severity or ""),
    }


def _is_mcd_action(action: dict[str, Any]) -> bool:
    server_name = str(action.get("mcp_server_name") or "").lower()
    if "mcd" in server_name:
        return True
    runtime_config = action.get("runtime_config")
    runtime_config = runtime_config if isinstance(runtime_config, dict) else {}
    servers = runtime_config.get("mcpServers")
    servers = servers if isinstance(servers, dict) else {}
    for name, server in servers.items():
        if "mcd" in str(name).lower():
            return True
        if isinstance(server, dict) and isinstance(server.get("mcd_src"), dict):
            return True
    return isinstance(runtime_config.get("mcd_src"), dict)


def _int_amount(value: Any) -> int:
    if value is None or value == "":
        return 0
    try:
        return max(0, int(Decimal(str(value))))
    except Exception:
        return 0


def _runtime_config_for_action_send(
    db: Session,
    action: dict[str, Any],
    profile: CredentialProfile | None,
    task: SRCPeriodicTask,
    *,
    requester: User | None,
) -> dict[str, Any]:
    if profile is None:
        raise ValueError("Credential profile not found")
    if requester is None:
        raise ValueError("Requesting user is required")
    try:
        runtime_config = resolve_src_mcp_runtime_config(db, requester, profile)
    except SRCMCPProfileAccessError as exc:
        raise PermissionError(str(exc)) from exc
    except SRCMCPProfileError as exc:
        raise ValueError(str(exc)) from exc
    server_name = action.get("mcp_server_name") or getattr(
        task,
        "mcp_server_name",
        None,
    )
    if server_name:
        runtime_config["server_name"] = server_name
    return runtime_config


def _current_mcp_tool_schema_digest(
    *,
    runtime_config: dict[str, Any],
    server_name: str | None,
    tool_name: str | None,
) -> str:
    if not tool_name:
        raise ValueError("MCP tool name is required")
    from backend.services.src_mcp_runner import (
        classify_mcp_tool,
        discover_mcp_tools,
    )

    discovery_config = (
        {**runtime_config, "server_name": server_name}
        if server_name
        else runtime_config
    )
    tools = discover_mcp_tools(discovery_config, timeout_seconds=30)
    for tool in tools:
        if tool.get("name") == tool_name:
            return classify_mcp_tool(tool)["schema_digest"]
    raise ValueError(f"MCP tool not found: {tool_name}")


def _build_proposal(
    finding: SRCReportFinding,
    evaluation: BountyEvaluation | None,
) -> dict[str, Any]:
    should_use_terminal_reply = (
        finding.review_status in ("已驳回", "rejected")
        or finding.periodic_result in ("误报", "false_positive")
        or finding.dedup_status in ("重复", "duplicate")
    )
    # 回写评论默认用生成的中文结论；仅当评估页人工设置了 final_operator_reply
    # 才用人工文案（该情况下视为人工编辑，发送兜底不截断）。
    final_reply = (
        None
        if should_use_terminal_reply
        else (evaluation.final_operator_reply if evaluation else None)
    )
    comment_edited = bool(final_reply)
    final_severity = evaluation.final_severity if evaluation else None
    severity = (
        final_severity
        or (evaluation.recommended_severity if evaluation else None)
        or finding.severity
    )
    bounty_amount = None
    currency = None
    if evaluation:
        bounty_amount = (
            evaluation.final_bounty_amount
            or evaluation.recommended_bounty_amount
        )
        currency = evaluation.bounty_currency
    if bounty_amount is None:
        bounty_amount = finding.bounty_amount
    conclusion = finding.periodic_result
    duplicate_result = (
        evaluation.duplicate_result if evaluation else finding.dedup_status
    )
    eligibility = None
    if evaluation:
        eligibility = (
            evaluation.final_eligibility_result
            or evaluation.eligibility_result
        )
    external_status = _external_status_for_finding(
        finding, duplicate_result, severity, eligibility=eligibility
    )
    external_reason = _external_reason_for_finding(
        finding, duplicate_result, severity, eligibility=eligibility
    )
    # 无效/驳回或等级过低（无影响）的漏洞，风险等级统一重设为无影响回写。
    # 评论用原始等级判定，避免把误报漏洞误判成「等级过低」。
    comment_severity = severity
    if external_status == "closed_invalid":
        severity = "无影响"
    # 无效结论（误报/驳回/不收录/重复/等级过低）不携带赏金——
    # recommended 残留不得随回写发给平台。
    if external_status != "triaged":
        bounty_amount = 0
    reply = final_reply or _build_finding_comment(finding, comment_severity)
    return {
        "finding_id": finding.id,
        "title": finding.title,
        "severity": severity,
        "reply": reply,
        "comment": reply,
        "comment_edited": comment_edited,
        "conclusion": conclusion,
        "duplicate_result": duplicate_result,
        "status": external_status,
        "state": external_status,
        "action": "approve" if external_status == "triaged" else "reject",
        "triage": {
            "status": external_status,
            "comment": reply,
            "severity": severity,
            "reason": external_reason,
        },
        "bounty": {
            "amount": _decimal_to_float(bounty_amount),
            "currency": currency,
        },
        "local_verification": {
            "periodic_result": finding.periodic_result,
            "verify_result": finding.verify_result,
            "dedup_status": finding.dedup_status,
        },
    }


def _build_aggregated_proposal(
    findings: list[SRCReportFinding],
    evaluation_map: dict[int, BountyEvaluation],
) -> dict[str, Any]:
    """Build one report-level triage proposal for all findings in a report."""
    severity_order = {
        "CRITICAL": 5,
        "HIGH": 4,
        "MEDIUM": 3,
        "LOW": 2,
        "INFORMATIONAL": 1,
        "INFO": 1,
    }
    per_finding: list[dict[str, Any]] = []
    total_bounty = 0.0
    currency = None
    max_severity = "LOW"
    max_score = 0

    for finding in findings:
        proposal = _build_proposal(finding, evaluation_map.get(finding.id))
        per_finding.append(proposal)
        bounty = proposal.get("bounty") or {}
        amount = bounty.get("amount")
        if isinstance(amount, (int, float)):
            total_bounty += float(amount)
        if currency is None and bounty.get("currency"):
            currency = bounty["currency"]
        severity = str(proposal.get("severity") or finding.severity or "LOW").upper()
        score = severity_order.get(severity, 0)
        if score > max_score:
            max_score = score
            max_severity = severity

    # 聚合评论 = 每个漏洞的中文结论拼接（不含赏金），自动评论硬截断 150 字
    comment_parts = [
        fp.get("comment") or fp.get("reply") or ""
        for fp in per_finding
        if (fp.get("comment") or fp.get("reply") or "").strip()
    ]
    aggregated_comment = "；".join(comment_parts)
    if len(aggregated_comment) > 150:
        aggregated_comment = aggregated_comment[:150]

    # 顶层状态跟随各漏洞结论：全部无效（误报/驳回/不收录/重复）时按忽略回写，
    # 不得以 approve/triaged 把无效报告确认给平台。
    states = {str(fp.get("state") or "").lower() for fp in per_finding}
    all_invalid = bool(states) and states <= {"closed_invalid", "duplicate"}
    if all_invalid:
        final_state = "closed_invalid"
        action = "reject"
        severity_label = "无影响"
        reason = "报告内漏洞均未通过验证或已被驳回，按忽略处理"
    else:
        final_state = "triaged"
        action = "approve"
        severity_label = max_severity
        reason = f"LianSec verified {len(findings)} finding(s)"

    rounded_bounty = round(total_bounty, 2)
    return {
        "report_id": None,
        "findings_count": len(findings),
        "findings": per_finding,
        "severity": severity_label,
        "comment": aggregated_comment,
        "reply": aggregated_comment,
        "total_bounty": rounded_bounty,
        "bounty_currency": currency or "CNY",
        "action": action,
        "status": final_state,
        "state": final_state,
        "triage": {
            "status": final_state,
            "comment": aggregated_comment,
            "severity": severity_label,
            "reason": reason,
        },
        "bounty": {
            "amount": rounded_bounty,
            "currency": currency or "CNY",
        },
    }


_SEV_CHINESE = {
    "EXTREME": "严重", "CRITICAL": "严重", "严重": "严重",
    "HIGH": "高危", "高危": "高危",
    "MEDIUM": "中危", "中危": "中危",
    "LOW": "低危", "低危": "低危",
    "INFORMATIONAL": "无影响", "INFO": "无影响",
    "提示": "无影响", "无影响": "无影响",
}


def _build_finding_comment(
    finding: SRCReportFinding,
    severity: str | None = None,
) -> str:
    """生成回写评论：中文、≤150 字、不含赏金、只简述最终结论。

    有效漏洞直接给结论，无效漏洞简述原因。
    """
    title = (finding.title or "漏洞").strip()
    if finding.dedup_status in ("重复", "duplicate"):
        ref = (
            finding.dedup_of_external_id
            or (
                f"Finding #{finding.dedup_of_finding_id}"
                if finding.dedup_of_finding_id
                else None
            )
            or "已有报告"
        )
        return f"【{title}】与 {ref} 重复，关闭为重复报告。"

    if _is_too_low_severity(severity or finding.severity):
        return f"【{title}】风险等级过低（无影响），不予接受。"

    periodic = str(finding.periodic_result or "").strip()
    verify = str(finding.verify_result or "").strip()
    review = str(finding.review_status or "").strip()

    if periodic in ("误报", "false_positive") or review in ("已驳回", "rejected"):
        return f"【{title}】动态验证未能复现，判定为误报。"
    if periodic in ("有效", "valid"):
        sev = (severity or finding.severity or "").strip()
        if sev:
            sev_label = _SEV_CHINESE.get(sev.upper(), sev)
            return f"【{title}】漏洞确认存在，风险等级：{sev_label}。"
        return f"【{title}】漏洞确认存在。"
    if periodic in ("不支持", "unsupported"):
        return f"【{title}】该漏洞类型自动化验证无法支持，需人工复核。"
    if periodic in ("错误", "error"):
        return f"【{title}】验证任务执行异常，需人工复核。"

    if verify in ("验证失败", "failed", "已阻断", "blocked"):
        return f"【{title}】动态验证未能复现，判定为误报。"
    if verify in ("已复现", "reproduced"):
        return f"【{title}】漏洞确认存在。"
    if verify in ("不确定", "uncertain"):
        return f"【{title}】验证结果不确定，需人工复核。"
    if verify in ("任务异常", "task_error"):
        return f"【{title}】验证任务执行异常，需人工复核。"

    return f"【{title}】复核完成，待人工确认。"


def _is_too_low_severity(severity: str | None) -> bool:
    """风险等级过低（无影响）的漏洞不接受，按忽略回写。"""
    return str(severity or "").upper() in {
        "INFORMATIONAL", "INFO", "提示", "无影响",
    }


def _external_status_for_finding(
    finding: SRCReportFinding,
    duplicate_result: str | None,
    severity: str | None = None,
    *,
    eligibility: str | None = None,
) -> str:
    if finding.dedup_status in ("重复", "duplicate") or duplicate_result in ("重复", "duplicate"):
        return "duplicate"
    if eligibility == "duplicate":
        # 人工判定重复 → 重复处置
        return "duplicate"
    if eligibility in ("out_of_scope", "ineligible", "false_positive"):
        # 资格性无效（不收录/不符合资格/误报，含 factor=0 与人工忽略）→
        # 忽略处置。必须先于 valid→triaged 判断，否则有效漏洞会被误判为确认。
        return "closed_invalid"
    if _is_too_low_severity(severity):
        return "closed_invalid"
    if finding.periodic_result in ("误报", "false_positive") or finding.review_status in ("已驳回", "rejected"):
        return "closed_invalid"
    if finding.periodic_result in ("有效", "valid"):
        return "triaged"
    return "comment"


def _external_reason_for_finding(
    finding: SRCReportFinding,
    duplicate_result: str | None,
    severity: str | None = None,
    *,
    eligibility: str | None = None,
) -> str:
    if finding.dedup_status in ("重复", "duplicate") or duplicate_result in ("重复", "duplicate"):
        return finding.dedup_reason or "Duplicate of an existing accepted report"
    if eligibility == "duplicate":
        return "与已收录漏洞重复，按重复处理"
    if eligibility == "out_of_scope":
        return "漏洞经验证存在，但不在收录范围，按忽略处理"
    if eligibility == "ineligible":
        return "漏洞不符合平台收录资格，不予接受"
    if eligibility == "false_positive":
        return "漏洞经验证不成立，按误报处理"
    if _is_too_low_severity(severity):
        return "风险等级过低（无影响），不予接受"
    if finding.periodic_result in ("误报", "false_positive") or finding.review_status in ("已驳回", "rejected"):
        return "Rejected locally as false positive / not applicable"
    if finding.periodic_result in ("有效", "valid"):
        return "Validated by LianSec verification workflow"
    return "Manual SRC triage comment"


def _report_map(
    db: Session,
    findings: list[SRCReportFinding],
) -> dict[int, SRCReport]:
    report_ids = [f.report_id for f in findings]
    reports = (
        db.query(SRCReport).filter(SRCReport.id.in_(report_ids)).all()
        if report_ids
        else []
    )
    return {report.id: report for report in reports}


def _evaluation_map(
    db: Session,
    findings: list[SRCReportFinding],
) -> dict[int, BountyEvaluation]:
    evaluation_ids = [
        f.latest_bounty_evaluation_id
        for f in findings
        if f.latest_bounty_evaluation_id
    ]
    if not evaluation_ids:
        return {}
    evaluations = (
        db.query(BountyEvaluation)
        .filter(BountyEvaluation.id.in_(evaluation_ids))
        .all()
    )
    return {evaluation.finding_id: evaluation for evaluation in evaluations}


def _profile_for_task(
    db: Session,
    task: SRCPeriodicTask,
) -> CredentialProfile | None:
    profile_id = getattr(task, "mcp_credential_profile_id", None)
    if not profile_id:
        return None
    return db.query(CredentialProfile).filter_by(id=profile_id).first()


def _ensure_table(db: Session) -> None:
    _actions.create(bind=db.get_bind(), checkfirst=True)


def _row_to_dict(row) -> dict[str, Any]:
    data = dict(row)
    data["approved_payload_json"] = data.get("approved_json")
    data["result_json"] = data.get("mcp_execution_result")
    for key in ("created_at", "updated_at", "approved_at", "sent_at"):
        if isinstance(data.get(key), datetime):
            data[key] = data[key].isoformat()
    return data


def _external_writeback_enabled() -> bool:
    value = _system_setting_value("src_external_writeback_enabled")
    if value is None:
        if getattr(get_setting, "__module__", "") != "backend.core.config":
            value = get_setting("src_external_writeback_enabled", "false")
        else:
            value = "false"
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _system_setting_value(key: str) -> str | None:
    """Read a SystemSetting value without environment-variable fallback."""
    try:
        from backend.core.database import SessionLocal

        db = SessionLocal()
        try:
            row = db.query(SystemSetting).filter_by(key=key).first()
            return row.value if row else None
        finally:
            db.close()
    except Exception:
        return None


def _runtime_config_with_idempotency_headers(
    runtime_config: dict[str, Any],
    idempotency_key: str | None,
) -> dict[str, Any]:
    if not idempotency_key:
        return runtime_config
    updated = copy.deepcopy(runtime_config)
    servers = updated.get("mcpServers")
    if not isinstance(servers, dict):
        return updated
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        headers = server.get("headers")
        headers = dict(headers) if isinstance(headers, dict) else {}
        headers["Idempotency-Key"] = idempotency_key
        headers["X-Idempotency-Key"] = idempotency_key
        server["headers"] = headers
    return updated


def _mark_action_failed(
    db: Session,
    action_id: int,
    message: str,
    *,
    approved_payload: dict | None = None,
    schema_digest: str | None = None,
    allowed_statuses: tuple[str, ...] = ("draft", "approved", "sending"),
    user=None,
) -> None:
    values: dict[str, Any] = {
        "status": "failed",
        "error_message": _redact_text(message),
        "updated_at": _utcnow(),
    }
    if approved_payload is not None:
        redacted_approved_payload = _redact_payload(approved_payload)
        values["approved_json"] = redacted_approved_payload
        values["approved_payload_json"] = redacted_approved_payload
        values["mcp_tool_arguments_redacted"] = redacted_approved_payload
    if schema_digest is not None:
        values["tool_schema_digest"] = schema_digest
    result = db.execute(
        _actions.update()
        .where(_actions.c.id == action_id)
        .where(_actions.c.status.in_(allowed_statuses))
        .values(**values)
    )
    if result.rowcount != 1:
        db.rollback()
        return
    db.commit()
    _audit_transition(
        "fail",
        action=get_external_action(db, action_id),
        user=user,
    )


def _mark_action_reconcile_required(
    db: Session,
    action_id: int,
    message: str,
    *,
    approved_payload: dict | None = None,
    schema_digest: str | None = None,
    user=None,
) -> None:
    values: dict[str, Any] = {
        "status": "reconcile_required",
        "error_message": _redact_text(message),
        "updated_at": _utcnow(),
    }
    if approved_payload is not None:
        redacted_approved_payload = _redact_payload(approved_payload)
        values["approved_json"] = redacted_approved_payload
        values["approved_payload_json"] = redacted_approved_payload
        values["mcp_tool_arguments_redacted"] = redacted_approved_payload
    if schema_digest is not None:
        values["tool_schema_digest"] = schema_digest
    db.execute(
        _actions.update().where(_actions.c.id == action_id).values(**values)
    )
    db.commit()
    _audit_transition(
        "reconcile_required",
        action=get_external_action(db, action_id),
        user=user,
    )


def _mark_action_stale(
    db: Session,
    action_id: int,
    message: str,
) -> dict[str, Any] | None:
    result = db.execute(
        _actions.update()
        .where(_actions.c.id == action_id)
        .where(_actions.c.status.notin_(("sent", "sending")))
        .values(
            status="stale",
            error_message=message,
            updated_at=_utcnow(),
        )
    )
    if result.rowcount != 1:
        db.rollback()
        return get_external_action(db, action_id)
    db.commit()
    return None


def _audit_transition(
    transition: str,
    *,
    action: dict[str, Any] | None = None,
    action_id: int | None = None,
    user=None,
    user_id: int | None = None,
    task_id: int | None = None,
    report_id: int | None = None,
    finding_id: int | None = None,
) -> None:
    if action:
        action_id = action.get("id", action_id)
        task_id = action.get("periodic_task_id", task_id)
        report_id = action.get("report_id", report_id)
        finding_id = action.get("finding_id", finding_id)
    details = {
        "transition": transition,
        "periodic_task_id": task_id,
        "report_id": report_id,
        "finding_id": finding_id,
    }
    audit_user = user
    if audit_user is None and user_id is not None:
        audit_user = type(
            "AuditUserRef",
            (),
            {"id": user_id, "username": "system"},
        )()
    audit_logger.log(
        action=f"src_external_action.{transition}",
        user=audit_user,
        resource_type="src_external_action",
        resource_id=str(action_id) if action_id else "",
        details={k: v for k, v in details.items() if v is not None},
    )


def _redact_text(value: str) -> str:
    redacted = re.sub(
        r"(?i)(token|secret|password|api[_-]?key|authorization)"
        r"(\s*[:=]\s*)(?:bearer\s+)?([^,\s]+)",
        r"\1\2***REDACTED***",
        value or "",
    )
    redacted = re.sub(
        r"(?i)bearer\s+[a-z0-9._~+/=\-]+",
        "Bearer ***REDACTED***",
        redacted,
    )
    return redacted


def _redact_result(result: dict) -> dict:
    if not isinstance(result, dict):
        return {"result": _redact_value(result)}
    return _redact_value(result)


def _redact_payload(payload: dict) -> dict:
    redacted = _redact_value(payload)
    return redacted if isinstance(redacted, dict) else {}


def _redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            key_text = str(key)
            if _is_sensitive_key(key_text):
                redacted[key] = "***REDACTED***"
            else:
                redacted[key] = _redact_value(item)
        return redacted
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_value(item) for item in value]
    if isinstance(value, str):
        return _redact_text(value)
    return value


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(
        marker in normalized
        for marker in (
            "authorization",
            "api_key",
            "apikey",
            "auth",
            "cookie",
            "key",
            "password",
            "secret",
            "session",
            "token",
        )
    )


def _decimal_to_float(value) -> float | None:
    if value is None:
        return None
    if isinstance(value, Decimal):
        return float(value)
    return float(value)


def _dt_key(value: datetime | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc).isoformat()
    return value.astimezone(timezone.utc).isoformat()


def _profile_snapshot_is_stale(
    profile: CredentialProfile | None,
    snapshot: datetime | str | None,
) -> bool:
    if profile is None:
        return snapshot is not None
    if snapshot is None:
        return False
    current = _dt_value(profile.updated_at)
    stored = _dt_value(snapshot)
    if current is None or stored is None:
        return _dt_key(profile.updated_at) != _dt_key(snapshot)
    return current > stored


def _dt_value(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)
