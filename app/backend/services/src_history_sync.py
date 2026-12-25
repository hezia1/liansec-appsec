"""Manual SRC report history synchronization for MCP-backed tasks."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.db.models import SRCPeriodicExecution, SRCPeriodicTask, SRCReport
from backend.services.src_report_sync import upsert_fetched_reports


# 待审核类状态由周期自动拉取负责，历史同步只拉非待审核
PENDING_HISTORY_STATES = frozenset(
    {"New", "In review", "Pending", "待审核", "审核中"}
)
# MCD 平台的非待审核历史状态（list_reports report_type 2-5）
MCD_HISTORY_STATES = ["已通过", "已驳回", "待补充", "已忽略"]

DEFAULT_HISTORY_STATES = [
    "New",
    "In review",
    "Need more info",
    "Triaged",
    "Paid",
    "Resolved",
    "Duplicate",
    "Out of scope",
    "Not applicable",
    "Spam",
    "Informative",
    "Disclosed",
]
SUPPORTED_HISTORY_STATES = frozenset(DEFAULT_HISTORY_STATES)


def default_history_states() -> list[str]:
    return list(DEFAULT_HISTORY_STATES)


def fetch_history_state_page(
    task: SRCPeriodicTask,
    state: str,
    page: int,
    page_size: int,
) -> list[dict[str, Any]]:
    from backend.services.src_mcp_runner import fetch_reports_for_state_page

    return fetch_reports_for_state_page(
        task,
        state=state,
        page=page,
        page_size=page_size,
    )


def _selected_states(
    states: list[str] | None,
    task: SRCPeriodicTask | None = None,
) -> list[str]:
    """选择历史同步状态集：默认 = 平台状态全集剔除待审核类。

    MCD 任务返回平台原生状态；显式传入的状态列表同样剔除待审核类。
    """
    if states is None:
        if task is not None and getattr(task, "mcp_server_name", None) == "mcd-src":
            return list(MCD_HISTORY_STATES)
        return [
            state
            for state in default_history_states()
            if state not in PENDING_HISTORY_STATES
        ]
    selected: list[str] = []
    for state in states:
        normalized = str(state or "").strip()
        if not normalized:
            continue
        if normalized in PENDING_HISTORY_STATES:
            continue
        if normalized not in SUPPORTED_HISTORY_STATES and normalized not in MCD_HISTORY_STATES:
            raise ValueError(f"Unsupported SRC history state: {normalized}")
        if normalized not in selected:
            selected.append(normalized)
    return selected


def _next_execution_number(db: Session, task_id: int) -> int:
    current = (
        db.query(func.max(SRCPeriodicExecution.execution_number))
        .filter_by(task_id=task_id)
        .scalar()
    )
    return (current + 1) if current else 1


def _matches_requested_state(report: dict[str, Any], requested_state: str) -> bool:
    actual = str(report.get("external_state") or report.get("state") or "").strip()
    if not actual:
        return False
    return actual.lower() == requested_state.strip().lower()


def _canonicalize_history_report(report: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(report)
    if not normalized.get("external_state") and normalized.get("state"):
        normalized["external_state"] = report.get("state")
    if (
        str(normalized.get("external_state") or "").strip().lower()
        in {"informative", "informational"}
        and not normalized.get("external_state_group")
    ):
        normalized["external_state_group"] = "informational"
    return normalized


def _page_signature(reports: list[dict[str, Any]]) -> tuple[str, ...]:
    ids = [str(report.get("external_id") or "").strip() for report in reports]
    return tuple(report_id for report_id in ids if report_id)


def _max_pages_per_state() -> int:
    try:
        return max(1, int(get_setting("src_history_sync_max_pages_per_state", "20")))
    except (TypeError, ValueError):
        return 20


def sync_task_history(
    db: Session,
    task: SRCPeriodicTask,
    states: list[str] | None = None,
    max_reports: int = 200,
    page_size: int = 20,
    skip_latest: int = 0,
    parse_new: bool = True,
    target_external_id: str | None = None,
) -> dict[str, Any]:
    selected_states = _selected_states(states, task)
    # 本地已有的报告直接跳过（不占批量额度）——重复执行同步 = 分批续拉
    existing_external_ids = {
        str(row[0]).strip()
        for row in (
            db.query(SRCReport.external_id)
            .filter(
                SRCReport.periodic_task_id == task.id,
                SRCReport.external_id.isnot(None),
            )
            .all()
        )
        if row[0]
    }
    bounded_max_reports = max(0, int(max_reports))
    bounded_page_size = max(1, int(page_size))
    max_pages_per_state = _max_pages_per_state()
    skip_remaining = max(0, int(skip_latest))
    target_id = str(target_external_id).strip() if target_external_id else None
    totals: dict[str, Any] = {
        "execution_id": None,
        "states_attempted": [],
        "reports_skipped_latest": 0,
        "reports_filtered_state": 0,
        "reports_repeated_pages": 0,
        "reports_skipped_existing": 0,
        "states_page_limit_hit": [],
        "reports_seen": 0,
        "reports_fetched": 0,
        "reports_created": 0,
        "reports_updated": 0,
        "reports_unchanged": 0,
        "reports_content_changed": 0,
        "report_ids": [],
    }
    execution = SRCPeriodicExecution(
        task_id=task.id,
        execution_number=_next_execution_number(db, task.id),
        status="running",
        phase="history_sync",
        started_at=datetime.utcnow(),
    )
    execution.fetch_scope = {
        "states": selected_states,
        "max_reports": bounded_max_reports,
        "page_size": bounded_page_size,
        "max_pages_per_state": max_pages_per_state,
        "skip_latest": skip_remaining,
        "parse_new": parse_new,
        "history_sync_parse_only": parse_new,
        "target_external_id": target_id,
    }
    task.last_sync_started_at = execution.started_at
    db.add(execution)
    db.flush()
    totals["execution_id"] = execution.id
    db.commit()
    db.refresh(execution)

    remaining = bounded_max_reports
    try:
        for state in selected_states:
            if remaining <= 0:
                break
            if state not in totals["states_attempted"]:
                totals["states_attempted"].append(state)
            page = 1
            seen_page_signatures: set[tuple[str, ...]] = set()
            while remaining > 0:
                if page > max_pages_per_state:
                    if state not in totals["states_page_limit_hit"]:
                        totals["states_page_limit_hit"].append(state)
                    break
                raw_reports = fetch_history_state_page(
                    task,
                    state,
                    page,
                    bounded_page_size,
                )
                if not raw_reports:
                    break
                raw_reports = [_canonicalize_history_report(report) for report in raw_reports]
                signature = _page_signature(raw_reports)
                if signature and signature in seen_page_signatures:
                    totals["reports_repeated_pages"] += 1
                    break
                if signature:
                    seen_page_signatures.add(signature)
                reports = [
                    report
                    for report in raw_reports
                    if _matches_requested_state(report, state)
                ]
                totals["reports_filtered_state"] += len(raw_reports) - len(reports)
                if not reports:
                    if len(raw_reports) < bounded_page_size:
                        break
                    page += 1
                    continue
                if target_id:
                    reports = [
                        report
                        for report in reports
                        if str(report.get("external_id") or "").strip() == target_id
                    ]
                    if not reports:
                        if len(raw_reports) < bounded_page_size:
                            break
                        page += 1
                        continue
                elif skip_remaining:
                    if len(reports) <= skip_remaining:
                        totals["reports_skipped_latest"] += len(reports)
                        skip_remaining -= len(reports)
                        if len(raw_reports) < bounded_page_size:
                            break
                        page += 1
                        continue
                    totals["reports_skipped_latest"] += skip_remaining
                    reports = reports[skip_remaining:]
                    skip_remaining = 0

                fresh_reports = []
                for report in reports:
                    ext_id = str(report.get("external_id") or "").strip()
                    if ext_id and ext_id in existing_external_ids:
                        totals["reports_skipped_existing"] += 1
                        continue
                    fresh_reports.append(report)
                reports = fresh_reports
                if not reports:
                    if len(raw_reports) < bounded_page_size:
                        break
                    page += 1
                    continue

                limited = reports[:remaining]
                result = upsert_fetched_reports(
                    limited,
                    task,
                    db,
                    execution=execution,
                    target_external_id=target_id,
                    queue_parse=parse_new,
                )
                totals["reports_seen"] += len(limited)
                totals["reports_fetched"] += result.get("reports_fetched", 0)
                totals["reports_created"] += result.get("reports_created", 0)
                totals["reports_updated"] += result.get("reports_updated", 0)
                totals["reports_unchanged"] += result.get("reports_unchanged", 0)
                totals["reports_content_changed"] += result.get(
                    "reports_content_changed",
                    0,
                )
                totals["report_ids"].extend(result.get("report_ids", []))
                remaining -= len(limited)

                if len(raw_reports) < bounded_page_size or target_id:
                    break
                page += 1

        execution.status = "completed"
        execution.phase = "history_sync"
        execution.completed_at = datetime.utcnow()
        execution.reports_fetched = totals["reports_fetched"]
        execution.fetched_report_ids = totals["report_ids"]
        task.last_sync_completed_at = execution.completed_at
        db.commit()
        return totals
    except Exception as exc:
        db.rollback()
        failed_execution = (
            db.query(SRCPeriodicExecution)
            .filter_by(id=execution.id)
            .first()
        )
        if failed_execution:
            failed_execution.status = "failed"
            failed_execution.phase = "history_sync"
            failed_execution.completed_at = datetime.utcnow()
            failed_execution.error_message = str(exc)
            task.last_sync_completed_at = failed_execution.completed_at
        db.commit()
        raise
