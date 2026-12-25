"""Canonical SRC external report synchronization helpers."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.db.models import (
    SRCPeriodicExecution,
    SRCPeriodicExecutionReport,
    SRCPeriodicTask,
    SRCReport,
)
from backend.services.src_report_status import recompute_reports_by_ids


def strip_nul_deep(value: Any) -> Any:
    """Recursively drop NUL bytes so text is safe for PostgreSQL (rejects 0x00)."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [strip_nul_deep(item) for item in value]
    if isinstance(value, dict):
        return {key: strip_nul_deep(item) for key, item in value.items()}
    return value


VALID_EXTERNAL_STATE_GROUPS = {
    "active",
    "confirmed",
    "duplicate",
    "informational",
    "closed_invalid",
    "closed_resolved",
    "historical",
    "open",
    "unknown",
}


_STATE_TO_GROUP: dict[str, str] = {
    "审核中": "open",
    "待审核": "open",
    "待补充": "open",
    "已通过": "closed_resolved",
    "已确认": "closed_resolved",
    "已修复": "closed_resolved",
    "已忽略": "closed_invalid",
    "已驳回": "closed_invalid",
    "已关闭": "closed",
    "已处理": "closed",
    "已解决": "closed",
    "已完成": "closed",
}


def external_state_group(
    state: str | None,
    explicit_group: str | None = None,
) -> str:
    group = str(explicit_group or "").strip().lower()
    if group in VALID_EXTERNAL_STATE_GROUPS:
        return group
    mapped = _STATE_TO_GROUP.get(str(state or ""))
    if mapped:
        return mapped
    return "unknown"


def canonical_json_hash(value: Any) -> str:
    payload = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_fetched_submitted_at(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)

    text = str(value).strip()
    if not text:
        return None

    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%d.%m.%Y %H:%M:%S %z",
    ):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=None)
        except ValueError:
            continue

    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(
            tzinfo=None
        )
    except ValueError:
        return None


def report_content_hash(report: dict[str, Any]) -> str:
    return canonical_json_hash(report.get("raw_text") or "")


def report_metadata_hash(report: dict[str, Any]) -> str:
    metadata = {
        "external_title": report.get("external_title"),
        "external_url": report.get("external_url"),
        "submitter_handle": report.get("submitter_handle"),
        "submitted_at": parse_fetched_submitted_at(report.get("submitted_at")),
        "external_state": report.get("external_state"),
        "external_state_group": external_state_group(
            report.get("external_state"),
            report.get("external_state_group"),
        ),
        "external_severity": report.get("external_severity"),
        "external_labels": report.get("external_labels"),
        "external_target": report.get("external_target"),
        "external_company": report.get("external_company"),
        "external_program": report.get("external_program"),
        "external_raw_metadata": report.get("external_raw_metadata"),
    }
    return canonical_json_hash(metadata)


def _normalized_source_part(value: Any, fallback: str) -> str:
    normalized = " ".join(str(value or "").strip().lower().split())
    return normalized or fallback


def source_key_for_report(
    task: SRCPeriodicTask,
    report: dict[str, Any],
) -> str:
    incoming_source_key = str(report.get("external_source_key") or "").strip()
    if incoming_source_key:
        return incoming_source_key
    if getattr(task, "mcp_credential_profile_id", None):
        server_name = _normalized_source_part(
            getattr(task, "mcp_server_name", None),
            "default",
        )
        return f"src-mcp:{task.mcp_credential_profile_id}:{server_name}"
    return f"src-periodic:{task.id}"


def _load_existing(
    db: Session,
    source_key: str,
    ext_id: str,
) -> SRCReport | None:
    return (
        db.query(SRCReport)
        .filter(
            SRCReport.external_source_key == source_key,
            SRCReport.external_id == ext_id,
        )
        .first()
    )


def _load_legacy_periodic_existing(
    db: Session,
    task: SRCPeriodicTask,
    source_key: str,
    ext_id: str,
) -> SRCReport | None:
    if source_key == f"src-periodic:{task.id}":
        legacy = (
            db.query(SRCReport)
            .filter(
                SRCReport.source_type == "periodic",
                SRCReport.periodic_task_id == task.id,
                SRCReport.external_id == ext_id,
                SRCReport.external_source_key.is_(None),
            )
            .first()
        )
        if legacy is not None:
            legacy.external_source_key = source_key
        return legacy

    if not getattr(task, "mcp_credential_profile_id", None):
        return None
    legacy_key = f"src-periodic:{task.id}"
    if source_key == legacy_key:
        return None
    legacy = _load_existing(db, legacy_key, ext_id)
    if legacy is None:
        # Pre-074 MCP identities included mutable vendor metadata. Preserve
        # upgrade continuity for reports already stored with that shape.
        legacy = (
            db.query(SRCReport)
            .filter(
                SRCReport.external_id == ext_id,
                SRCReport.external_source_key.like(
                    f"src-mcp:{task.mcp_credential_profile_id}:%"
                ),
            )
            .first()
        )
    if legacy is None:
        return None
    legacy.external_source_key = source_key
    legacy.mcp_credential_profile_id = task.mcp_credential_profile_id
    return legacy


def _effective_metadata(
    existing: SRCReport | None,
    incoming: dict[str, Any],
) -> dict[str, Any]:
    def value(key: str, attr: str | None = None) -> Any:
        if key in incoming:
            return incoming.get(key)
        if existing is None:
            return None
        return getattr(existing, attr or key)

    submitted_at: Any
    if "submitted_at" in incoming:
        submitted_at = parse_fetched_submitted_at(incoming.get("submitted_at"))
    elif existing is not None:
        submitted_at = parse_fetched_submitted_at(existing.submitted_at)
    else:
        submitted_at = None

    state = value("external_state")
    if "external_state_group" in incoming:
        state_group = external_state_group(
            state,
            incoming.get("external_state_group"),
        )
    elif existing is not None and "external_state" not in incoming:
        state_group = external_state_group(
            state,
            existing.external_state_group,
        )
    else:
        state_group = external_state_group(state)
    return {
        "external_title": value("external_title"),
        "external_url": value("external_url"),
        "submitter_handle": value("submitter_handle"),
        "submitted_at": submitted_at,
        "external_state": state,
        "external_state_group": state_group,
        "external_severity": value("external_severity"),
        "external_labels": value("external_labels"),
        "external_target": value("external_target"),
        "external_company": value("external_company"),
        "external_program": value("external_program"),
        "external_raw_metadata": value("external_raw_metadata"),
    }


def _effective_metadata_hash(
    existing: SRCReport | None,
    incoming: dict[str, Any],
) -> str:
    return canonical_json_hash(_effective_metadata(existing, incoming))


def _record_execution_report(
    db: Session,
    execution: SRCPeriodicExecution | None,
    task: SRCPeriodicTask,
    report: SRCReport,
    sync_action: str,
    parse_action: str | None,
    reason: str | None,
    diagnostics: dict[str, Any] | None = None,
) -> None:
    if execution is None:
        return
    db.add(
        SRCPeriodicExecutionReport(
            periodic_execution_id=execution.id,
            periodic_task_id=task.id,
            report_id=report.id,
            external_id=report.external_id or "",
            external_state=report.external_state,
            sync_action=sync_action,
            parse_action=parse_action,
            reason=reason,
            diagnostics=diagnostics or {},
            created_at=datetime.utcnow(),
        )
    )


def _apply_report_metadata(
    report: SRCReport,
    incoming: dict[str, Any],
    task: SRCPeriodicTask,
) -> None:
    now = datetime.utcnow()
    report.filename = incoming.get("filename") or report.filename or "unknown"
    report.file_type = incoming.get("file_type") or report.file_type or "html"
    if "external_title" in incoming:
        report.external_title = incoming.get("external_title")
    if "external_url" in incoming:
        report.external_url = incoming.get("external_url")
    if "submitter_handle" in incoming:
        report.submitter_handle = incoming.get("submitter_handle")
    if "submitted_at" in incoming:
        report.submitted_at = parse_fetched_submitted_at(
            incoming.get("submitted_at")
        )
    if "external_company" in incoming:
        report.external_company = incoming.get("external_company")
    if "external_program" in incoming:
        report.external_program = incoming.get("external_program")
    if "external_state" in incoming:
        report.external_state = incoming.get("external_state")
    if "external_state_group" in incoming:
        report.external_state_group = external_state_group(
            report.external_state,
            incoming.get("external_state_group"),
        )
    elif "external_state" in incoming:
        report.external_state_group = external_state_group(
            report.external_state
        )
    if "external_severity" in incoming:
        report.external_severity = incoming.get("external_severity")
    if "external_labels" in incoming:
        report.external_labels = incoming.get("external_labels")
    if "external_target" in incoming:
        report.external_target = incoming.get("external_target")
    if "external_raw_metadata" in incoming:
        report.external_raw_metadata = incoming.get("external_raw_metadata")
    if report.bounty_rule_version_id is None:
        report.bounty_rule_version_id = task.bounty_rule_version_id
    report.last_seen_at = now
    report.last_synced_at = now


def _new_report(
    incoming: dict[str, Any],
    task: SRCPeriodicTask,
    ext_id: str,
    source_key: str,
    content_hash: str,
    metadata_hash: str,
    *,
    parse_status: str,
    sync_status: str,
) -> SRCReport:
    now = datetime.utcnow()
    report = SRCReport(
        source_type="periodic",
        external_id=ext_id,
        external_source_key=source_key,
        mcp_credential_profile_id=getattr(
            task,
            "mcp_credential_profile_id",
            None,
        ),
        raw_text=incoming.get("raw_text") or "",
        project_id=task.project_id,
        parse_status=parse_status,
        findings_count=0,
        verify_all=True,
        periodic_task_id=task.id,
        bounty_rule_version_id=task.bounty_rule_version_id,
        created_by=task.created_by,
        external_content_hash=content_hash,
        external_metadata_hash=metadata_hash,
        sync_status=sync_status,
        liansec_status="new",
        is_new=True,
        first_seen_at=now,
        last_seen_at=now,
        last_synced_at=now,
        display_severity="unknown",
        display_severity_source="none",
    )
    _apply_report_metadata(report, incoming, task)
    if report.external_state_group is None:
        report.external_state_group = external_state_group(
            report.external_state,
            incoming.get("external_state_group"),
        )
    if report.raw_text:
        report.last_content_changed_at = report.last_synced_at
    return report


def _insert_new_report(
    db: Session,
    report: SRCReport,
    source_key: str,
    ext_id: str,
) -> tuple[SRCReport, bool]:
    savepoint = db.begin_nested()
    try:
        db.add(report)
        db.flush()
        savepoint.commit()
        return report, True
    except IntegrityError:
        savepoint.rollback()
        existing = _load_existing(db, source_key, ext_id)
        if existing is None:
            raise
        return existing, False


def upsert_fetched_reports(
    reports: list[dict[str, Any]],
    task: SRCPeriodicTask,
    db: Session,
    *,
    execution: SRCPeriodicExecution | None = None,
    force_refresh: bool = False,
    target_external_id: str | None = None,
    queue_parse: bool = True,
    metadata_only: bool = False,
) -> dict[str, Any]:
    report_ids: list[int] = []
    new_report_ids: list[int] = []
    stats: dict[str, Any] = {
        "reports_fetched": 0,
        "reports_created": 0,
        "reports_updated": 0,
        "reports_unchanged": 0,
        "reports_content_changed": 0,
        "reports_failed": 0,
        "report_ids": report_ids,
        "new_report_ids": new_report_ids,
    }

    for incoming in reports:
        incoming = strip_nul_deep(incoming)
        ext_id = str(incoming.get("external_id") or "").strip()
        if not ext_id:
            continue
        if target_external_id and ext_id != str(target_external_id):
            continue

        source_key = source_key_for_report(task, incoming)
        content_hash = report_content_hash(incoming)
        existing = _load_existing(db, source_key, ext_id)
        if existing is None:
            existing = _load_legacy_periodic_existing(
                db,
                task,
                source_key,
                ext_id,
            )
        metadata_hash = _effective_metadata_hash(existing, incoming)

        sync_error = incoming.get("_sync_error")
        if sync_error:
            report = existing
            if report is None:
                report = _new_report(
                    incoming,
                    task,
                    ext_id,
                    source_key,
                    content_hash,
                    metadata_hash,
                    parse_status="失败",
                    sync_status="失败",
                )
                report, inserted = _insert_new_report(
                    db,
                    report,
                    source_key,
                    ext_id,
                )
                if not inserted:
                    report_ids.append(report.id)
                    stats["reports_failed"] += 1
                    _record_execution_report(
                        db,
                        execution,
                        task,
                        report,
                        "失败",
                        "skipped_failed",
                        str(sync_error),
                        {"sync_error": str(sync_error), "race_reloaded": True},
                    )
                    continue
            else:
                report.last_seen_at = datetime.utcnow()
            stats["reports_failed"] += 1
            report_ids.append(report.id)
            _record_execution_report(
                db,
                execution,
                task,
                report,
                "失败",
                "skipped_failed",
                str(sync_error),
                {"sync_error": str(sync_error)},
            )
            continue

        if existing is None:
            parse_status = (
                "待解析"
                if queue_parse and not metadata_only
                else "已完成"
            )
            report = _new_report(
                incoming,
                task,
                ext_id,
                source_key,
                content_hash,
                metadata_hash,
                parse_status=parse_status,
                sync_status="created",
            )
            report, inserted = _insert_new_report(
                db,
                report,
                source_key,
                ext_id,
            )
            if inserted:
                stats["reports_created"] += 1
                if queue_parse and not metadata_only:
                    stats["reports_fetched"] += 1
                report_ids.append(report.id)
                new_report_ids.append(report.id)
                _record_execution_report(
                    db,
                    execution,
                    task,
                    report,
                    "created",
                    (
                        "queued"
                        if queue_parse and not metadata_only
                        else "skipped_metadata_only"
                    ),
                    "new external report",
                )
                continue
            existing = report
            metadata_hash = _effective_metadata_hash(existing, incoming)

        report_ids.append(existing.id)
        if metadata_only:
            if existing.external_metadata_hash == metadata_hash:
                existing.last_seen_at = datetime.utcnow()
                existing.last_synced_at = existing.last_seen_at
                existing.sync_status = "unchanged"
                stats["reports_unchanged"] += 1
                _record_execution_report(
                    db,
                    execution,
                    task,
                    existing,
                    "unchanged",
                    "skipped_metadata_only",
                    "metadata already synced",
                )
            else:
                _apply_report_metadata(existing, incoming, task)
                existing.external_metadata_hash = metadata_hash
                existing.sync_status = "metadata_updated"
                stats["reports_updated"] += 1
                _record_execution_report(
                    db,
                    execution,
                    task,
                    existing,
                    "metadata_updated",
                    "skipped_metadata_only",
                    "metadata refresh",
                )
            continue

        if force_refresh or existing.external_content_hash != content_hash:
            existing.raw_text = incoming.get("raw_text") or ""
            existing.external_content_hash = content_hash
            existing.external_metadata_hash = metadata_hash
            existing.findings_count = 0
            existing.sync_status = "content_changed"
            existing.last_content_changed_at = datetime.utcnow()
            if queue_parse:
                existing.parse_status = "待解析"
                stats["reports_fetched"] += 1
            _apply_report_metadata(existing, incoming, task)
            stats["reports_content_changed"] += 1
            _record_execution_report(
                db,
                execution,
                task,
                existing,
                "content_changed",
                "queued" if queue_parse else "skipped",
                "report body changed",
            )
            continue

        if existing.external_metadata_hash != metadata_hash:
            _apply_report_metadata(existing, incoming, task)
            existing.external_metadata_hash = metadata_hash
            existing.sync_status = "metadata_updated"
            stats["reports_updated"] += 1
            _record_execution_report(
                db,
                execution,
                task,
                existing,
                "metadata_updated",
                "skipped_unchanged",
                "metadata or state changed",
            )
            continue

        if (
            queue_parse
            and existing.parse_status in ("completed", "已完成")
            and (existing.findings_count or 0) == 0
        ):
            existing.parse_status = "待解析"
            existing.sync_status = "queued_zero_finding_reparse"
            existing.last_seen_at = datetime.utcnow()
            existing.last_synced_at = existing.last_seen_at
            stats["reports_fetched"] += 1
            _record_execution_report(
                db,
                execution,
                task,
                existing,
                "unchanged",
                "queued",
                "zero-finding report queued for reparse",
            )
            continue

        existing.last_seen_at = datetime.utcnow()
        existing.last_synced_at = existing.last_seen_at
        existing.sync_status = "unchanged"
        stats["reports_unchanged"] += 1
        _record_execution_report(
            db,
            execution,
            task,
            existing,
            "unchanged",
            "skipped_unchanged",
            "report already synced",
        )

    if execution is not None:
        execution.fetched_report_ids = report_ids
    recompute_reports_by_ids(db, report_ids)
    db.flush()
    return stats
