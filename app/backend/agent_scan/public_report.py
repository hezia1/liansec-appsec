"""Public Agent Scan report share service."""

from __future__ import annotations

import hashlib
import posixpath
import secrets
import copy
from dataclasses import dataclass
from datetime import datetime
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken

from backend.agent_scan.checklist import compute_trust_score
from backend.agent_scan.coverage import (
    coverage_summary,
    finding_coverage_item_ids,
)
from backend.agent_scan.models import (
    AgentScanFinding,
    AgentScanReportShare,
    AgentScanTask,
    AgentScanTaskRun,
)
from backend.agent_scan.fp_memory import reportable_agent_scan_findings
from backend.agent_scan.retest import is_active_agent_scan_finding
from backend.agent_scan.public_report_i18n import (
    SCAN_MODE_LABELS,
    STATUS_LABELS,
    TARGET_TYPE_LABELS,
    label,
    public_finding_labels,
    public_summary_labels,
)
from backend.agent_scan.source_labels import build_effective_source_label
from backend.agent_scan.target_metadata import target_view_from_snapshot
from backend.agent_scan.timezone import format_beijing_datetime
from backend.core.config import get_setting
from backend.core.redact import redact_json_leaves, redact_text
from backend.services.agent_scan_vault import (
    AgentScanVaultError,
    _vault_fernet,
)


FINISHED_STATUSES = {"completed", "failed", "cancelled"}
PERMANENT_SHARE_EXPIRES_AT = datetime(9999, 12, 31, 23, 59, 59)
PUBLIC_REPORT_PATH_PREFIX = "/agent-scan/public/reports"
PUBLIC_SANDBOX_KEYS = {
    "verdict",
    "confidence",
    "target_component",
    "target_tool",
}
PUBLIC_RAW_DISPLAY_KEYS = (
    "vulnerable_code",
    "code_evidence",
    "fix_summary",
    "dynamic_probe_hint",
)


@dataclass(frozen=True)
class ReportShareToken:
    token: str
    expires_at: datetime
    newly_created: bool


def hash_report_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _encrypt_report_token(token: str) -> str:
    return _vault_fernet().encrypt(token.encode()).decode()


def _decrypt_report_token(token_ciphertext: str) -> str:
    return _vault_fernet().decrypt(token_ciphertext.encode()).decode()


def _create_report_share(
    db,
    task: AgentScanTask,
    user,
    now: datetime,
) -> ReportShareToken:
    token = secrets.token_urlsafe(32)
    share = AgentScanReportShare(
        task_id=task.id,
        token_hash=hash_report_token(token),
        token_ciphertext=_encrypt_report_token(token),
        created_by=getattr(user, "id", None),
        created_at=now,
        expires_at=PERMANENT_SHARE_EXPIRES_AT,
    )
    db.add(share)
    db.flush()
    db.refresh(share)
    return ReportShareToken(
        token=token,
        expires_at=share.expires_at,
        newly_created=True,
    )


def get_or_create_report_share(
    db,
    task: AgentScanTask,
    user,
) -> ReportShareToken | None:
    if task.status not in FINISHED_STATUSES:
        return None

    now = datetime.utcnow()
    shares = (
        db.query(AgentScanReportShare)
        .filter(
            AgentScanReportShare.task_id == task.id,
            AgentScanReportShare.revoked_at.is_(None),
        )
        .order_by(
            AgentScanReportShare.created_at.desc(),
            AgentScanReportShare.id.desc(),
        )
        .all()
    )
    for share in shares:
        try:
            token = _decrypt_report_token(share.token_ciphertext)
        except AgentScanVaultError:
            raise
        except (InvalidToken, ValueError):
            now = datetime.utcnow()
            share.revoked_at = now
            db.add(share)
            db.flush()
            continue
        return ReportShareToken(
            token=token,
            expires_at=share.expires_at,
            newly_created=False,
        )

    return _create_report_share(db, task, user, now)


def build_public_report_url(request, token: str) -> str:
    base_url = str(get_setting("service_url", "") or "").strip().rstrip("/")
    if not base_url:
        forwarded_proto = request.headers.get("x-forwarded-proto") if request else None
        scheme = forwarded_proto or getattr(getattr(request, "url", None), "scheme", None) or "http"
        forwarded_host = request.headers.get("x-forwarded-host") if request else None
        host = (
            forwarded_host
            or (request.headers.get("host") if request else None)
            or getattr(getattr(request, "url", None), "netloc", None)
        )
        base_url = f"{scheme}://{host}".rstrip("/") if host else str(getattr(request, "base_url", "")).rstrip("/")
    return f"{base_url}{PUBLIC_REPORT_PATH_PREFIX}/{token}"


def find_valid_report_share(db, token: str) -> AgentScanReportShare | None:
    return (
        db.query(AgentScanReportShare)
        .filter(
            AgentScanReportShare.token_hash == hash_report_token(token),
            AgentScanReportShare.revoked_at.is_(None),
        )
        .first()
    )


def mark_share_accessed(db, share: AgentScanReportShare) -> None:
    share.last_accessed_at = datetime.utcnow()
    share.access_count = int(share.access_count or 0) + 1
    db.add(share)
    db.flush()


def _dt(value: datetime | None) -> str | None:
    return format_beijing_datetime(value)


def _safe_relative_path(path: str | None) -> str | None:
    if not path:
        return None

    def public_path(candidate: str) -> str | None:
        parts: list[str] = []
        for part in str(candidate).replace("\\", "/").split("/"):
            if not part or part == ".":
                continue
            if part == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(part)
        return "/".join(parts) if parts else None

    normalized = str(path).replace("\\", "/")
    for marker in ("/workspaces/", "/agent_scan_uploads/"):
        if marker in normalized:
            relative = normalized.split(marker, 1)[1].lstrip("/")
            safe_relative = public_path(relative)
            parts = safe_relative.split("/") if safe_relative else []
            if len(parts) > 1:
                return "/".join(parts[1:])
            return "/".join(parts) if parts else None
    parsed = urlsplit(normalized)
    candidate = parsed.path if parsed.scheme else normalized
    if candidate.startswith("/"):
        return posixpath.basename(candidate.rstrip("/"))
    return public_path(candidate.lstrip("/"))


def _finding_raw_value(finding: AgentScanFinding, key: str) -> Any:
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    value = raw.get(key)
    if isinstance(value, dict) or isinstance(value, list):
        return _redacted_json(value)
    if isinstance(value, str):
        return redact_text(value)
    return value


def build_public_sandbox_summary(
    finding: AgentScanFinding,
) -> dict[str, Any] | None:
    evidence = (
        dict(finding.sandbox_evidence)
        if isinstance(finding.sandbox_evidence, dict)
        else {}
    )
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    summary = {}
    for key in PUBLIC_SANDBOX_KEYS:
        value = evidence.get(key)
        if value is None:
            value = raw.get(key)
        if value is None:
            continue
        if isinstance(value, dict) or isinstance(value, list):
            summary[key] = _redacted_json(value)
        elif isinstance(value, str):
            summary[key] = redact_text(value)
        else:
            summary[key] = value
    return summary or None


def _finding_to_coverage_dict(finding: AgentScanFinding) -> dict[str, Any]:
    raw_json = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    return {
        "source": finding.source,
        "category": finding.category,
        "rule_id": finding.rule_id,
        "risk_tag": finding.risk_tag,
        "raw_json": raw_json,
    }


def _finding_response(finding: AgentScanFinding) -> dict[str, Any]:
    effective = finding.effective_severity or finding.severity
    original = finding.original_severity or finding.severity
    response = {
        "id": finding.id,
        "source": finding.source,
        "category": finding.category,
        "rule_id": finding.rule_id,
        "title": redact_text(finding.title or ""),
        "severity": effective,
        "original_severity": original,
        "effective_severity": effective,
        "severity_adjustment": finding.severity_adjustment,
        "risk_tag": finding.risk_tag,
        "file_path": _safe_relative_path(finding.file_path),
        "line_number": finding.line_number,
        "description": redact_text(finding.description or ""),
        "recommendation": redact_text(finding.recommendation or ""),
        "cwe_id": finding.cwe_id,
        "ai_verdict": finding.ai_verdict,
        "ai_confidence": finding.ai_confidence,
        "ai_reason": redact_text(finding.ai_reason or ""),
        "sandbox_verified": bool(finding.sandbox_verified),
        "sandbox_evidence": build_public_sandbox_summary(finding),
        "coverage_item_ids": finding_coverage_item_ids(
            _finding_to_coverage_dict(finding)
        ),
        "status": finding.status,
        "lifecycle_status": finding.lifecycle_status,
        "baseline_finding_id": finding.baseline_finding_id,
    }
    response.update(public_finding_labels(response))
    for key in PUBLIC_RAW_DISPLAY_KEYS:
        value = _finding_raw_value(finding, key)
        if value is not None:
            response[key] = value
    return response


def _public_coverage_summary(
    checklist: dict[str, Any],
) -> dict[str, Any] | None:
    matrix = checklist.get("coverage_matrix")
    if isinstance(matrix, dict):
        return coverage_summary(matrix)
    if "coverage_pct" in checklist:
        return {"coverage_pct": checklist.get("coverage_pct")}
    return None


def _coverage_pct(
    summary: dict[str, Any] | None,
    checklist: dict[str, Any],
) -> float:
    if isinstance(summary, dict):
        value = summary.get("coverage_pct")
        if value is None:
            value = summary.get("coverage_percent")
        try:
            return float(value)
        except (TypeError, ValueError):
            pass
    try:
        return float(checklist.get("coverage_pct", 0) or 0)
    except (TypeError, ValueError):
        return 0.0


def _redacted_json(value: Any) -> Any:
    redacted = redact_json_leaves(value)
    if isinstance(redacted, dict):
        return {key: _redacted_json(item) for key, item in redacted.items()}
    if isinstance(redacted, list):
        return [_redacted_json(item) for item in redacted]
    if isinstance(redacted, str):
        return redact_text(redacted)
    return redacted


def _public_effective_source_label(target_view: Any | None) -> str | None:
    if not target_view:
        return None
    source_type = getattr(target_view, "source_type", None)
    if source_type:
        return build_effective_source_label(
            source_type=source_type,
            source_value=getattr(target_view, "source_value", None),
            git_ref=getattr(target_view, "git_ref", None),
            source_subdir=getattr(target_view, "source_subdir", None),
        )
    label_value = getattr(target_view, "effective_source_label", None)
    return redact_text(label_value) if label_value else None


_RUN_MIRRORED_FIELDS = (
    "status",
    "scan_mode",
    "scan_config",
    "progress",
    "started_at",
    "completed_at",
    "duration_ms",
    "summary",
    "trust_score",
    "checklist",
)


_TERMINAL_TASK_STATUSES = {"completed", "failed", "cancelled"}
_ACTIVE_RUN_STATUSES = {"pending", "running"}


def _run_is_stale_for_terminal_task(
    task: AgentScanTask,
    run: AgentScanTaskRun | None,
) -> bool:
    return bool(
        run
        and task.status in _TERMINAL_TASK_STATUSES
        and run.status in _ACTIVE_RUN_STATUSES
    )


def _current_run_for_task(db, task: AgentScanTask) -> AgentScanTaskRun | None:
    if not task.current_run_id:
        return None
    run = db.query(AgentScanTaskRun).filter_by(id=task.current_run_id).first()
    if _run_is_stale_for_terminal_task(task, run):
        return None
    return run if run and run.task_id == task.id else None


def _task_view_for_current_run(
    task: AgentScanTask,
    run: AgentScanTaskRun | None,
):
    view = SimpleNamespace(
        id=task.id,
        target_id=task.target_id,
        current_run_id=task.current_run_id,
        target_type=task.target_type,
        target=task.target,
        created_at=task.created_at,
    )
    source = run or task
    for field in _RUN_MIRRORED_FIELDS:
        setattr(view, field, getattr(source, field, None))
    if run is not None:
        scan_config = (
            copy.deepcopy(run.scan_config)
            if isinstance(run.scan_config, dict)
            else copy.deepcopy(task.scan_config)
            if isinstance(task.scan_config, dict)
            else run.scan_config
        )
        if isinstance(scan_config, dict) and isinstance(run.target_snapshot, dict):
            scan_config["target_snapshot"] = copy.deepcopy(run.target_snapshot)
        view.scan_config = scan_config
        view.run_id = run.id
        view.run_number = run.run_number
        view.requested_execution_mode = run.requested_execution_mode
        view.execution_mode = run.execution_mode
        view.baseline_run_id = run.baseline_run_id
    else:
        view.run_id = None
        view.run_number = None
        view.requested_execution_mode = None
        view.execution_mode = None
        view.baseline_run_id = None
    return view


def build_public_agent_scan_report(
    db,
    task: AgentScanTask,
    share: AgentScanReportShare | None = None,
) -> dict[str, Any]:
    current_run = _current_run_for_task(db, task)
    response_task = _task_view_for_current_run(task, current_run)
    target_view = target_view_from_snapshot(response_task, task.target)
    target_type = target_view.target_type if target_view else response_task.target_type
    findings_query = (
        db.query(AgentScanFinding)
        .filter(AgentScanFinding.scan_task_id == task.id)
    )
    if current_run is not None:
        findings_query = findings_query.filter(
            AgentScanFinding.scan_run_id == task.current_run_id
        )
    findings = reportable_agent_scan_findings(
        findings_query.order_by(AgentScanFinding.id.asc()).all()
    )
    checklist = (
        response_task.checklist if isinstance(response_task.checklist, dict) else {}
    )
    public_findings = [_finding_response(finding) for finding in findings]
    summary = _public_coverage_summary(checklist)
    coverage_pct = _coverage_pct(summary, checklist)

    return {
        "task": {
            "id": task.id,
            "current_run_id": task.current_run_id,
            "run_id": response_task.run_id,
            "run_number": response_task.run_number,
            "requested_execution_mode": response_task.requested_execution_mode,
            "execution_mode": response_task.execution_mode,
            "baseline_run_id": response_task.baseline_run_id,
            "status": response_task.status,
            "status_label": label(STATUS_LABELS, response_task.status),
            "scan_mode": response_task.scan_mode,
            "scan_mode_label": label(SCAN_MODE_LABELS, response_task.scan_mode),
            "target_type": target_type,
            "target_type_label": label(TARGET_TYPE_LABELS, target_type),
            "target_name": target_view.name if target_view else None,
            "source_subdir": (
                getattr(target_view, "source_subdir", None)
                if target_view
                else None
            ),
            "effective_source_label": (
                _public_effective_source_label(target_view)
            ),
            "summary": _redacted_json(response_task.summary or {}),
            "summary_labels": public_summary_labels(response_task.summary),
            "checklist": _redacted_json(checklist),
            "coverage_summary": summary,
            "trust_score": compute_trust_score(
                [
                    finding
                    for finding in public_findings
                    if is_active_agent_scan_finding(finding)
                ],
                coverage_pct,
            ),
            "started_at": _dt(response_task.started_at),
            "completed_at": _dt(response_task.completed_at),
            "duration_ms": response_task.duration_ms,
            "created_at": _dt(task.created_at),
        },
        "findings": public_findings,
        "expires_at": None,
        "expires_label": "永久有效",
    }
