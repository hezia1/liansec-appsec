"""Celery task for executing security scans.

Works both as a Celery task (when Celery is installed) and as a plain function
called via FastAPI BackgroundTasks (when Celery is not available).
"""

import json
import logging
import os
from datetime import datetime, timedelta
from uuid import uuid4

from sqlalchemy import text

from backend.core.celery_app import UNBOUNDED_SOURCE_SCAN, celery_app
from backend.core.config import get_setting
from backend.core.database import SessionLocal
from backend.core.trace_context import get_trace_id, new_trace_id, reset_trace_id, set_trace_id
from backend.db.models import (
    PRWebhookThrottleState,
    Project,
    ProjectVulnerability,
    ScanTask,
    ScanFinding,
)
from backend.services.result_parser import normalize_finding
from backend.services.scan_diagnostics import record_scan_diagnostic
from backend.services.container_iac.runner import run_container_iac_scan
from backend.services.workspace_source import (
    can_use_local_workspace_fallback,
)
from backend.services.grc_result_assembler import TERMINAL as GRC_LANE_TERMINAL
from backend.tasks.grc_callback_task import notify_grc_group_terminal

logger = logging.getLogger(__name__)

# Import Celery timeout exceptions (graceful fallback if celery not installed)
try:
    from celery.exceptions import SoftTimeLimitExceeded, TimeLimitExceeded
except ImportError:
    class SoftTimeLimitExceeded(Exception): pass
    class TimeLimitExceeded(Exception): pass


def _audit_time_remaining(task, celery_task=None, *, now=None):
    """Leave time for saving/reporting before the effective queue soft limit."""
    soft_limit = float(get_setting('celery_soft_time_limit', '1800'))
    request = getattr(celery_task, 'request', None)
    limits = getattr(request, 'timelimit', None)
    if isinstance(limits, (tuple, list)) and len(limits) == 2 and limits[1]:
        soft_limit = min(soft_limit, float(limits[1]))
    elapsed = max(0, ((now or datetime.utcnow()) - task.started_at).total_seconds()) if task.started_at else 0
    return max(.01, soft_limit - elapsed - 60)


def _is_timeout_error(error_msg: str) -> bool:
    """Check if an error message indicates a timeout."""
    if not error_msg:
        return False
    lower = error_msg.lower()
    return "timed out" in lower or "timeout" in lower


def _update_state(self, **kwargs):
    """Safely call self.update_state() — no-op if self is None (BackgroundTasks mode)."""
    if self is not None and hasattr(self, "update_state"):
        try:
            self.update_state(**kwargs)
        except Exception:
            pass


SCAN_LOG_MAX_BYTES = 200_000


def _is_pr_webhook_sast_task(task: ScanTask) -> bool:
    if task.trigger_type != "pr_webhook":
        return False
    scan_type = str(task.scan_type or "").lower()
    if scan_type == "sast":
        return True
    try:
        config = json.loads(task.scan_config or "{}")
    except (TypeError, json.JSONDecodeError):
        config = {}
    if not isinstance(config, dict):
        return False
    split_kind = str(config.get("split_kind") or "").lower()
    return split_kind == "sast" or bool(config.get("enable_sast"))


def _is_pr_webhook_sast_discovery_task(task: ScanTask) -> bool:
    return (
        _is_pr_webhook_sast_task(task)
        and task.scan_mode == "pr"
        and task.scan_type == "sast"
    )


def _store_sast_discovery_snapshot(
    task: ScanTask,
    active_vulnerability_ids,
) -> None:
    try:
        config = json.loads(task.scan_config or "{}")
    except (TypeError, json.JSONDecodeError):
        config = {}
    if not isinstance(config, dict):
        config = {}
    ids = sorted(
        {
            int(vuln_id)
            for vuln_id in (active_vulnerability_ids or ())
            if isinstance(vuln_id, int)
            and not isinstance(vuln_id, bool)
            and vuln_id > 0
        }
    )
    config["sast_discovery_vulnerability_ids"] = ids
    task.scan_config = json.dumps(config, ensure_ascii=False)


def _merge_persisted_scan_config(task: ScanTask, scan_request_dict: dict) -> dict:
    try:
        existing = json.loads(task.scan_config or "{}")
    except (TypeError, json.JSONDecodeError):
        existing = {}
    if not isinstance(existing, dict):
        existing = {}
    merged = {**existing, **scan_request_dict}
    task.scan_config = json.dumps(merged, ensure_ascii=False)
    return merged


def _positive_int_tuple(value) -> tuple[int, ...] | None:
    if not isinstance(value, list):
        return None
    ids: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or item <= 0:
            return None
        ids.append(item)
    return tuple(sorted(set(ids)))


def _load_task_scan_config(task: ScanTask) -> dict:
    try:
        config = json.loads(task.scan_config or "{}")
    except (TypeError, json.JSONDecodeError):
        return {}
    return config if isinstance(config, dict) else {}


def _validate_pr_webhook_retest_anchor(
    db,
    task: ScanTask,
    expected_ids: tuple[int, ...],
) -> str | None:
    """Ensure automatic PR SAST retest IDs still match the durable baseline."""

    if task.trigger_type != "pr_webhook" or task.scan_mode != "retest":
        return None
    if not _is_pr_webhook_sast_task(task):
        return None
    config = _load_task_scan_config(task)
    resolution = config.get("sast_resolution")
    if (
        not isinstance(resolution, dict)
        or resolution.get("resolved_sast_mode") != "retest"
    ):
        return None
    pr_throttle = config.get("pr_throttle")
    if not isinstance(pr_throttle, dict):
        return "sast_retest_anchor_state_missing"
    state_id = pr_throttle.get("state_id")
    if isinstance(state_id, bool) or not isinstance(state_id, int) or state_id <= 0:
        return "sast_retest_anchor_state_missing"
    state = db.get(PRWebhookThrottleState, state_id)
    if state is None:
        return "sast_retest_anchor_state_missing"
    if (
        state.project_id != task.project_id
        or state.provider != task.pr_source
        or state.pr_id != task.pr_id
        or state.source_branch != task.branch
        or state.target_branch != task.base_branch
    ):
        return "sast_retest_anchor_scope_mismatch"
    baseline_task_id = resolution.get("baseline_task_id")
    if (
        isinstance(baseline_task_id, bool)
        or not isinstance(baseline_task_id, int)
        or baseline_task_id <= 0
        or baseline_task_id != state.last_sast_discovery_task_id
    ):
        return "sast_retest_anchor_baseline_mismatch"
    snapshot = _positive_int_tuple(
        state.last_sast_discovery_vulnerability_ids_json
    )
    if snapshot is None:
        return "sast_retest_anchor_snapshot_missing"
    eligible_ids = tuple(
        row[0]
        for row in db.query(ProjectVulnerability.id)
        .filter(
            ProjectVulnerability.id.in_(snapshot),
            ProjectVulnerability.project_id == task.project_id,
            ProjectVulnerability.branch == task.branch,
            ProjectVulnerability.status == "open",
            ProjectVulnerability.is_fp.is_(False),
            ProjectVulnerability.suppressed_at.is_(None),
            ProjectVulnerability.source_class == "sast",
        )
        .order_by(ProjectVulnerability.id)
        .all()
    )
    if tuple(sorted(expected_ids)) != eligible_ids:
        return "sast_retest_anchor_ids_mismatch"
    return None


def _enqueue_or_dispatch_pr_webhook_sast_effects(
    db,
    task: ScanTask,
    *,
    findings: list[dict],
    summary: dict,
    scan_request_dict: dict,
) -> bool:
    """Queue durable outbox effects for PR webhook SAST tasks.

    Returns True when this task was handled by the outbox path.
    """

    if not _is_pr_webhook_sast_task(task):
        return False
    from backend.services.scan_effects import enqueue_scan_effects

    notify = scan_request_dict.get("notify")
    callback_url = scan_request_dict.get("callback_url") or task.callback_url
    enqueue_scan_effects(
        db,
        task,
        findings=findings,
        summary=summary,
        notify=notify if isinstance(notify, dict) else None,
        callback_url=callback_url,
    )
    return True


def scan_log(db, task: ScanTask, level: str, msg: str, commit: bool = True) -> None:
    """Append a structured log line to ScanTask.log_text.

    Caps the field at ~200KB by dropping the oldest half when the limit is
    hit. Also mirrors to the standard logger so logs still go to stdout /
    `docker compose logs worker`.
    """
    line = f"[{datetime.utcnow().isoformat(timespec='seconds')}Z] [{level:5s}] {msg}"
    logger.info(f"scan#{task.id if task else '?'} {line}")
    if task is None:
        return
    existing = task.log_text or ""
    combined = f"{existing}\n{line}" if existing else line
    if len(combined) > SCAN_LOG_MAX_BYTES:
        combined = combined[len(combined) - SCAN_LOG_MAX_BYTES // 2:]
        combined = "...<truncated>...\n" + combined
    task.log_text = combined
    if commit:
        try:
            db.commit()
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass


def _run_container_iac_lane(
    workspace_dir: str,
    scan_config: dict,
    *,
    db=None,
    project_context: dict | None = None,
) -> dict:
    timeout = _get_int_setting("container_iac_tool_timeout_seconds", 300)
    result = run_container_iac_scan(
        workspace_dir,
        db=db,
        target=scan_config.get("container_iac_target"),
        target_paths=scan_config.get("target_files"),
        timeout=timeout,
        disabled_tools=scan_config.get("container_iac_disabled_tools"),
        enable_ai=bool(scan_config.get("enable_container_iac_ai", True)),
        container_iac_skill_mode=scan_config.get("container_iac_skill_mode"),
        container_iac_skill_overrides=scan_config.get("container_iac_skill_overrides"),
        container_iac_disabled_default_skills=scan_config.get(
            "container_iac_disabled_default_skills"
        ),
        project_context=project_context,
    )
    return {
        "status": result.status,
        "findings": result.findings,
        "summary": result.summary,
    }


def _empty_scan_summary() -> dict:
    return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def _active_retest_findings_for_external_delivery(
    findings: list[dict],
) -> list[dict]:
    active: list[dict] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        lifecycle_status = str(finding.get("lifecycle_status") or "").lower()
        if lifecycle_status not in {"still_open", "needs_review"}:
            continue
        active.append(
            {
                "title": str(finding.get("title") or "Retest finding")[:500],
                "severity": str(finding.get("severity") or "INFO").upper(),
                "file_path": str(finding.get("file_path") or "")[:500],
                "line_number": finding.get("line_number"),
                "lifecycle_status": lifecycle_status,
            }
        )
    return active


def _retest_external_summary(summary: dict, findings: list[dict]) -> dict:
    external_summary = dict(summary or {})
    active_findings = _active_retest_findings_for_external_delivery(findings)
    severity_counts = _empty_scan_summary()
    severity_counts["total"] = len(active_findings)
    for finding in active_findings:
        severity = str(finding.get("severity") or "").lower()
        if severity in severity_counts and severity != "total":
            severity_counts[severity] += 1
    external_summary.update(severity_counts)
    external_summary["active_total"] = len(active_findings)
    return external_summary


def _retest_needs_review_verdicts(expected_ids: tuple[int, ...]) -> list[dict]:
    return [
        {
            "vuln_id": vuln_id,
            "verdict": "BASELINE_UNAVAILABLE",
            "explanation": (
                "Frozen baseline row was unavailable in the current scoped "
                "project state; manual review is required."
            ),
        }
        for vuln_id in expected_ids
    ]


def _container_iac_task_summary(container_summary: dict, findings: list[dict]) -> dict:
    """Wrap Container/IaC details in the generic scan summary contract."""
    summary = _empty_scan_summary()
    summary["total"] = len(findings)
    for finding in findings:
        severity = str(finding.get("severity") or "").lower()
        if severity in summary and severity != "total":
            summary[severity] += 1
    container_details = dict(container_summary or {})
    container_details.setdefault("finding_count", len(findings))
    summary["container_iac"] = container_details
    summary["container_iac_targets"] = container_details.get("target_count", 0)
    summary["container_iac_priority_counts"] = container_details.get(
        "container_iac_priority_counts",
        container_details.get("priority_counts", {}),
    )
    return summary


def _container_iac_task_outcome(result: dict) -> tuple[str, str | None]:
    """Map lane evidence to the persisted generic task status truthfully."""
    runner_status = str(result.get("status") or "").strip().lower()
    summary = result.get("summary") or {}
    partial_reasons = [
        str(reason).strip()
        for reason in (summary.get("partial_reasons") or [])
        if str(reason).strip()
    ]
    tool_status = summary.get("tool_status") or {}
    tool_states = [
        str(item.get("status") or "").strip().lower()
        for item in tool_status.values()
        if isinstance(item, dict)
    ] if isinstance(tool_status, dict) else []

    if runner_status == "skipped":
        # ``skipped`` is a lane-runner outcome, not a generic ScanTask status.
        # Persist a terminal partial result so group aggregation cannot hang.
        status = "completed_partial"
    elif runner_status in {"failed", "timeout"}:
        status = "failed"
    elif (
        any(state not in {"disabled", "skipped"} for state in tool_states)
        and not any(state == "completed" for state in tool_states)
        and not result.get("findings")
    ):
        status = "failed"
    elif partial_reasons:
        status = "completed_partial"
    else:
        status = "completed"

    if status == "completed":
        return status, None
    detail = "; ".join(partial_reasons) or f"container_iac_{status}"
    return status, detail[:4000]


def _persist_container_iac_authority(
    task: ScanTask,
    container_summary: dict,
    findings: list[dict],
) -> None:
    try:
        config = json.loads(task.scan_config or "{}")
    except (TypeError, json.JSONDecodeError):
        config = {}
    if not isinstance(config, dict):
        config = {}
    authoritative_sources: list[str] = []
    tool_status = container_summary.get("tool_status") or {}
    if isinstance(tool_status, dict):
        for tool_name, status in tool_status.items():
            if isinstance(status, dict) and status.get("status") == "completed":
                source = str(tool_name or "").strip().lower()
                if source and source not in authoritative_sources:
                    authoritative_sources.append(source)
    for finding in findings:
        source = str(finding.get("source") or "").strip().lower()
        if source.startswith("ciac_ai_") and source not in authoritative_sources:
            authoritative_sources.append(source)
    config["container_iac_authoritative_sources"] = authoritative_sources
    task.scan_config = json.dumps(config)


def _get_int_setting(key: str, default: int) -> int:
    try:
        return int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        logger.warning("Invalid integer setting %s; falling back to %s", key, default)
        return default


def _finding_raw_json_text(value) -> str | None:
    if value is None or isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)[:1000]


def _add_container_iac_findings(db, task: ScanTask, findings: list[dict]) -> None:
    for item in findings:
        finding = ScanFinding(
            scan_task_id=task.id,
            source=item.get("source") or "container_iac",
            title=item.get("title") or "Container/IaC finding",
            severity=(item.get("severity") or "MEDIUM").upper(),
            file_path=item.get("file_path") or "",
            line_number=item.get("line_number") or item.get("line"),
            description=item.get("description") or "",
            recommendation=item.get("recommendation") or "",
            cwe_id=item.get("cwe_id"),
            fingerprint=item.get("fingerprint"),
            priority=item.get("priority"),
            raw_json=_finding_raw_json_text(item.get("raw_json"))
            or json.dumps(item, ensure_ascii=False),
        )
        db.add(finding)


def _sca_graph_summary_for_task(sbom) -> dict | None:
    """Return a JSON-safe dependency graph summary for a scan task."""
    raw_summary = getattr(sbom, "dependency_graph_summary", None)
    if not raw_summary:
        return None
    try:
        summary = json.loads(raw_summary)
    except (json.JSONDecodeError, TypeError):
        return None
    return summary if isinstance(summary, dict) else None


def _log_sca_graph_summary(db, task: ScanTask, summary: dict | None) -> None:
    """Write a user-visible dependency graph summary to the scan log."""
    if not summary:
        return
    coverage = summary.get("coverage_ratio", summary.get("coverage", 0))
    try:
        coverage_pct = f"{float(coverage) * 100:.1f}%"
    except (TypeError, ValueError):
        coverage_pct = "unknown"
    scan_log(
        db,
        task,
        "INFO",
        "Dependency graph: "
        f"status={summary.get('status', 'unknown')}, "
        f"coverage={coverage_pct}, "
        f"direct={summary.get('direct_count', 0)}, "
        f"transitive={summary.get('transitive_count', 0)}, "
        f"unknown={summary.get('unknown_count', 0)}",
    )
    partial_reasons = summary.get("partial_reasons") or []
    if isinstance(partial_reasons, str):
        partial_reasons = [partial_reasons]
    elif not isinstance(partial_reasons, list):
        partial_reasons = []
    if partial_reasons:
        scan_log(
            db,
            task,
            "WARN",
            "Dependency graph partial: "
            + "; ".join(str(reason) for reason in partial_reasons[:3]),
        )


def _apply_sca_summary_diagnostics(
    summary: dict,
    dependency_graph_summary: dict | None,
    grype_error: str | None = None,
) -> dict:
    """Merge SCA diagnostic summary fields into a scan summary."""
    summary["dependency_graph"] = dependency_graph_summary
    if grype_error:
        summary["grype_error"] = grype_error
        summary["grype_scan_succeeded"] = False
    return summary


def _run_sca_lane(
    db,
    task,
    worker,
    workspace_dir,
    denoise,
    *,
    dedicated,
    precomputed_sbom=None,
    architecture_profile=None,
):
    """Run one SBOM pipeline. Keep inventory, matching and reconciliation distinct."""
    import asyncio
    from backend.services.sbom_service import (
        coverage_warning, direct_version_gaps, generate_and_store_sbom, run_grype_on_sbom,
    )
    from backend.services.result_integrity import import_gaps
    from backend.services.vuln_reconciler import reconcile_sca_vulnerabilities

    task.grype_scan_succeeded = False
    _update_progress(db, task, worker, 10 if dedicated else 55, "generating_sbom")
    loop = asyncio.new_event_loop()
    try:
        if precomputed_sbom is not None:
            sbom = precomputed_sbom
        else:
            sbom = loop.run_until_complete(generate_and_store_sbom(
                db, task.project_id, workspace_dir, branch=task.branch or "main", scan_task_id=task.id,
            ))
        if not sbom:
            return [], {"sca": True, "grype_scan_succeeded": False,
                        "warning": "组件清单生成失败，未执行漏洞匹配。"}, "failed"
        graph = _sca_graph_summary_for_task(sbom)
        _log_sca_graph_summary(db, task, graph)
        _update_progress(db, task, worker, 40 if dedicated else 65, "scanning_vulnerabilities")
        try:
            result = loop.run_until_complete(run_grype_on_sbom(
                db, sbom.id, raw_sbom_json=getattr(sbom, "_unredacted_sbom_json", None),
            ))
        except Exception:
            db.rollback()
            logger.exception("Grype matching failed for task %s", task.id)
            result = {"error": "漏洞匹配异常，详见任务日志。"}
    finally:
        loop.close()

    summary = {"sca": True, "sbom_id": sbom.id, "total_components": sbom.total_components}
    if not isinstance(result, dict) or ("total" not in result and not result.get("error")):
        result = {"error": "未收到完整匹配结果"}
    _apply_sca_summary_diagnostics(summary, graph, result.get("error"))
    if result.get("error"):
        summary.update(warning="已生成组件清单，漏洞匹配失败，结果不可用。", total_vulnerabilities=None)
        return [], summary, "completed_partial"

    unresolved = max(result.get("unresolved", 0), import_gaps(sbom))
    versions = direct_version_gaps(db, sbom.id)
    task.grype_scan_succeeded = not (unresolved or versions)
    summary.update(grype_scan_succeeded=task.grype_scan_succeeded, sca_unresolved=unresolved,
                   sca_version_gaps=versions,
                   total_vulnerabilities=result["total"],
                   sca_severity_conflicts=result.get("severity_conflicts", 0))
    if unresolved or versions:
        summary["warning"] = coverage_warning(unresolved, versions) + "。未自动结案。"
    db.commit()
    if denoise and (result.get("CRITICAL", 0) + result.get("HIGH", 0) + result.get("MEDIUM", 0)):
        from backend.services.sca_denoise import run_sca_denoise_and_propagate
        try:
            outcome = run_sca_denoise_and_propagate(
                db,
                task,
                sbom.id,
                progress_end=95 if dedicated else 85,
                architecture_profile=architecture_profile,
                workspace_dir=workspace_dir,
            )
        except Exception:
            db.rollback()
            logger.exception("SCA priority review failed for task %s", task.id)
            outcome = {"failed": True, "error": "降噪失败，保留原始匹配。"}
        _refresh_db(db)
        if outcome.get("loaded_skill"):
            summary["sca_denoise_skill"] = outcome["loaded_skill"]
        summary.update(denoise_failed=bool(outcome.get("failed")), denoise_reason=outcome.get("error"),
                       denoise_updated=outcome.get("updated", 0), denoise_total=outcome.get("total", 0))

    # Publish the final priorities once. A failed write must not look like a clean scan.
    findings = _emit_sca_findings_to_scan(db, task, sbom)
    if len(findings) != result["total"] or sbom.total_vulnerabilities != len(findings):
        db.rollback()
        task.grype_scan_succeeded = False
        raise ValueError("SCA 结果与组件清单中的匹配数量不一致")
    db.commit()
    if task.project_id is not None:
        try:
            reconcile_sca_vulnerabilities(
                db, task.id, task.project_id, sbom.id,
                preserve_existing_severity=bool(summary.get("denoise_failed")),
            )
        except Exception:
            db.rollback()
            logger.exception("SCA reconciliation failed for task %s", task.id)
            summary["warning"] = summary.get("warning", "") + "项目台账同步失败，请复核。"
    return findings, summary, "completed_partial" if summary.get("warning") else "completed"


def _finding_summary(findings):
    from backend.services.result_integrity import json_object
    summary = _empty_scan_summary()
    summary["total"] = len(findings)
    summary["severity_conflicts"] = sum(
        bool(row.get("severity_conflict") or json_object(row.get("raw_json")).get("liansec_severities"))
        for row in findings
    )
    for row in findings:
        level = str(row.get("severity") or "unknown").lower()
        if level not in summary or level == "total":
            level = "unknown"
        summary[level] = summary.get(level, 0) + 1
    return summary


def _extract_vulnerable_code_snippet(
    workspace_dir: str | None,
    file_path: str | None,
    line_start: int | None,
    line_end: int | None,
) -> str | None:
    """Read a bounded source snippet for findings that only provide location."""
    if not workspace_dir or not file_path or line_start is None:
        return None
    try:
        start = max(1, int(line_start))
        end = int(line_end) if line_end is not None else start
    except (TypeError, ValueError):
        return None
    end = max(start, min(end, start + 80))

    root = os.path.realpath(workspace_dir)
    candidate = file_path
    if not os.path.isabs(candidate):
        candidate = os.path.join(root, candidate)
    candidate = os.path.realpath(candidate)

    try:
        if os.path.commonpath([root, candidate]) != root:
            return None
    except ValueError:
        return None
    if not os.path.isfile(candidate):
        return None

    try:
        lines: list[str] = []
        with open(candidate, encoding="utf-8", errors="replace") as handle:
            for current_line, source_line in enumerate(handle, start=1):
                if current_line < start:
                    continue
                if current_line > end:
                    break
                lines.append(f"{current_line}: {source_line.rstrip()}")
        snippet = "\n".join(lines).strip()
        return snippet[:8000] if snippet else None
    except OSError:
        return None


def _record_sast_ai_diagnostics(db, task: ScanTask, ai_result: dict) -> None:
    """Best-effort diagnostic events for SAST AI scan rounds and summary."""
    try:
        for item in ai_result.get("round_diagnostics", []) or []:
            round_level = "info"
            if _ai_round_has_error(item):
                round_level = "error"
            elif item.get("hit_max_turns"):
                round_level = "warn"
            record_scan_diagnostic(
                db,
                task_type="scan",
                task_id=task.id,
                project_id=task.project_id,
                stage="sast_ai",
                tool="claude",
                level=round_level,
                message=(
                    f"SAST AI round {item.get('round', '?')} completed"
                ),
                data=item,
                commit=False,
            )
        summary_level = "info"
        if ai_result.get("error"):
            summary_level = "error"
        elif (
            ai_result.get("partial")
            or ai_result.get("incomplete")
            or ai_result.get("fallback_used")
            or ai_result.get("warning")
        ):
            summary_level = "warn"
        elif any(
            _ai_round_has_error(item)
            for item in ai_result.get("round_diagnostics", []) or []
        ):
            summary_level = "error"
        record_scan_diagnostic(
            db,
            task_type="scan",
            task_id=task.id,
            project_id=task.project_id,
            stage="sast_ai",
            tool="claude",
            level=summary_level,
            message="SAST AI scan completed",
            data={
                "rounds_used": ai_result.get("rounds_used", 1),
                "findings": len(ai_result.get("findings", []) or []),
                "hit_max_turns": bool(ai_result.get("hit_max_turns")),
                "truncated": bool(ai_result.get("truncated")),
                "warning": ai_result.get("warning"),
                "error": ai_result.get("error"),
                "partial": bool(
                    ai_result.get("partial") or ai_result.get("incomplete")
                ),
                "partial_reason": ai_result.get("partial_reason"),
                "fallback_used": ai_result.get("fallback_used"),
            },
            commit=False,
        )
    except Exception:
        logger.warning(
            "Failed to record SAST AI diagnostics for scan task %s",
            getattr(task, "id", "?"),
            exc_info=True,
        )


def _ai_round_has_error(item: dict) -> bool:
    if not isinstance(item, dict):
        return False
    return bool(
        item.get("timeout")
        or item.get("timed_out")
        or item.get("error")
        or item.get("error_type")
        or item.get("returncode") not in (None, 0)
    )


def _record_terminal_scan_failure_diagnostic(
    db,
    task: ScanTask,
    *,
    error_type: str,
    error_message: str | None,
) -> None:
    """Best-effort terminal diagnostic for hard scan failures/timeouts."""
    try:
        record_scan_diagnostic(
            db,
            task_type="scan",
            task_id=task.id,
            project_id=task.project_id,
            stage="scan_summary",
            tool="system",
            level="error",
            message=f"Scan finished with status {task.status}",
            data={
                "status": task.status,
                "error_type": error_type,
                "error_message": error_message,
                "ai_scan_succeeded": task.ai_scan_succeeded,
                "grype_scan_succeeded": task.grype_scan_succeeded,
            },
        )
    except Exception:
        logger.warning(
            "Failed to record terminal scan failure diagnostic for task %s",
            getattr(task, "id", "?"),
            exc_info=True,
        )


def _run_sast_semgrep_diagnostics(
    db,
    task: ScanTask,
    workspace_dir: str,
    language: str | None,
    languages: list[str] | None = None,
    review_candidates: list | None = None,
) -> dict:
    """Best-effort Semgrep diagnostic pass for normal project SAST scans."""
    try:
        from backend.services import tool_scanner
        from backend.core.config import get_setting

        timeout = int(get_setting("semgrep_scan_timeout", "300"))

        results = tool_scanner.run_tool_scan(
            workspace_dir,
            tool_types=["semgrep"],
            language=language,
            languages=languages,
            timeout=timeout,
            diagnostic_context={
                "db": db,
                "project_id": task.project_id,
                "task_id": task.id,
            },
        )
        result = results[0]
        if result.success and review_candidates is not None:
            review_candidates.extend(result.findings)
        selection = {key: result.diagnostic[key] for key in (
            "config_paths", "requested_languages", "missing_language_rules", "limited_language_rules",
            "language_unknown", "coverage_limited", "raw_findings", "parsed_findings",
            "parsing_warning_count", "parsing_locations", "recovered_dockerfiles",
            "returncode", "failed", "timed_out", "error",
        ) if key in result.diagnostic}
        selection["success"] = bool(result.success)
        scan_log(db, task, "INFO" if result.success and not selection.get("coverage_limited") else "WARNING",
                 "Semgrep rule selection: " + json.dumps(selection, ensure_ascii=False))
        if not result.success:
            scan_log(db, task, "WARNING", "Semgrep diagnostic failed; no clean result established")
        return selection
    except Exception as exc:
        logger.warning(
            "Semgrep diagnostic pass failed for scan task %s: %s",
            getattr(task, "id", "?"),
            exc,
            exc_info=True,
        )
        try:
            record_scan_diagnostic(
                db,
                task_type="scan",
                task_id=task.id,
                project_id=task.project_id,
                stage="sast_semgrep",
                tool="semgrep",
                level="error",
                message="Semgrep diagnostic pass failed",
                data={"phase": "error", "error": str(exc)},
                commit=False,
            )
        except Exception:
            logger.warning(
                "Failed to record Semgrep diagnostic failure for scan task %s",
                getattr(task, "id", "?"),
                exc_info=True,
            )
        return {"success": False}


def _record_scan_summary_diagnostic(
    db,
    task: ScanTask,
    summary: dict,
    error_messages: list[str],
) -> None:
    """Best-effort final scan summary diagnostic isolated from scan commit."""
    try:
        record_scan_diagnostic(
            db,
            task_type="scan",
            task_id=task.id,
            project_id=task.project_id,
            stage="scan_summary",
            tool="system",
            level=(
                "warn"
                if task.status
                in {"failed", "timeout", "completed_partial"}
                else "info"
            ),
            message=f"Scan finished with status {task.status}",
            data={
                "status": task.status,
                "summary": summary,
                "error_messages": error_messages,
                "ai_scan_succeeded": task.ai_scan_succeeded,
                "grype_scan_succeeded": task.grype_scan_succeeded,
            },
            commit=True,
        )
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning(
            "Failed to record final scan summary diagnostic for scan task %s",
            getattr(task, "id", "?"),
            exc_info=True,
        )


def _refresh_db(db):
    """Ensure DB connection is alive after a long idle period (e.g., AI call).

    Long-running non-DB operations (claude --print) can cause PostgreSQL to
    close the idle connection.  A lightweight SELECT 1 detects this; on
    failure we rollback (clears session error state) and expire_all (forces
    ORM objects to reload on next access).  pool_pre_ping then provides a
    fresh connection automatically.
    """
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        try:
            db.expire_all()
        except Exception:
            pass


def _update_progress(db, task, self, progress, stage):
    """Update progress in both DB and Celery state."""
    task.progress = progress
    scan_log(db, task, "INFO", f"stage={stage} progress={progress}", commit=False)
    db.commit()
    _update_state(self, state="RUNNING", meta={"progress": progress, "stage": stage})


def _is_duplicate_pr_throttle_delivery(task: ScanTask) -> bool:
    """Reject redelivery only after a throttled PR lane is terminal."""
    if (
        task.status
        not in {"completed", "completed_partial", "failed", "timeout", "cancelled"}
        or task.trigger_type != "pr_webhook"
    ):
        return False
    try:
        scan_config = json.loads(task.scan_config or "{}")
    except (TypeError, json.JSONDecodeError):
        return False
    return isinstance(scan_config.get("pr_throttle"), dict)


def _fail_task_before_workspace(db, task: ScanTask, reason: str) -> None:
    task.status = "failed"
    task.error_message = reason
    task.completed_at = datetime.utcnow()
    task.progress = 100
    _clear_execution_lease(task)
    if task.started_at:
        task.duration_ms = int(
            (task.completed_at - task.started_at).total_seconds() * 1000
        )
    db.commit()


def _bounded_int_runtime_setting(
    key: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    try:
        value = int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def _clear_execution_lease(task: ScanTask) -> None:
    task.execution_claim_token = None
    task.execution_lease_expires_at = None


def _claim_execution_lease(db, task: ScanTask) -> str | None:
    """Claim a PR webhook task execution lease; return None for active duplicate."""

    if task.trigger_type != "pr_webhook":
        return ""
    now = datetime.utcnow()
    expires_at = task.execution_lease_expires_at
    if (
        task.status == "running"
        and expires_at is not None
        and expires_at > now
        and task.execution_claim_token
    ):
        return None
    lease_seconds = _bounded_int_runtime_setting(
        "pr_webhook_execution_lease_seconds",
        2100,
        60,
        86400,
    )
    claim_token = str(uuid4())
    task.execution_attempt = int(task.execution_attempt or 0) + 1
    task.execution_claim_token = claim_token
    task.execution_lease_expires_at = now + timedelta(seconds=lease_seconds)
    task.status = "running"
    task.started_at = task.started_at or now
    task.progress = max(int(task.progress or 0), 5)
    db.commit()
    return claim_token


def _still_owns_execution_lease(
    db,
    task: ScanTask,
    claim_token: str | None,
) -> bool:
    """Refresh and verify this worker still owns a PR webhook execution token."""

    if not claim_token or task.trigger_type != "pr_webhook":
        return True
    db.flush()
    db.refresh(task)
    if task.execution_claim_token == claim_token:
        return True
    db.rollback()
    logger.warning(
        "Scan task %s lost execution lease; stopping before terminal write",
        task.id,
    )
    return False


def _validate_persisted_execution_payload(
    task: ScanTask,
    scan_request_dict: dict,
) -> str | None:
    persisted_mode = task.scan_mode or "full"
    payload_mode = scan_request_dict.get("scan_mode", persisted_mode)
    if payload_mode != persisted_mode:
        return "persisted_scan_mode_mismatch"

    if persisted_mode == "retest":
        persisted_ids = task.retest_vuln_ids
        if not persisted_ids:
            return "persisted_retest_ids_missing"
        try:
            expected_ids = json.loads(persisted_ids)
        except (TypeError, json.JSONDecodeError):
            return "persisted_retest_ids_malformed"
        if (
            not isinstance(expected_ids, list)
            or len(expected_ids) != len(set(expected_ids))
            or any(
                not isinstance(vuln_id, int)
                or isinstance(vuln_id, bool)
                or vuln_id <= 0
                for vuln_id in expected_ids
            )
        ):
            return "persisted_retest_ids_malformed"
        payload_ids = scan_request_dict.get("vuln_ids")
        if payload_ids != expected_ids:
            return "persisted_retest_ids_mismatch"
        scan_request_dict["vuln_ids"] = expected_ids
        try:
            persisted_config = json.loads(task.scan_config or "{}")
        except (TypeError, json.JSONDecodeError):
            persisted_config = {}
        persisted_resolution = (
            persisted_config.get("sast_resolution")
            if isinstance(persisted_config, dict)
            else None
        )
        if (
            isinstance(persisted_resolution, dict)
            and "sast_resolution" not in scan_request_dict
        ):
            scan_request_dict["sast_resolution"] = persisted_resolution

    return None


def _finalize_pr_webhook_throttle(db, task_id: int) -> None:
    """Advance durable PR throttle state after any terminal lane outcome."""
    try:
        task = db.query(ScanTask).filter_by(id=task_id).first()
        if task is None:
            return
        from backend.services.pr_webhook_throttle import (
            mark_pr_webhook_scan_completed,
        )

        mark_pr_webhook_scan_completed(db, task)
    except Exception:
        logger.exception(
            "Failed to update PR webhook throttle completion for scan task %s",
            task_id,
        )
        try:
            db.rollback()
        except Exception:
            pass


@celery_app.task(bind=True, name="execute_scan", max_retries=1)
def execute_scan_task(self, task_id: int, project_name: str, scan_request_dict: dict, trace_id: str | None = None):
    return _execute_traced_scan(self, task_id, project_name, scan_request_dict, trace_id)


@celery_app.task(bind=True, name=UNBOUNDED_SOURCE_SCAN, max_retries=1, acks_late=False)
def execute_unbounded_source_scan_task(self, task_id: int, project_name: str, scan_request_dict: dict, trace_id: str | None = None):
    # Early acknowledgement prevents Redis from redelivering a scan that exceeds
    # the broker's visibility window while the original is still running.
    return _execute_traced_scan(self, task_id, project_name, scan_request_dict, trace_id, unbounded_source=True)


def _execute_traced_scan(self, task_id, project_name, scan_request_dict, trace_id, *, unbounded_source=False):
    token = set_trace_id(trace_id or get_trace_id() or new_trace_id())
    try:
        return _execute_scan(self, task_id, project_name, scan_request_dict, unbounded_source=unbounded_source)
    finally:
        reset_trace_id(token)


def _record_workspace_failure(task, error):
    from backend.services.error_sink import record_task_failure

    record_task_failure(task.celery_task_id, "execute_scan", error, source="scan_workspace")


def _execute_scan(self, task_id: int, project_name: str, scan_request_dict: dict, *, unbounded_source=False):
    """Execute a security scan.

    Args:
        self: Celery task instance (None when called via BackgroundTasks)
        task_id: ScanTask.id
        project_name: Project name
        scan_request_dict: Serialized ScanRequest fields
    """
    db = SessionLocal()
    try:
        task = db.query(ScanTask).filter_by(id=task_id).first()
        if not task:
            logger.error(f"ScanTask {task_id} not found")
            return

        if task.status in {"completed", "completed_partial", "failed", "timeout", "cancelled"}:
            if _is_pr_webhook_sast_task(task):
                from backend.services.scan_effects import dispatch_pending_scan_effects
                dispatch_pending_scan_effects(task.id)
            logger.info(
                "Terminal scan delivery replay handled without re-execution: task=%s status=%s",
                task.id,
                task.status,
            )
            return

        claim_token = _claim_execution_lease(db, task)
        if claim_token is None:
            logger.info(
                "Active PR webhook scan lease still valid; skipping duplicate delivery: task=%s",
                task.id,
            )
            return

        if _is_duplicate_pr_throttle_delivery(task):
            logger.warning(
                "Duplicate PR throttle scan delivery skipped: task=%s status=%s",
                task.id,
                task.status,
            )
            return

        execution_error = _validate_persisted_execution_payload(
            task,
            scan_request_dict,
        )
        if execution_error:
            logger.error(
                "Rejecting scan task %s before workspace setup: %s",
                task.id,
                execution_error,
            )
            _fail_task_before_workspace(db, task, execution_error)
            _update_state(
                self,
                state="FAILURE",
                meta={"progress": 100, "stage": execution_error},
            )
            return
        if task.scan_mode == "retest":
            try:
                expected_retest_ids = tuple(json.loads(task.retest_vuln_ids or "[]"))
            except (TypeError, json.JSONDecodeError):
                expected_retest_ids = ()
            execution_error = _validate_pr_webhook_retest_anchor(
                db,
                task,
                expected_retest_ids,
            )
            if execution_error:
                logger.error(
                    "Rejecting SAST PR retest task %s before workspace setup: %s",
                    task.id,
                    execution_error,
                )
                _fail_task_before_workspace(db, task, execution_error)
                _update_state(
                    self,
                    state="FAILURE",
                    meta={"progress": 100, "stage": execution_error},
                )
                return

        # Store Celery task ID if available
        if self is not None and hasattr(self, "request"):
            try:
                task.celery_task_id = self.request.id
            except Exception:
                pass

        task.status = "running"
        task.started_at = task.started_at or datetime.utcnow()
        task.progress = 5
        db.commit()
        _update_state(self, state="RUNNING", meta={"progress": 5, "stage": "initializing"})

        project = db.query(Project).filter_by(id=task.project_id).first()

        # Determine workspace — git-first priority:
        #   1. If repo_url exists → try git fetch/clone (always get latest)
        #   2. Git fails → fallback to existing local_path with warning
        #   3. No repo_url → use local_path directly (pure local project)
        workspace_dir = None
        cloned_dir = None
        scan_mode = scan_request_dict.get("scan_mode", "full")
        base_branch = scan_request_dict.get("base_branch")
        base_commit_sha = scan_request_dict.get("base_commit_sha")
        commit_sha = scan_request_dict.get("commit_sha")
        needs_history = scan_mode in ("pr", "diff") or base_commit_sha or commit_sha
        git_clone_branch = (
            scan_request_dict.get("git_clone_branch")
            or scan_request_dict.get("branch")
        )
        git_fetch_refs = [
            ref
            for ref in scan_request_dict.get("git_fetch_refs") or []
            if isinstance(ref, str) and ref.strip()
        ]

        # Snapshot local_path before clone_repo (clone may alter workspace state)
        saved_local = os.path.expanduser(project.local_path or "") if project and project.local_path else ""

        try:
            if task.project_id is None and task.standalone_source:
                from backend.services.standalone_scans import prepare_workspace
                workspace_dir = prepare_workspace(task.standalone_source, task.id)
                project = Project(name=project_name, language=task.standalone_language)
            elif project and project.repo_url:
                # Git-first: always try to fetch latest from repo
                fetch_branches = list(git_fetch_refs)
                if base_branch and base_branch != git_clone_branch:
                    fetch_branches.append(base_branch)
                try:
                    from backend.services.git_manager import clone_repo
                    cloned_dir = clone_repo(
                        project.repo_url,
                        branch=git_clone_branch,
                        full_history=needs_history,
                        fetch_branches=fetch_branches if fetch_branches else None,
                        project_name=project_name,
                        platform=project.git_platform or "",
                    )
                    workspace_dir = cloned_dir

                    # Persist workspace path so future operations reuse it
                    if workspace_dir != project.local_path:
                        project.local_path = workspace_dir
                        db.commit()

                    # Checkout specific commit if requested
                    if commit_sha:
                        from backend.services.git_manager import checkout_commit
                        checkout_commit(workspace_dir, commit_sha)
                except Exception as git_err:
                    # Fallback only to a git checkout or explicit/valid upload.
                    if can_use_local_workspace_fallback(saved_local):
                        logger.warning(f"Git fetch failed, falling back to local_path: {git_err}")
                        scan_log(db, task, "WARN",
                                 f"Git fetch failed ({git_err}), using cached local copy")
                        workspace_dir = saved_local
                    else:
                        raise  # No fallback available, propagate git error
            else:
                # No repo_url — use local_path directly (pure local project)
                local = os.path.expanduser(project.local_path or "") if project else ""
                if local and os.path.isdir(local):
                    workspace_dir = local
                else:
                    task.status = "failed"
                    task.error_message = (
                        "Configured local workspace is missing or is not a directory"
                        if local else "No local_path or repo_url configured for project"
                    )
                    logger.error("Scan %s workspace setup failed: %s", task.id, task.error_message)
                    task.completed_at = datetime.utcnow()
                    task.progress = 100
                    db.commit()
                    _record_workspace_failure(task, FileNotFoundError(task.error_message))
                    return
        except Exception as e:
            logger.error(f"Workspace setup failed: {e}")
            task.status = "failed"
            task.error_message = f"Workspace setup failed: {e}"
            task.completed_at = datetime.utcnow()
            task.progress = 100
            if task.started_at:
                task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
            db.commit()
            _record_workspace_failure(task, e)
            return

        # Auto-fill git context from workspace
        _auto_fill_git_context(task, workspace_dir, scan_mode, base_branch)
        db.commit()

        # Normalize old-format dicts (scan_type/tool_types → enable_sast/enable_sca).
        # MUST happen here (not API layer) because webhook, scheduler, and
        # unified_scan all bypass the API and dispatch directly to this task.
        from backend.api.scans import _normalize_scan_request
        scan_request_dict = _normalize_scan_request(scan_request_dict)
        scan_request_dict = _merge_persisted_scan_config(task, scan_request_dict)
        db.commit()
        enable_sast = scan_request_dict.get("enable_sast", True)
        enable_sca = scan_request_dict.get("enable_sca", False)
        enable_container_iac = scan_request_dict.get("enable_container_iac", False)

        # --- Dispatch supplementary scans (e.g., Docker audit) ---
        # Only for normal scans (not child tasks, retest, sca) AND only
        # when the parent scan itself includes AI (SAST). Supplementary audits
        # are AI-skill-driven, so dispatching them from an SCA-only parent
        # would contradict the user's explicit choice.
        # Also skipped on retry: retry_scan() injects skip_supplementary=True
        # so old supplementary children are not re-spawned (data lineage bug G).
        if (
            task.project_id is not None
            and not task.parent_task_id
            and scan_mode not in ("retest", "sca", "sca_denoise")
            and enable_sast
            and not scan_request_dict.get("skip_supplementary")
        ):
            _dispatch_supplementary_scans(db, task, workspace_dir, project_name, scan_request_dict)

        all_findings = []
        error_messages = []
        ai_partial = False
        ai_partial_reason = None
        ai_fallback_used = None
        sca_summary = {}
        sca_status = None
        container_iac_summary = None
        # scan_mode, base_branch, base_commit_sha, commit_sha already extracted above
        target_files = scan_request_dict.get("target_files")
        skill_override = scan_request_dict.get("skill_override")
        enable_sca_denoise = scan_request_dict.get("enable_sca_denoise", True)
        # Store product-level scan_type for new tasks; legacy ai/tool values
        # remain accepted at API/config boundaries for old clients.
        if enable_container_iac and not enable_sast and not enable_sca:
            scan_type = "container_iac"
        elif enable_sast and enable_sca:
            scan_type = "both"
        elif enable_sca:
            scan_type = "sca"
        else:
            scan_type = "sast"
        task.scan_type = scan_type

        try:
            if scan_type == "container_iac":
                task.skill_used = "container_iac"
                _update_progress(db, task, self, 20, "container_iac_scan")
                result = _run_container_iac_lane(
                    workspace_dir,
                    scan_request_dict,
                    db=db,
                    project_context={
                        "project_id": project.id,
                        "project_name": project.name,
                        "language": project.language,
                        "framework": project.framework,
                        "branch": task.branch,
                    },
                )
                findings = result.get("findings", [])
                _add_container_iac_findings(db, task, findings)
                _persist_container_iac_authority(
                    task,
                    result.get("summary") or {},
                    findings,
                )
                task.status, task.error_message = _container_iac_task_outcome(result)
                task.summary = json.dumps(
                    _container_iac_task_summary(result.get("summary") or {}, findings)
                )
                task.completed_at = datetime.utcnow()
                task.progress = 100
                _clear_execution_lease(task)
                if task.started_at:
                    task.duration_ms = int(
                        (task.completed_at - task.started_at).total_seconds() * 1000
                    )
                db.commit()
                return

            # --- Retest mode: specialized path ---
            if scan_mode == "retest":
                task.skill_used = "retest"
                _update_progress(db, task, self, 10, "loading_vulns")

                from backend.services.retest import (
                    load_retest_vulns,
                    normalize_retest_verdicts,
                    run_retest_scan,
                )
                vuln_ids_raw = scan_request_dict["vuln_ids"]
                expected_retest_ids = tuple(vuln_ids_raw)
                retest_branch = task.branch or "master"

                retest_vulns = load_retest_vulns(
                    db,
                    task.project_id,
                    retest_branch,
                    vuln_ids_raw,
                    pr_id=task.pr_id if task.trigger_type == "pr_webhook" else None,
                    require_sast_scope=task.trigger_type == "pr_webhook",
                )
                logger.info(f"Retest: loaded {len(retest_vulns)} vulnerabilities to verify")

                if not expected_retest_ids:
                    empty_retest_summary = {
                        "total": 0,
                        "retest": True,
                        "fixed": 0,
                        "still_open": 0,
                        "needs_review": 0,
                        "active_total": 0,
                        "critical": 0,
                        "high": 0,
                        "medium": 0,
                        "low": 0,
                        "info": 0,
                        "message": (
                            "No historical SAST PR vulnerabilities to verify"
                        ),
                    }
                    task.status = "completed"
                    task.summary = json.dumps(empty_retest_summary)
                    task.completed_at = datetime.utcnow()
                    task.progress = 100
                    _clear_execution_lease(task)
                    if task.started_at:
                        task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
                    _auto_fill_notify(db, task, scan_request_dict)
                    used_outbox = _enqueue_or_dispatch_pr_webhook_sast_effects(
                        db,
                        task,
                        findings=[],
                        summary=empty_retest_summary,
                        scan_request_dict=scan_request_dict,
                    )
                    db.commit()
                    if used_outbox:
                        from backend.services.scan_effects import dispatch_pending_scan_effects
                        dispatch_pending_scan_effects(task.id)
                        return
                    if task.trigger_type == "pr_webhook" and task.commit_sha:
                        try:
                            _run_pr_gate(db, task, [], empty_retest_summary)
                        except Exception as e:
                            logger.error(f"PR gate failed (empty retest): {e}")
                    _send_notifications_with_status(
                        scan_request_dict,
                        task.id,
                        project_name,
                        [],
                        empty_retest_summary,
                        task.status,
                    )
                    return

                if retest_vulns:
                    _update_progress(db, task, self, 20, "retest_scan")

                    import asyncio
                    loop = asyncio.new_event_loop()
                    try:
                        retest_result = loop.run_until_complete(run_retest_scan(
                            workspace_dir=workspace_dir,
                            vulnerabilities=retest_vulns,
                        ))
                    finally:
                        loop.close()
                else:
                    retest_result = {
                        "verdicts": _retest_needs_review_verdicts(
                            expected_retest_ids
                        ),
                        "error": None,
                    }

                if retest_result.get("error"):
                    error_messages.append(f"Retest: {retest_result['error']}")

                _update_progress(db, task, self, 70, "processing_verdicts")

                normalization = normalize_retest_verdicts(
                    retest_result.get("verdicts", []),
                    expected_retest_ids,
                )
                verdict_summary = {
                    "total": len(normalization.verdicts),
                    "fixed": 0,
                    "still_open": 0,
                    "needs_review": 0,
                    "retest": True,
                    "rejected_verdict_ids": list(
                        normalization.rejected_verdict_ids
                    ),
                    "duplicate_verdict_ids": list(
                        normalization.duplicate_verdict_ids
                    ),
                    "missing_verdict_count": (
                        normalization.missing_verdict_count
                    ),
                }
                retest_vulns_by_id = {
                    item["vuln_id"]: item for item in retest_vulns
                }
                try:
                    task_scan_config = json.loads(task.scan_config or "{}")
                except (TypeError, json.JSONDecodeError):
                    task_scan_config = {}
                sast_resolution = task_scan_config.get("sast_resolution")
                if not isinstance(sast_resolution, dict):
                    sast_resolution = {}
                baseline_task_id = sast_resolution.get("baseline_task_id")
                if (
                    not isinstance(baseline_task_id, int)
                    or isinstance(baseline_task_id, bool)
                    or baseline_task_id <= 0
                ):
                    baseline_task_id = None
                if not _still_owns_execution_lease(db, task, claim_token):
                    return
                retest_delivery_findings: list[dict] = []
                for v in normalization.verdicts:
                    verdict_summary[v.lifecycle_status] += 1

                    original = retest_vulns_by_id.get(v.vuln_id)
                    baseline_unavailable = original is None

                    finding = ScanFinding(
                        scan_task_id=task.id,
                        source="retest",
                        title=(
                            original["title"]
                            if original
                            else f"Retest baseline #{v.vuln_id}"
                        ),
                        severity=original["severity"] if original else "INFO",
                        file_path=original["file_path"] if original else "",
                        line_number=(
                            original.get("line_number") if original else None
                        ),
                        description=v.explanation,
                        recommendation="",
                        vulnerable_code=v.current_code,
                        cwe_id=original.get("cwe_id") if original else None,
                        fingerprint=(
                            original["fingerprint"]
                            if original
                            else f"retest-baseline-unavailable:{task.id}:{v.vuln_id}"
                        ),
                        raw_json=json.dumps({
                            "vuln_id": v.vuln_id,
                            "verdict": v.original_verdict,
                            "lifecycle_status": v.lifecycle_status,
                            "explanation": v.explanation,
                            "baseline_task_id": baseline_task_id,
                            "reason": (
                                "baseline_row_unavailable"
                                if baseline_unavailable
                                else v.reason
                            ),
                        }),
                        is_fp=False,
                    )
                    db.add(finding)
                    retest_delivery_findings.append(
                        {
                            "title": finding.title,
                            "severity": finding.severity,
                            "file_path": finding.file_path,
                            "line_number": finding.line_number,
                            "lifecycle_status": v.lifecycle_status,
                        }
                    )

                retest_external_findings = (
                    _active_retest_findings_for_external_delivery(
                        retest_delivery_findings
                    )
                )
                external_summary = _retest_external_summary(
                    verdict_summary,
                    retest_delivery_findings,
                )
                if error_messages:
                    task.error_message = "; ".join(error_messages)

                # PR-J M6: carry_forward before reconciler
                try:
                    from backend.api.findings import carry_forward_suppressions
                    carry_forward_suppressions(db, task.id, task.project_id)
                except Exception as e:
                    logger.error(f"Carry forward failed (retest): {e}", exc_info=True)

                # Reconcile retest verdicts
                from backend.services.vuln_reconciler import reconcile_vulnerabilities
                task.sast_reconcile_succeeded = False
                reconcile_vulnerabilities(
                    db,
                    task.id,
                    task.project_id,
                    commit=False,
                )
                task.sast_reconcile_succeeded = True
                task.status = "completed"
                task.summary = json.dumps(external_summary)
                task.completed_at = datetime.utcnow()
                task.progress = 100
                _clear_execution_lease(task)
                if task.started_at:
                    task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
                _auto_fill_notify(db, task, scan_request_dict)
                used_outbox = _enqueue_or_dispatch_pr_webhook_sast_effects(
                    db,
                    task,
                    findings=retest_external_findings,
                    summary=external_summary,
                    scan_request_dict=scan_request_dict,
                )
                db.commit()

                if used_outbox:
                    from backend.services.scan_effects import dispatch_pending_scan_effects
                    dispatch_pending_scan_effects(task.id)
                    return

                if task.trigger_type == "pr_webhook" and task.commit_sha:
                    try:
                        _run_pr_gate(
                            db,
                            task,
                            retest_external_findings,
                            external_summary,
                        )
                    except Exception as e:
                        logger.error(f"PR gate failed (retest): {e}")

                _send_notifications_with_status(
                    scan_request_dict,
                    task.id,
                    project_name,
                    retest_external_findings,
                    external_summary,
                    task.status,
                )

                return  # Done — skip the normal scan flow below

            if scan_mode == "sca":
                task.skill_used = "sca"
                findings, summary, task.status = _run_sca_lane(
                    db, task, self, workspace_dir, enable_sca_denoise, dedicated=True,
                )
                summary.update(_finding_summary(findings))
                task.summary = json.dumps(summary)
                task.error_message = summary.get("warning")
                task.completed_at = datetime.utcnow()
                task.progress = 100
                _clear_execution_lease(task)
                if task.started_at:
                    task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
                db.commit()
                return

            # --- Normal scan modes (full/pr/diff/file) ---

            # --- Graph freshness + scope expansion for PR/diff ---
            blast_radius_files: list[str] | None = None
            diff_unavailable = False
            entry_scope = (target_files or []) if scan_mode == "file" else None
            if scan_mode in ("pr", "diff") and workspace_dir:
                changed = _get_changed_files(workspace_dir, scan_mode, base_branch, base_commit_sha, commit_sha)
                diff_unavailable = changed is None
                entry_scope = changed or []
                try:
                    from backend.services.graph_builder import GraphBuilder
                    gb = GraphBuilder(project.id)

                    # Diff mode: update graph before scan (CRG incremental is fast)
                    # PR mode: do NOT update graph (graph should be stable for PR review)
                    if scan_mode == "diff" and gb.graph_db.exists():
                        scan_log(db, task, "INFO", "Updating code graph (diff mode)")
                        gb.update(workspace_dir)
                        scan_log(db, task, "INFO", "Code graph updated")

                    # Graph-guided scope expansion: blast_radius → extra files
                    # Kept separate from target_files to avoid semantic confusion
                    if gb.graph_db.exists():
                        if changed:
                            radius = gb.query_blast_radius(changed)
                            impacted = radius.get("impacted_nodes", radius.get("nodes", []))
                            extra_files: set[str] = set()
                            for node in (impacted if isinstance(impacted, list) else []):
                                if isinstance(node, dict):
                                    fp = node.get("file_path") or node.get("file")
                                else:
                                    fp = None
                                if fp and fp not in changed:
                                    extra_files.add(fp)
                            if extra_files:
                                MAX_BLAST_RADIUS = 30
                                blast_radius_files = sorted(extra_files)[:MAX_BLAST_RADIUS]
                                scan_log(
                                    db, task, "INFO",
                                    f"Graph scope expansion: {len(blast_radius_files)} extra files "
                                    f"from blast radius (capped from {len(extra_files)})"
                                )
                except Exception as e:
                    logger.warning("Graph scope expansion failed (non-blocking): %s", e)

            # Select language/rules from this workspace before skill and SAST execution.
            source_languages = None
            if enable_sast:
                from backend.services.scan_artifacts import archive_scan_outputs
                archive_scan_outputs(workspace_dir)
                from backend.services.source_languages import detect_source_languages
                source_languages = detect_source_languages(workspace_dir, project.language)
                scan_log(db, task, "INFO", "Source language selection: " + json.dumps(source_languages, ensure_ascii=False))
                record_scan_diagnostic(db, task_type="scan", task_id=task.id,
                    project_id=task.project_id, stage="source_languages", tool="inventory",
                    message="Source language selection", data=source_languages)

            # Match skill
            review_skills = []
            source_checks = []
            if enable_sast:
                _update_progress(db, task, self, 10, "matching_skill")

                from backend.services.skill_matcher import select_review_skills
                review_skills = select_review_skills(db, task.project_id, workspace_dir, skill_override)
                task.skill_used = review_skills[0]["name"] if review_skills else None
                scan_log(db, task, "INFO", "SAST 技能选择：" + json.dumps(review_skills, ensure_ascii=False))
                from backend.services.sast_entries import collect_entries
                source_languages["entries"] = collect_entries(workspace_dir, entry_scope)
                source_languages["entries"]["scope_unavailable"] = diff_unavailable
                record_scan_diagnostic(db, task_type="scan", task_id=task.id,
                    project_id=task.project_id, stage="source_entries", tool="inventory",
                    message="源码入口候选清单", data=source_languages["entries"])
                semgrep_hits = []
                source_languages["rules"] = _run_sast_semgrep_diagnostics(
                    db,
                    task,
                    workspace_dir,
                    source_languages["primary"],
                    source_languages["languages"], semgrep_hits,
                )
                from backend.services.sast_entries import source_review_items
                source_checks = source_review_items(workspace_dir, entry_scope, source_languages["entries"]["items"], semgrep_hits)
                source_languages["checks_requested"] = len(source_checks)

            # Run AI scan (with P1-2 bidirectional SAST <-> SCA context fusion)
            _scan_meta: dict = {}
            _precomputed_sbom = None
            _arch_profile = None
            if enable_sast and enable_sca and scan_mode not in ("retest", "sca", "sca_denoise"):
                # Pre-generate SBOM once before SAST so SAST receives exact locked framework versions.
                try:
                    import asyncio as _pre_asyncio
                    from backend.services.sbom_service import generate_and_store_sbom
                    _pre_loop = _pre_asyncio.new_event_loop()
                    try:
                        _precomputed_sbom = _pre_loop.run_until_complete(generate_and_store_sbom(
                            db, task.project_id, workspace_dir, branch=task.branch or "main", scan_task_id=task.id,
                        ))
                    finally:
                        _pre_loop.close()
                except Exception:
                    logger.warning("Pre-SAST SBOM generation skipped; will retry in SCA lane", exc_info=True)
                    _precomputed_sbom = None

            if enable_sast:
                _update_progress(db, task, self, 20, "ai_scan")

                from backend.services.sast_arch_profile import build_architecture_profile
                from backend.services.sast_sca_fusion import build_dependency_version_context

                _dep_versions = build_dependency_version_context(
                    db,
                    project.id,
                    task.branch or "main",
                    workspace_dir=workspace_dir,
                    sbom_id=getattr(_precomputed_sbom, "id", None),
                )
                _entries_report = (source_languages or {}).get("entries") if isinstance(source_languages, dict) else None
                _arch_profile = build_architecture_profile(
                    workspace_dir,
                    entries_report=_entries_report,
                    dependency_versions=_dep_versions,
                )

                from backend.services.scanner import run_ai_scan
                def audit_cancelled():
                    db.expire(task, ['status'])
                    return task.status == 'cancelled'

                def audit_progress(state):
                    if audit_cancelled():
                        return
                    existing = json.loads(task.summary or '{}')
                    if state.get('execution_flow') == 'autonomous_cli':
                        existing['execution_flow'] = 'autonomous_cli'
                        existing['scan_activity'] = state
                        phase = state.get('phase')
                        done_u = int(state.get('stage_completed') or 0)
                        tot_u = int(state.get('stage_total') or 0)
                        if phase == 'source_batch' and tot_u > 0:
                            task.progress = max(task.progress or 20, min(48, 20 + int(28 * done_u / tot_u)))
                        elif phase == 'independent_review' and tot_u > 0:
                            task.progress = max(task.progress or 50, min(88, 50 + int(38 * done_u / tot_u)))
                        task.summary = json.dumps(existing)
                        db.commit()
                        return
                    existing['audit'] = state
                    task.summary = json.dumps(existing)
                    task.progress = 20 + int(28 * state['units_reviewed'] / max(1, state['units_total']))
                    scan_log(db, task, 'INFO', f"审计阶段={state['phase']} 单元={state['units_reviewed']}/{state['units_total']} 候选待决={state['candidates_pending']} 调用={state['calls_used']}/{state['max_calls'] if state['max_calls'] is not None else '不设额度'}")
                from backend.services.result_integrity import revision_anchor
                streamed_classes = {}

                def audit_findings(batch):
                    # Persist complete CLI finding records as they become available.
                    normalized = [
                        {**normalize_finding(f), 'source': 'semgrep' if f.get('fallback_source') == 'semgrep' else 'ai'}
                        for f in batch
                    ]
                    # Retain both versions in the scanner until final review, but
                    # avoid committing two competing classifications mid-write.
                    immediate = []
                    for item in normalized:
                        anchor = revision_anchor(item)
                        if anchor and streamed_classes.setdefault(anchor, item["cwe_id"]) != item["cwe_id"]:
                            continue
                        immediate.append(item)
                    _persist_scan_finding_dicts(db, task, immediate, workspace_dir)
                    db.commit()
                audit_timeout = None if unbounded_source else _audit_time_remaining(task, self)
                import asyncio
                loop = asyncio.new_event_loop()
                try:
                    ai_result = loop.run_until_complete(run_ai_scan(
                        workspace_dir=workspace_dir,
                        target_files=target_files,
                        skill_name=review_skills,
                        source_checks=source_checks,
                        scan_mode=scan_mode,
                        base_branch=base_branch,
                        base_commit_sha=base_commit_sha,
                        commit_sha=commit_sha,
                        project_id=project.id,
                        blast_radius_files=blast_radius_files,
                        task_id=task.id,
                        audit_progress=audit_progress,
                        audit_cancelled=audit_cancelled,
                        audit_findings=audit_findings,
                        audit_timeout_seconds=audit_timeout,
                        fallback_rule_findings=semgrep_hits,
                        architecture_profile=_arch_profile,
                        dependency_versions=_dep_versions,
                        entries_report=_entries_report,
                    ))
                finally:
                    # Deliver cancellation to suspended coroutines before closing the loop.
                    # This runs their evidence-preserving finally blocks on Celery interruption.
                    pending_audit = asyncio.all_tasks(loop)
                    for pending_task in pending_audit:
                        pending_task.cancel()
                    if pending_audit:
                        loop.run_until_complete(asyncio.gather(*pending_audit, return_exceptions=True))
                    loop.close()

                if ai_result.get('cancelled') or audit_cancelled():
                    task.status = 'cancelled'
                    task.completed_at = datetime.utcnow()
                    db.commit()
                    return

                # Phase 7 / F-LB7-8 layer 1: strict AI scan success signal.
                # run_ai_scan returns {"error":..., "findings":[]} on failure
                # without raising, so task_failure never fires and the
                # reconciler's empty-ai-bucket sweep would mass-orphan real
                # PVs. We persist a tri-state flag immediately: TRUE only if
                # the result is a dict with no error, no hit_max_turns, and
                # a "findings" key (the normal-return path of parse_findings
                # always sets it; missing key = crash/fallback). SIGKILL/OOM
                # before commit leaves the column NULL → layer 2 treats NULL
                # the same as False → conservative skip (correct).
                task.ai_scan_succeeded = (
                    isinstance(ai_result, dict)
                    and not ai_result.get("error")
                    and not ai_result.get("hit_max_turns")
                    and not ai_result.get("truncated")
                    and not ai_result.get("partial")
                    and not ai_result.get("incomplete")
                    and "findings" in ai_result
                )
                _record_sast_ai_diagnostics(db, task, ai_result)
                db.commit()

                if ai_result.get("error"):
                    error_messages.append(f"AI: {ai_result['error']}")
                ai_partial = task.ai_scan_succeeded is not True
                ai_partial_reason = ai_result.get("partial_reason")
                ai_fallback_used = ai_result.get("fallback_used")
                rounds_used = int(ai_result.get("rounds_used", 1) or 1)
                if rounds_used > 1:
                    scan_log(
                        db, task, "INFO",
                        f"AI scan completed in {rounds_used} round(s)",
                    )
                if (
                    ai_result.get("warning")
                    and "max rounds" in ai_result["warning"].lower()
                ):
                    warning = ai_result["warning"]
                    if warning not in error_messages:
                        error_messages.append(warning)
                if ai_result.get("hit_max_turns"):
                    warning = ai_result.get(
                        "warning",
                        "AI scan reached max turns, results may be incomplete",
                    )
                    if warning not in error_messages:
                        error_messages.append(warning)
                if ai_result.get("truncated"):
                    error_messages.append(ai_result.get("warning", "AI output truncated, partial findings recovered"))
                if ai_partial and ai_result.get("warning"):
                    warning = ai_result["warning"]
                    if warning not in error_messages:
                        error_messages.append(warning)
                for f in ai_result.get("findings", []):
                    normalized = normalize_finding(f)
                    normalized["source"] = (
                        "semgrep" if f.get("fallback_source") == "semgrep" else "ai"
                    )
                    all_findings.append(normalized)

                # Track graph context usage from scanner
                _scan_meta = ai_result.get("scan_meta", {})
                if isinstance(_scan_meta.get("architecture_profile"), dict):
                    _arch_profile = _scan_meta["architecture_profile"]

                _update_progress(db, task, self, 50, "ai_scan_done")

            # Unified SCA pipeline (when enable_sca=True in normal scan modes)
            if enable_sca and scan_mode not in ("retest", "sca", "sca_denoise"):
                sca_findings, sca_summary, sca_status = _run_sca_lane(
                    db,
                    task,
                    self,
                    workspace_dir,
                    enable_sca_denoise,
                    dedicated=False,
                    precomputed_sbom=_precomputed_sbom,
                    architecture_profile=_arch_profile,
                )
                all_findings.extend(sca_findings)

            if enable_container_iac and scan_type != "container_iac":
                _update_progress(db, task, self, 80, "container_iac_scan")
                result = _run_container_iac_lane(
                    workspace_dir,
                    scan_request_dict,
                    db=db,
                )
                container_iac_summary = result.get("summary") or {}
                for item in result.get("findings", []):
                    normalized = dict(item)
                    normalized["source"] = normalized.get("source") or "container_iac"
                    normalized["title"] = (
                        normalized.get("title") or "Container/IaC finding"
                    )
                    normalized["severity"] = normalized.get("severity") or "medium"
                    all_findings.append(normalized)

            # Save findings
            _update_progress(db, task, self, 90, "saving_results")

            all_findings = _persist_scan_finding_dicts(
                db, task, all_findings, workspace_dir,
                reviews=(_scan_meta.get("audit_completion") or {}).get("finding_reviews"),
            )
            summary = _finding_summary(all_findings)
            if source_languages is not None:
                summary["source_languages"] = source_languages
            summary.update(sca_summary)
            if enable_sast:
                summary["sast_skill_selection"] = review_skills
                summary["sast_loaded_skills"] = _scan_meta.get("loaded_skills", [])
            if _scan_meta.get("loaded_skill"):
                summary["sast_review_skill"] = _scan_meta["loaded_skill"]
            if _scan_meta.get('execution_flow'):
                summary['execution_flow'] = _scan_meta['execution_flow']
            if isinstance(_arch_profile, dict) and _arch_profile.get('exposure'):
                summary['architecture_profile'] = _arch_profile
            if _scan_meta.get('audit_completion'):
                summary['audit_completion'] = _scan_meta['audit_completion']
            if _scan_meta.get('audit'):
                summary['audit'] = _scan_meta['audit']

            # Merge graph context metadata into summary
            if _scan_meta:
                summary["graph_context_used"] = _scan_meta.get("graph_context_used", False)
                if _scan_meta.get("graph_layers"):
                    summary["graph_layers"] = _scan_meta["graph_layers"]
            if ai_partial:
                summary["partial"] = True
                summary["partial_reason"] = ai_partial_reason
                summary["fallback_used"] = ai_fallback_used

            if container_iac_summary is not None:
                summary["container_iac"] = container_iac_summary

            # P3: Anti-laziness coverage check (AI SAST only)
            try:
                if workspace_dir and enable_sast:
                    from backend.services.graph_builder import GraphBuilder
                    from backend.services.skill_evolver import ScanCoverageTracker
                    gb = GraphBuilder(project.id)
                    if gb.graph_db.exists():
                        tracker = ScanCoverageTracker(gb)
                        expected = tracker.compute_expected_scope(scan_mode, target_files)
                        if expected.get("mode") != "no_graph":
                            # Collect file paths from AI findings
                            covered_files = set(
                                f_data.get("file_path", "") or f_data.get("file", "")
                                for f_data in all_findings
                                if f_data.get("source") != "grype"
                            )
                            regions = expected.get("regions", [])
                            community_files = expected.get("community_files", {})
                            covered_regions = 0
                            for r in regions:
                                # Use community member files for matching
                                member_files = community_files.get(r, set())
                                if member_files:
                                    for cf in covered_files:
                                        if not cf:
                                            continue
                                        for mf in member_files:
                                            if cf in mf or mf.endswith("/" + cf):
                                                covered_regions += 1
                                                break
                                        else:
                                            continue
                                        break
                                else:
                                    # Fallback: substring match on region name
                                    for cf in covered_files:
                                        if cf and r in cf:
                                            covered_regions += 1
                                            break
                            summary["coverage_expected"] = len(regions)
                            summary["coverage_covered"] = covered_regions
                            warnings = tracker.check_coverage(expected, all_findings, str(all_findings))
                            if warnings:
                                summary["coverage_warnings"] = warnings
            except Exception as e:
                logger.warning(f"Coverage check failed (non-blocking): {e}")

            # Detect if the scan timed out, hit max turns, or output was truncated
            has_timeout = any(_is_timeout_error(msg) for msg in error_messages)
            has_max_turns = any(
                ("max turns" in msg or "max rounds" in msg)
                for msg in error_messages
            )
            has_truncated = any("truncated" in msg.lower() for msg in error_messages)
            if has_timeout and not all_findings:
                task.status = "timeout"
            elif has_max_turns or has_truncated or ai_partial:
                task.status = "completed_partial"
                summary["warning"] = (
                    "AI output incomplete — showing partial results"
                    if not ai_fallback_used
                    else "AI tool-free fallback used — showing partial results"
                )
            else:
                task.status = "completed"
                if ai_partial_reason == "independent_review_incomplete":
                    pending = (_scan_meta.get("audit_completion") or {}).get("pending", [])
                    summary["warning"] = "独立复核未完成。" + " ".join(str(v) for v in pending)
            if sca_status in {"failed", "completed_partial"}:
                if task.status != "timeout":
                    task.status = "completed_partial" if enable_sast or enable_container_iac else sca_status
                error_messages.append(sca_summary["warning"])
                summary["warning"] = " ".join(dict.fromkeys(filter(None, (
                    summary.get("warning"), sca_summary["warning"],
                ))))
            task.summary = json.dumps(summary)
            task.completed_at = datetime.utcnow()
            task.progress = 100 if task.status == "completed" else min(task.progress or 0, 99)
            _clear_execution_lease(task)
            if task.started_at:
                task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
            if error_messages:
                task.error_message = "; ".join(error_messages)

            if task.project_id is None:
                db.commit()
                _record_scan_summary_diagnostic(db, task, summary, error_messages)
                return

            # PR-J M6: carry_forward before reconciler
            try:
                from backend.api.findings import carry_forward_suppressions
                carry_forward_suppressions(db, task.id, task.project_id)
            except Exception as e:
                logger.error(f"Carry forward failed: {e}", exc_info=True)

            # Reconcile vulnerabilities (lifecycle tracking)
            try:
                from backend.services.vuln_reconciler import reconcile_vulnerabilities
                if _is_pr_webhook_sast_discovery_task(task):
                    task.sast_reconcile_succeeded = False
                    reconcile_result = reconcile_vulnerabilities(
                        db,
                        task.id,
                        task.project_id,
                        commit=False, sca_handled=bool(sca_status),
                    )
                    task.sast_reconcile_succeeded = True
                    _store_sast_discovery_snapshot(
                        task,
                        (
                            reconcile_result.active_vulnerability_ids
                            if reconcile_result
                            else ()
                        ),
                    )
                elif enable_sast or enable_container_iac:
                    reconcile_vulnerabilities(db, task.id, task.project_id, sca_handled=bool(sca_status))
            except Exception as e:
                logger.error(f"Vulnerability reconciliation failed: {e}", exc_info=True)
                if _is_pr_webhook_sast_discovery_task(task):
                    task.sast_reconcile_succeeded = False
                    task.status = "failed"
                    task.error_message = (
                        f"Vulnerability reconciliation failed: {e}"
                    )
                    task.completed_at = datetime.utcnow()
                    task.progress = 100
                    _clear_execution_lease(task)
                    db.commit()
                    _record_terminal_scan_failure_diagnostic(
                        db,
                        task,
                        error_type=e.__class__.__name__,
                        error_message=task.error_message,
                    )
                    _update_state(
                        self,
                        state="FAILURE",
                        meta={
                            "progress": 100,
                            "stage": "reconciliation_failed",
                        },
                    )
                    return

            _auto_fill_notify(db, task, scan_request_dict)
            used_outbox = _enqueue_or_dispatch_pr_webhook_sast_effects(
                db,
                task,
                findings=all_findings,
                summary=summary,
                scan_request_dict=scan_request_dict,
            )
            db.commit()
            _record_scan_summary_diagnostic(
                db,
                task,
                summary,
                error_messages,
            )

            # P3: Post-scan graph + PV sync
            try:
                from backend.services.graph_orchestrator import post_scan_sync
                post_scan_sync(
                    project_id=project.id,
                    scan_id=task.id,
                    workspace_dir=workspace_dir,
                    scan_mode=scan_mode,
                    skill_name=task.skill_used,
                    scan_output=str(all_findings),
                    findings=all_findings,
                )
            except Exception as e:
                logger.warning(f"Post-scan sync failed (non-blocking): {e}")

            # Post-scan graph evolution (non-blocking)
            try:
                from backend.services.graph_orchestrator import post_scan_evolution
                post_scan_evolution(
                    project_id=project.id,
                    scan_id=task.id,
                    workspace_dir=workspace_dir,
                    scan_mode=scan_mode,
                    skill_name=task.skill_used,
                )
            except Exception as e:
                logger.warning(f"post_scan_evolution failed: {e}")

            if used_outbox:
                from backend.services.scan_effects import dispatch_pending_scan_effects
                dispatch_pending_scan_effects(task.id)
                return

            # PR Gate: evaluate policy and set build status
            if task.trigger_type == "pr_webhook" and task.commit_sha:
                try:
                    if task.status == "timeout":
                        _run_pr_gate_timeout_pass(task)
                    else:
                        _run_pr_gate(db, task, all_findings, summary)
                except Exception as e:
                    logger.error(f"PR gate failed: {e}")

            # Auto-comment on PR if policy.auto_comment is enabled

            # Send notifications (fire and forget)
            _send_notifications_with_status(
                scan_request_dict, task.id, project_name, all_findings, summary, task.status
            )

        except (SoftTimeLimitExceeded, TimeLimitExceeded) as e:
            logger.error(f"Scan timed out (Celery time limit): {e}")
            try:
                db.rollback()
            except Exception:
                pass
            task = db.query(ScanTask).filter_by(id=task_id).first() or task
            task.status = "timeout"
            task.error_message = f"Scan exceeded Celery time limit: {e}"
            task.completed_at = datetime.utcnow()
            task.progress = min(task.progress or 0, 99)
            _clear_execution_lease(task)
            if task.started_at:
                task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
            db.commit()
            _record_terminal_scan_failure_diagnostic(
                db,
                task,
                error_type=e.__class__.__name__,
                error_message=task.error_message,
            )

            # Timeout = default pass for PR gate (don't block deployment)
            if task.trigger_type == "pr_webhook" and task.commit_sha:
                try:
                    _run_pr_gate_timeout_pass(task)
                except Exception as gate_err:
                    logger.error(f"PR gate timeout-pass failed: {gate_err}")

            # Send callback with timeout status
            _send_notifications_with_status(scan_request_dict, task.id, project_name, [], {}, "timeout")

        except Exception as e:
            import traceback
            tb = traceback.format_exc()
            logger.error(f"Scan execution failed (task_id={task_id}): {e}\n{tb}")
            # Session may be in a PendingRollback state from a failed flush —
            # we MUST rollback before any further write, otherwise our own
            # error-recording commit will also raise and the task will be
            # left stuck at "running" with no error_message. Re-query the
            # task in the rolled-back session to get a fresh instance.
            try:
                db.rollback()
            except Exception:
                pass
            try:
                task = db.query(ScanTask).filter_by(id=task_id).first()
                if task is not None:
                    scan_log(db, task, "ERROR", f"Scan failed: {e}", commit=False)
                    scan_log(db, task, "ERROR", tb[-4000:], commit=False)
                    task.status = "failed"
                    task.error_message = (str(e) or e.__class__.__name__)[:2000]
                    task.completed_at = datetime.utcnow()
                    task.progress = 100
                    _clear_execution_lease(task)
                    if task.started_at:
                        task.duration_ms = int(
                            (task.completed_at - task.started_at).total_seconds() * 1000
                        )
                    db.commit()
                    _record_terminal_scan_failure_diagnostic(
                        db,
                        task,
                        error_type=e.__class__.__name__,
                        error_message=task.error_message,
                    )
            except Exception as commit_err:
                logger.error(
                    f"Failed to record scan failure for task {task_id}: {commit_err}"
                )
                try:
                    db.rollback()
                except Exception:
                    pass

        finally:
            # Only cleanup temp clones (not persistent workspaces)
            if cloned_dir and cloned_dir.startswith(__import__("tempfile").gettempdir()):
                from backend.services.git_manager import cleanup_clone
                cleanup_clone(cloned_dir)

    except Exception as outer_err:
        # Catch-all for anything that escaped the inner try (e.g. exceptions
        # raised before the scan body starts, or the error-recording path
        # itself failing). Never let a task silently stay in "running".
        import traceback
        logger.error(
            f"Outer scan_task failure (task_id={task_id}): {outer_err}\n{traceback.format_exc()}"
        )
        try:
            db.rollback()
        except Exception:
            pass
        try:
            t = db.query(ScanTask).filter_by(id=task_id).first()
            if t is not None and t.status in ("pending", "running"):
                t.status = "failed"
                t.error_message = (str(outer_err) or outer_err.__class__.__name__)[:2000]
                t.completed_at = datetime.utcnow()
                t.progress = 100
                db.commit()
        except Exception:
            pass
    finally:
        terminal_group_id = None
        try:
            _finalize_pr_webhook_throttle(db, task_id)
            terminal_task = db.query(ScanTask).filter_by(id=task_id).first()
            if (
                terminal_task is not None
                and terminal_task.status in GRC_LANE_TERMINAL
            ):
                terminal_group_id = terminal_task.group_id
        except Exception:
            logger.warning(
                "Failed to resolve terminal GRC scan group: task_id=%s",
                task_id,
                exc_info=True,
            )
        finally:
            db.close()
        try:
            notify_grc_group_terminal(terminal_group_id)
        except Exception:
            logger.exception(
                "GRC scan terminal hook failed: task_id=%s group_id=%s",
                task_id,
                terminal_group_id,
            )


def _auto_fill_git_context(task: ScanTask, workspace_dir: str, scan_mode: str, base_branch: str | None):
    """Auto-fill branch, commit_sha, and display_name from the workspace git repo."""
    import os
    import subprocess

    if not workspace_dir or not os.path.isdir(os.path.join(workspace_dir, ".git")):
        return

    try:
        # Current branch
        if not task.branch:
            result = subprocess.run(
                ["git", "-C", workspace_dir, "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0 and result.stdout.strip() != "HEAD":
                task.branch = result.stdout.strip()
            else:
                # Detached HEAD (e.g. checkout specific commit) — find remote default branch
                task.branch = _detect_default_branch(workspace_dir)

        # Current commit SHA
        if not task.commit_sha:
            result = subprocess.run(
                ["git", "-C", workspace_dir, "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0:
                task.commit_sha = result.stdout.strip()

        # Default base_branch for PR/diff mode
        if scan_mode in ("pr", "diff") and not task.base_branch:
            task.base_branch = base_branch or task.branch or "main"

        # Build display_name: #ID | project | branch | commit
        from backend.db.models import Project
        from backend.core.database import SessionLocal
        db_tmp = SessionLocal()
        try:
            project = db_tmp.query(Project).filter_by(id=task.project_id).first()
            project_name = project.name if project else ""
        finally:
            db_tmp.close()

        build_id = task.ci_build_number or str(task.id)
        branch = task.branch or ""
        commit = (task.commit_sha or "")[:10]
        parts = [f"#{build_id}", project_name, branch]
        if task.pr_id:
            parts.append(task.pr_id)
        if commit:
            parts.append(commit)
        task.display_name = " | ".join(p for p in parts if p)

    except Exception as e:
        logger.warning(f"Failed to auto-fill git context: {e}")


def _get_changed_files(
    workspace_dir: str,
    scan_mode: str,
    base_branch: str | None,
    base_commit_sha: str | None = None,
    commit_sha: str | None = None,
) -> list[str] | None:
    """Get list of changed files from git diff for PR/diff modes."""
    import subprocess

    if scan_mode == "pr" and base_branch:
        diff_cmd = ["git", "-C", workspace_dir, "diff", "--name-only", "-z", f"{base_branch}...HEAD"]
    elif scan_mode == "diff" and base_commit_sha:
        head_ref = commit_sha or "HEAD"
        diff_cmd = ["git", "-C", workspace_dir, "diff", "--name-only", "-z", base_commit_sha, head_ref]
    elif scan_mode == "diff" and base_branch:
        diff_cmd = ["git", "-C", workspace_dir, "diff", "--name-only", "-z", f"{base_branch}...HEAD"]
    elif scan_mode == "diff":
        diff_cmd = ["git", "-C", workspace_dir, "diff", "--name-only", "-z", "HEAD~1", "HEAD"]
    else:
        return None

    try:
        result = subprocess.run(diff_cmd, capture_output=True, text=True, timeout=15)
        if result.returncode == 0:
            return [name for name in result.stdout.split("\0") if name]
    except Exception as e:
        logger.warning(f"_get_changed_files failed: {e}")
    return None


def _emit_sca_findings_to_scan(db, task, sbom) -> list[dict]:
    """Create ScanFinding rows from SCAVulnerability for the Findings tab.

    Returns a list of finding dicts so callers can include them in
    all_findings for summary computation.
    """
    from backend.db.models import SCAVulnerability, SBOMComponent
    from backend.services.result_integrity import json_object
    from backend.services.sbom_service import _component_display_version
    from backend.services.vuln_reconciler import compute_sca_fingerprint

    sca_rows = (
        db.query(SCAVulnerability, SBOMComponent)
        .join(SBOMComponent, SCAVulnerability.sbom_component_id == SBOMComponent.id)
        .filter(SCAVulnerability.sbom_id == sbom.id)
        .all()
    )
    findings_data = []
    for sca, comp in sca_rows:
        fix_versions = []
        if sca.fix_versions:
            try:
                fix_versions = json.loads(sca.fix_versions)
            except (json.JSONDecodeError, TypeError):
                fix_versions = []
        package_version = _component_display_version(comp.version, comp.purl)
        fix_str = f" (fix: {', '.join(fix_versions)})" if fix_versions else ""
        f_data = {
            "source": "grype",
            "title": f"{sca.cve_id} in {comp.name}",
            "severity": sca.severity or "UNKNOWN",
            "file_path": "",
            "description": sca.description or "",
            "recommendation": f"Update {comp.name} to fix {sca.cve_id}{fix_str}",
            "cve_id": sca.cve_id,
            "package_name": comp.name,
            "package_version": package_version,
            "priority": sca.ai_priority,
            "severity_conflict": bool(json_object(sca.raw_match).get("liansec_severities")),
        }
        findings_data.append(f_data)
        finding = ScanFinding(
            scan_task_id=task.id,
            source="grype",
            title=f_data["title"],
            severity=f_data["severity"],
            file_path="",
            line_number=None,
            description=f_data["description"],
            recommendation=f_data["recommendation"],
            cwe_id=None,
            cve_id=sca.cve_id,
            package_name=comp.name,
            package_version=package_version,
            raw_json=sca.raw_match,
            advisory_id=sca.advisory_id,
            fingerprint=compute_sca_fingerprint(sca.cve_id, comp.name, package_version, comp.purl),
            priority=sca.ai_priority,
        )
        db.add(finding)
    db.flush()
    logger.info(f"SCA: emitted {len(sca_rows)} ScanFinding rows from SBOM #{sbom.id}")
    return findings_data


def _persist_scan_finding_dicts(
    db,
    task,
    all_findings: list[dict],
    workspace_dir: str | None,
    *, reviews=None,
) -> list[dict]:
    """Merge streamed and final rows without reversing user dispositions."""
    from backend.services.result_integrity import finding_identity, json_object, rating_history, severity_order

    fields = ("source", "title", "severity", "file_path", "line_number", "description",
              "recommendation", "vulnerable_code", "cwe_id", "cve_id", "package_name",
              "package_version", "raw_json", "priority", "is_fp", "fingerprint")
    rows = {}
    for row in db.query(ScanFinding).filter_by(scan_task_id=task.id).all():
        if row.source != "grype":
            rows[finding_identity({k: getattr(row, k) for k in fields})] = row

    if reviews:
        from backend.services.result_integrity import final_revisions
        replacements = final_revisions(all_findings, reviews)
        retired = set()
        for key, current in replacements.items():
            old = rows.get(key)
            target = finding_identity(current)
            if old is not None and (target in rows or old.status != "open" or old.is_fp
                                    or old.suppressed_at or old.suppressed_by or old.fp_source):
                continue
            draft = next(item for item in all_findings if finding_identity(item) == key)
            raw = json_object(current.get("raw_json"))
            raw["liansec_previous_revision"] = {k: draft.get(k) for k in
                ("title", "severity", "cwe_id", "description", "recommendation", "raw_json")}
            current["raw_json"] = json.dumps(raw, ensure_ascii=False)
            if old is not None:
                for field in ("title", "cwe_id", "description", "recommendation", "severity", "raw_json"):
                    setattr(old, field, current.get(field))
                old.severity = str(current["severity"]).upper()
                rows[target] = rows.pop(key)
            elif target in rows:
                existing = json_object(rows[target].raw_json)
                existing["liansec_previous_revision"] = raw["liansec_previous_revision"]
                rows[target].raw_json = json.dumps(existing, ensure_ascii=False)
            retired.add(key)
        all_findings = [item for item in all_findings if finding_identity(item) not in retired]

    # Prune pre-merged streamed AI rows that were absorbed into a surviving same-file finding
    # during final merge_overlapping_findings() + independent_review() (never touch user-disposed rows).
    if reviews:
        final_ai_keys = set()
        surviving_ai_files = set()
        for item in all_findings:
            if item.get("source") == "grype":
                continue
            norm_data = {k: item.get(k) for k in fields}
            norm_data.update(
                source=item.get("source", "unknown"),
                title=item.get("title") or "",
                file_path=item.get("file_path") or "",
                package_version=item.get("package_version") or "",
            )
            final_ai_keys.add(finding_identity(norm_data))
            if norm_data["source"] == "ai" and norm_data["file_path"]:
                surviving_ai_files.add(norm_data["file_path"])
        if final_ai_keys and surviving_ai_files:
            for key in list(rows.keys()):
                old = rows[key]
                if (
                    key not in final_ai_keys
                    and old.source == "ai"
                    and old.file_path in surviving_ai_files
                    and old.status == "open"
                    and not old.is_fp
                    and not old.suppressed_at
                    and not old.suppressed_by
                    and not old.fp_source
                ):
                    db.delete(old)
                    rows.pop(key, None)

    for item in all_findings:
        if item.get("source") == "grype":
            continue
        data = {k: item.get(k) for k in fields}
        data.update(source=item.get("source", "unknown"), title=item.get("title") or "",
                    severity=str(item.get("severity") or "MEDIUM").upper(),
                    file_path=item.get("file_path") or "", package_version=item.get("package_version") or "",
                    is_fp=bool(item.get("is_fp")), raw_json=_finding_raw_json_text(item.get("raw_json")))
        key = finding_identity(data)
        row = rows.get(key)
        if row is not None:
            if data["description"] and len(data["description"]) > len(row.description or ""):
                row.description = data["description"]
            incoming = rating_history(data["raw_json"], data["severity"])
            ratings = rating_history(row.raw_json, row.severity, *incoming)
            if len(ratings) < 2:
                continue
            if severity_order(data["severity"]) < severity_order(row.severity):
                for field in ("severity", "description", "recommendation", "vulnerable_code", "raw_json"):
                    if data[field]:
                        setattr(row, field, data[field])
            raw = json_object(row.raw_json)
            raw["liansec_severities"] = ratings
            row.raw_json = json.dumps(raw, ensure_ascii=False)
            continue
        if not data["vulnerable_code"]:
            data["vulnerable_code"] = _extract_vulnerable_code_snippet(
                workspace_dir, data["file_path"], data["line_number"], item.get("line_end"),
            )
        rows[key] = ScanFinding(scan_task_id=task.id, **data)
        db.add(rows[key])

    # Use the same unique rows for the task, notifications and PR summary.
    return [{k: getattr(row, k) for k in fields} for row in rows.values()] + [
        item for item in all_findings if item.get("source") == "grype"
    ]


def _detect_default_branch(workspace_dir: str) -> str:
    """Detect the remote default branch (master or main) from a git repo."""
    import subprocess
    try:
        # Try origin/HEAD which points to default branch
        result = subprocess.run(
            ["git", "-C", workspace_dir, "symbolic-ref", "refs/remotes/origin/HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            # Output like "refs/remotes/origin/master"
            ref = result.stdout.strip()
            return ref.split("/")[-1]

        # Fallback: check which of master/main exists as remote branch
        for branch in ("master", "main"):
            result = subprocess.run(
                ["git", "-C", workspace_dir, "rev-parse", "--verify", f"origin/{branch}"],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0:
                return branch
    except Exception:
        pass
    return "main"


def _run_pr_gate(db, task, all_findings: list, summary: dict):
    """Evaluate PR gate policy and set build status on the commit."""
    from backend.db.models import ScanPolicy
    policy = db.query(ScanPolicy).filter_by(project_id=task.project_id).first()
    if not policy or not policy.severity_threshold:
        return

    import asyncio
    from backend.services.pr_gate import evaluate_pr_gate, set_build_status

    loop = asyncio.new_event_loop()
    try:
        gate_result = loop.run_until_complete(evaluate_pr_gate(task, all_findings, policy))
        passed = gate_result["passed"]
        reason = gate_result["reason"]
        logger.info(f"PR gate for scan #{task.id}: passed={passed}, reason={reason}")
        loop.run_until_complete(set_build_status(task, passed, reason))
    finally:
        loop.close()


def _auto_fill_notify(db, task, scan_request_dict: dict):
    """If policy.auto_comment is True and notify is not already set, auto-fill it from task metadata."""
    notify = scan_request_dict.get("notify")
    if notify:
        return  # Already has notify config (e.g. from webhook handler)

    if task.trigger_type != "pr_webhook" or not task.pr_id:
        return

    from backend.db.models import ScanPolicy
    policy = db.query(ScanPolicy).filter_by(project_id=task.project_id).first()
    if not policy or not (policy.auto_comment if policy.auto_comment is not None else True):
        return

    project = db.query(Project).filter_by(id=task.project_id).first()
    if not project:
        return

    pr_source = getattr(task, "pr_source", "") or ""
    if pr_source == "bitbucket" and project.bitbucket_project and project.bitbucket_repo:
        scan_request_dict["notify"] = {
            "bitbucket_pr": {
                "pr_id": task.pr_id,
                "project_key": project.bitbucket_project,
                "repo_slug": project.bitbucket_repo,
            }
        }
    elif pr_source == "gitlab":
        gitlab_project_id = getattr(project, "gitlab_project_id", None)
        if gitlab_project_id:
            scan_request_dict["notify"] = {
                "gitlab_mr": {"project_id": gitlab_project_id, "mr_iid": task.pr_id}
            }
    elif pr_source == "github" and project.github_owner and project.github_repo:
        scan_request_dict["notify"] = {
            "github_pr": {
                "owner": project.github_owner,
                "repo": project.github_repo,
                "pr_number": task.pr_id,
            }
        }


def _run_pr_gate_timeout_pass(task):
    """Set PR build status to PASS when scan timed out (don't block deployment)."""
    import asyncio
    from backend.services.pr_gate import set_build_status

    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(set_build_status(
            task, passed=True,
            description="Scan timed out — defaulting to pass",
        ))
        logger.info(f"PR gate timeout-pass set for scan #{task.id}")
    finally:
        loop.close()


def _send_notifications_with_status(
    scan_request_dict: dict, task_id: int, project_name: str,
    findings: list, summary: dict, status: str = "completed",
):
    """Send notifications after scan completion with actual status."""
    import asyncio

    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(
            _async_send_notifications(scan_request_dict, task_id, project_name, findings, summary, status)
        )
    except Exception as e:
        logger.error(f"Notification failed: {e}")
    finally:
        loop.close()


async def _async_send_notifications(
    scan_request_dict: dict, task_id: int, project_name: str,
    findings: list, summary: dict, status: str = "completed",
):
    """Async notification dispatcher."""
    callback_url = scan_request_dict.get("callback_url")
    if callback_url:
        from backend.services.notification import send_callback
        await send_callback(callback_url, task_id, status, summary)

    notify = scan_request_dict.get("notify")
    if not notify:
        return

    from backend.services.notification import (
        post_bitbucket_pr_comment, post_gitlab_mr_note,
        post_github_pr_comment, send_lark_notification,
        format_findings_as_markdown,
    )
    comment = format_findings_as_markdown(findings, summary, task_id)

    if notify.get("bitbucket_pr"):
        pr_cfg = notify["bitbucket_pr"]
        await post_bitbucket_pr_comment(
            project_key=pr_cfg.get("project_key", ""),
            repo_slug=pr_cfg.get("repo_slug", ""),
            pr_id=pr_cfg.get("pr_id", ""),
            comment_text=comment,
        )

    if notify.get("gitlab_mr"):
        mr_cfg = notify["gitlab_mr"]
        await post_gitlab_mr_note(
            project_id=mr_cfg.get("project_id", 0),
            mr_iid=str(mr_cfg.get("mr_iid", "")),
            note_text=comment,
        )

    if notify.get("github_pr"):
        pr_cfg = notify["github_pr"]
        await post_github_pr_comment(
            owner=pr_cfg.get("owner", ""),
            repo=pr_cfg.get("repo", ""),
            pr_number=str(pr_cfg.get("pr_number", "")),
            comment_text=comment,
        )

    if notify.get("lark_webhook"):
        await send_lark_notification(
            webhook_url=notify["lark_webhook"],
            scan_id=task_id,
            summary=summary,
            project_name=project_name,
        )


def _dispatch_supplementary_scans(db, parent_task, workspace_dir: str, project_name: str, scan_request_dict: dict):
    """Detect infra config files and dispatch supplementary scan tasks (e.g., Docker audit).

    Runs after workspace is ready. Child tasks execute in parallel with the parent.
    """
    infra_skills = _detect_infra_skills(workspace_dir)
    if not infra_skills:
        return

    # Skip skills that are already being used by the parent scan itself
    current_skill = parent_task.skill_used or scan_request_dict.get("skill_override", "")
    infra_skills = [s for s in infra_skills if s != current_skill]
    if not infra_skills:
        return

    for skill_name in infra_skills:
        try:
            # F-LB3-3 (Phase 6 R2): child task MUST inherit scan_mode /
            # pr_id / pr_url / pr_source from its parent so that its
            # findings land in the parent's 4-tuple scope bucket. Before
            # the fix, ``scan_mode`` was hard-coded to ``"full"`` and
            # ``pr_id`` was left NULL, which meant a PR-triggered parent's
            # supplementary docker audit would write PV rows into the
            # branch-full scope instead of the PR scope — the full
            # reconciler on ``main`` would then mass-orphan them on the
            # next run. See docs/implementation/vuln-lifecycle.md.
            child_scan_mode = parent_task.scan_mode or "full"
            child_task = ScanTask(
                project_id=parent_task.project_id,
                status="pending",
                trigger_type=parent_task.trigger_type,
                scan_type="sast",
                scan_mode=child_scan_mode,
                display_name=f"#{parent_task.id} | {project_name} | {skill_name.replace('security-review-skill-for-', '')} audit",
                branch=parent_task.branch,
                base_branch=getattr(parent_task, "base_branch", None),
                commit_sha=parent_task.commit_sha,
                base_commit_sha=getattr(parent_task, "base_commit_sha", None),
                pr_id=getattr(parent_task, "pr_id", None),
                pr_url=getattr(parent_task, "pr_url", None),
                pr_source=getattr(parent_task, "pr_source", None),
                skill_used=skill_name,
                triggered_by="auto-supplementary",
                parent_task_id=parent_task.id,
            )
            db.add(child_task)
            db.flush()  # Get child_task.id

            child_request = {
                "scan_type": "sast",
                "scan_mode": child_scan_mode,
                "skill_override": skill_name,
                "branch": scan_request_dict.get("branch"),
            }

            # Dispatch as Celery task (runs in parallel with parent)
            try:
                execute_scan_task.delay(child_task.id, project_name, child_request)
                logger.info(f"Dispatched supplementary scan #{child_task.id} ({skill_name}) for parent #{parent_task.id}")
            except Exception:
                # Celery not available — skip supplementary scan
                child_task.status = "failed"
                child_task.error_message = "Celery not available for supplementary scan"
                logger.warning("Failed to dispatch supplementary scan: Celery not available")

            db.commit()
        except Exception as e:
            logger.error(f"Failed to create supplementary scan for {skill_name}: {e}")


def _detect_infra_skills(workspace_dir: str) -> list[str]:
    """Detect infrastructure config files in workspace, return matching skill names.

    Currently detects:
    - Dockerfile / docker-compose.yml / K8s manifests → security-review-skill-for-docker
    """
    import os
    from glob import glob

    if not workspace_dir or not os.path.isdir(workspace_dir):
        return []

    skills = []

    # Docker / K8s detection
    docker_patterns = [
        os.path.join(workspace_dir, "Dockerfile*"),
        os.path.join(workspace_dir, "docker-compose*.yml"),
        os.path.join(workspace_dir, "docker-compose*.yaml"),
        os.path.join(workspace_dir, "k8s", "**", "*.yml"),
        os.path.join(workspace_dir, "k8s", "**", "*.yaml"),
        os.path.join(workspace_dir, "deploy", "**", "*.yml"),
        os.path.join(workspace_dir, "deploy", "**", "*.yaml"),
        os.path.join(workspace_dir, "manifests", "**", "*.yml"),
        os.path.join(workspace_dir, "helm", "**", "*.yaml"),
    ]

    # Check if the docker skill exists on disk before triggering
    skills_dir = os.getenv("SKILLS_DIR", os.path.expanduser("~/.claude/skills"))
    docker_skill = "security-review-skill-for-docker"
    if not os.path.isdir(os.path.join(skills_dir, docker_skill)):
        return []

    for pattern in docker_patterns:
        if glob(pattern, recursive=True):
            skills.append(docker_skill)
            break

    return skills
