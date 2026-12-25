"""Permanent project deletion service."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
import json
import os
import shutil
import tempfile
from typing import Iterable

from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.core.config import config
from backend.db.models import (
    AttackChain,
    AttackChainStep,
    BatchJob,
    BountyEvaluation,
    DependencyEdge,
    GRCCallbackAttempt,
    GRCCallbackDelivery,
    GroupProjectEdge,
    ImportedFinding,
    ImportedReport,
    LicenseUsageLedger,
    PentestProjectBinding,
    Project,
    ProjectApiKey,
    ProjectFact,
    ProjectFactEdge,
    ProjectGroupMapping,
    ProjectMember,
    ProjectRuntimeProfile,
    ProjectSBOM,
    ProjectSkill,
    ProjectVulnerability,
    PRWebhookThrottleState,
    ReportShare,
    SCAVulnerability,
    SBOMComponent,
    SRCFindingDedupProfile,
    SRCExternalAction,
    SRCPeriodicExecution,
    SRCPeriodicExecutionReport,
    SRCPeriodicTask,
    SRCReport,
    SRCReportFinding,
    ScanDiagnosticEvent,
    ScanFinding,
    ScanPolicy,
    ScanSchedule,
    ScanTask,
    SkillPatchProposal,
    VulnSnapshot,
    VulnTest,
    VulnTestFinding,
)
from backend.services.grc_callback import DELIVERY_ACTIVE_STATUSES


ACTIVE_SCAN_STATUSES = {"pending", "running"}
ACTIVE_VULN_TEST_STATUSES = {"pending", "running"}
ACTIVE_KNOWLEDGE_STATUSES = {"running"}
ACTIVE_SRC_EXECUTION_STATUSES = {
    "pending",
    "running",
    "awaiting_credentials",
    "verifying",
    "submitting",
}
ACTIVE_SRC_EXTERNAL_ACTION_STATUSES = {
    "approved",
    "pending",
    "running",
    "sending",
}
ACTIVE_BATCH_ITEM_STATUSES = {"pending", "running"}


class ActiveProjectWorkError(RuntimeError):
    """Raised when hard deletion is blocked by active project work."""


@dataclass(frozen=True)
class ProjectDeletionResult:
    project_id: int
    project_name: str
    workspace_path: str | None
    workspace_deleted: bool
    warnings: list[str]
    db_rows: dict[str, int]


def result_to_dict(result: ProjectDeletionResult) -> dict[str, object]:
    return asdict(result)


def hard_delete_project(
    db: Session,
    project: Project,
) -> ProjectDeletionResult:
    project_id = int(project.id)
    project_name = str(project.name)
    _raise_if_active_work(db, project_id)
    workspace_path, workspace_warnings = _resolve_workspace_path(project)
    db_rows: dict[str, int] = {}

    _detach_audit_rows(db, project_id, db_rows)
    _delete_project_owned_rows(db, project_id, db_rows)
    if db.get_bind().dialect.name == "sqlite":
        # SQLite connections do not necessarily enforce the PostgreSQL cascade.
        _delete_query(db, PentestProjectBinding, db_rows,
                      "pentest_project_bindings", PentestProjectBinding.platform_project_id == project_id)
    db.delete(project)
    db.flush()
    db_rows["projects"] = 1
    db.commit()

    workspace_deleted = False
    warnings = list(workspace_warnings)
    if workspace_path:
        try:
            workspace_deleted = _delete_workspace(workspace_path)
        except OSError as exc:
            warnings.append(f"Workspace cleanup failed: {exc}")

    return ProjectDeletionResult(
        project_id=project_id,
        project_name=project_name,
        workspace_path=str(workspace_path) if workspace_path else None,
        workspace_deleted=workspace_deleted,
        warnings=warnings,
        db_rows=db_rows,
    )


def _raise_if_active_work(db: Session, project_id: int) -> None:
    # Lock terminal rows too: completion and hard-delete serialize on the same
    # delivery row, so a late worker either records before cascade deletion or
    # observes that the delivery no longer exists and becomes a no-op.
    delivery_statuses = (
        db.query(GRCCallbackDelivery.status)
        .filter(GRCCallbackDelivery.project_id == project_id)
        .with_for_update()
        .all()
    )
    if any(
        status in DELIVERY_ACTIVE_STATUSES
        for (status,) in delivery_statuses
    ):
        raise ActiveProjectWorkError(
            "Project has active tasks. Cancel or wait for them before "
            "permanent deletion."
        )
    if (
        db.query(Project.id)
        .filter(
            Project.id == project_id,
            Project.knowledge_status.in_(ACTIVE_KNOWLEDGE_STATUSES),
        )
        .first()
    ):
        raise ActiveProjectWorkError(
            "Project has active tasks. Cancel or wait for them before "
            "permanent deletion."
        )
    if (
        db.query(ScanTask.id)
        .filter(
            ScanTask.project_id == project_id,
            ScanTask.status.in_(ACTIVE_SCAN_STATUSES),
        )
        .first()
    ):
        raise ActiveProjectWorkError(
            "Project has active tasks. Cancel or wait for them before "
            "permanent deletion."
        )
    if (
        db.query(VulnTest.id)
        .filter(
            VulnTest.project_id == project_id,
            VulnTest.status.in_(ACTIVE_VULN_TEST_STATUSES),
        )
        .first()
    ):
        raise ActiveProjectWorkError(
            "Project has active tasks. Cancel or wait for them before "
            "permanent deletion."
        )
    if _active_batch_item_exists(db, project_id):
        raise ActiveProjectWorkError(
            "Project has active tasks. Cancel or wait for them before "
            "permanent deletion."
        )
    if (
        db.query(SRCPeriodicExecution.id)
        .join(
            SRCPeriodicTask,
            SRCPeriodicTask.id == SRCPeriodicExecution.task_id,
        )
        .filter(
            SRCPeriodicTask.project_id == project_id,
            SRCPeriodicExecution.status.in_(ACTIVE_SRC_EXECUTION_STATUSES),
        )
        .first()
    ):
        raise ActiveProjectWorkError(
            "Project has active tasks. Cancel or wait for them before "
            "permanent deletion."
        )
    if (
        db.query(SRCExternalAction.id)
        .join(
            SRCPeriodicTask,
            SRCPeriodicTask.id == SRCExternalAction.periodic_task_id,
        )
        .filter(
            SRCPeriodicTask.project_id == project_id,
            SRCExternalAction.status.in_(ACTIVE_SRC_EXTERNAL_ACTION_STATUSES),
        )
        .first()
    ):
        raise ActiveProjectWorkError(
            "Project has active tasks. Cancel or wait for them before "
            "permanent deletion."
        )


def _active_batch_item_exists(db: Session, project_id: int) -> bool:
    jobs = (
        db.query(BatchJob.items)
        .filter(BatchJob.status.in_(("pending", "validating", "running")))
        .all()
    )
    for (items_json,) in jobs:
        try:
            items = json.loads(items_json or "[]")
        except (TypeError, ValueError):
            continue
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            try:
                item_project_id = int(item.get("project_id") or 0)
            except (TypeError, ValueError):
                continue
            if item_project_id == project_id and (
                item.get("status") in ACTIVE_BATCH_ITEM_STATUSES
            ):
                return True
    return False


def _managed_workspace_root() -> Path:
    return Path(config.WORKSPACE_BASE_DIR).expanduser().resolve()


def _resolve_workspace_path(project: Project) -> tuple[Path | None, list[str]]:
    warnings: list[str] = []
    root = _managed_workspace_root()
    candidates: list[str] = []
    if project.local_path:
        candidates.append(project.local_path)
    candidates.append(str(root / _safe_project_dir_name(project.name)))
    for raw_path in candidates:
        path = Path(raw_path).expanduser()
        if not path.exists():
            continue
        resolved = path.resolve()
        if _is_safe_workspace_path(resolved, root):
            return resolved, warnings
        warnings.append(f"Skipped workspace outside managed root: {resolved}")
    if project.local_path:
        local = Path(project.local_path).expanduser()
        if not local.exists():
            warnings.append(
                f"Workspace path does not exist: {project.local_path}"
            )
    return None, warnings


def _safe_project_dir_name(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)


def _is_safe_workspace_path(path: Path, root: Path) -> bool:
    forbidden = {
        Path("/").resolve(),
        Path("/app").resolve(),
        Path("/app/data").resolve(),
        root,
        Path(os.path.expanduser("~")).resolve(),
    }
    return path not in forbidden and root in path.parents


def _delete_workspace(path: Path) -> bool:
    if not path.exists():
        return False
    root = _managed_workspace_root()
    if not _is_safe_workspace_path(path.resolve(), root):
        raise OSError(f"unsafe workspace path: {path}")
    trash_parent = root / ".deleted-projects"
    trash_parent.mkdir(parents=True, exist_ok=True)
    trash = Path(
        tempfile.mkdtemp(
            prefix=f"{path.name}-",
            dir=str(trash_parent),
        )
    )
    trash.rmdir()
    shutil.move(str(path), str(trash))
    shutil.rmtree(trash)
    return True


def _detach_audit_rows(
    db: Session,
    project_id: int,
    db_rows: dict[str, int],
) -> None:
    db_rows["license_usage_ledger_detached"] = (
        db.query(LicenseUsageLedger)
        .filter(LicenseUsageLedger.project_id == project_id)
        .update(
            {LicenseUsageLedger.project_id: None},
            synchronize_session=False,
        )
    )
    db_rows["skill_patch_proposals_detached"] = (
        db.query(SkillPatchProposal)
        .filter(SkillPatchProposal.project_id == project_id)
        .update(
            {
                SkillPatchProposal.project_id: None,
                SkillPatchProposal.scan_task_id: None,
                SkillPatchProposal.finding_id: None,
                SkillPatchProposal.project_vulnerability_id: None,
            },
            synchronize_session=False,
        )
    )


def _delete_query(
    db: Session,
    model,
    db_rows: dict[str, int],
    key: str,
    *criteria,
) -> int:
    count = (
        db.query(model)
        .filter(*criteria)
        .delete(synchronize_session="fetch")
    )
    db_rows[key] = db_rows.get(key, 0) + int(count)
    return int(count)


def _ids(rows: Iterable[tuple[int]]) -> list[int]:
    return [int(row[0]) for row in rows]


def _delete_project_owned_rows(
    db: Session,
    project_id: int,
    db_rows: dict[str, int],
) -> None:
    # Active callback states were rejected by _raise_if_active_work. Terminal
    # succeeded/exhausted delivery history follows the existing project hard-
    # delete policy and is removed with the project; there is no independent
    # callback-delivery deletion path.
    callback_delivery_ids = _ids(
        db.query(GRCCallbackDelivery.id)
        .filter(GRCCallbackDelivery.project_id == project_id)
        .all()
    )
    if callback_delivery_ids:
        _delete_query(
            db,
            GRCCallbackAttempt,
            db_rows,
            "grc_callback_attempts",
            GRCCallbackAttempt.delivery_id.in_(callback_delivery_ids),
        )
        _delete_query(
            db,
            GRCCallbackDelivery,
            db_rows,
            "grc_callback_deliveries",
            GRCCallbackDelivery.id.in_(callback_delivery_ids),
        )
    scan_task_ids = _ids(
        db.query(ScanTask.id).filter(ScanTask.project_id == project_id).all()
    )
    sbom_ids = _ids(
        db.query(ProjectSBOM.id)
        .filter(ProjectSBOM.project_id == project_id)
        .all()
    )
    component_ids = (
        _ids(
            db.query(SBOMComponent.id)
            .filter(SBOMComponent.sbom_id.in_(sbom_ids))
            .all()
        )
        if sbom_ids
        else []
    )
    vuln_test_ids = _ids(
        db.query(VulnTest.id).filter(VulnTest.project_id == project_id).all()
    )
    src_periodic_task_ids = _ids(
        db.query(SRCPeriodicTask.id)
        .filter(SRCPeriodicTask.project_id == project_id)
        .all()
    )
    src_periodic_execution_ids = (
        _ids(
            db.query(SRCPeriodicExecution.id)
            .filter(SRCPeriodicExecution.task_id.in_(src_periodic_task_ids))
            .all()
        )
        if src_periodic_task_ids
        else []
    )
    src_report_criteria = [SRCReport.project_id == project_id]
    if src_periodic_task_ids:
        src_report_criteria.append(
            SRCReport.periodic_task_id.in_(src_periodic_task_ids)
        )
    src_report_ids = _ids(
        db.query(SRCReport.id).filter(or_(*src_report_criteria)).all()
    )
    src_finding_ids = (
        _ids(
            db.query(SRCReportFinding.id)
            .filter(SRCReportFinding.report_id.in_(src_report_ids))
            .all()
        )
        if src_report_ids
        else []
    )
    if src_periodic_execution_ids:
        src_finding_ids.extend(
            _ids(
                db.query(SRCReportFinding.id)
                .filter(
                    SRCReportFinding.periodic_execution_id.in_(
                        src_periodic_execution_ids
                    )
                )
                .all()
            )
        )
    src_finding_ids = sorted(set(src_finding_ids))
    imported_report_ids = _ids(
        db.query(ImportedReport.id)
        .filter(ImportedReport.project_id == project_id)
        .all()
    )

    _delete_src_external_actions(
        db,
        db_rows,
        src_periodic_task_ids,
        src_periodic_execution_ids,
        src_report_ids,
        src_finding_ids,
    )
    if src_finding_ids:
        _delete_query(
            db,
            SRCFindingDedupProfile,
            db_rows,
            "src_finding_dedup_profiles",
            SRCFindingDedupProfile.finding_id.in_(src_finding_ids),
        )
        db_rows["src_report_findings_latest_bounty_detached"] = (
            db.query(SRCReportFinding)
            .filter(SRCReportFinding.id.in_(src_finding_ids))
            .update(
                {SRCReportFinding.latest_bounty_evaluation_id: None},
                synchronize_session=False,
            )
        )
        _delete_query(
            db,
            BountyEvaluation,
            db_rows,
            "bounty_evaluations",
            or_(
                BountyEvaluation.finding_id.in_(src_finding_ids),
                BountyEvaluation.duplicate_of_finding_id.in_(src_finding_ids),
            ),
        )
        _delete_query(
            db,
            SRCReportFinding,
            db_rows,
            "src_report_findings",
            SRCReportFinding.id.in_(src_finding_ids),
        )
    if src_report_ids:
        _delete_query(
            db,
            SRCPeriodicExecutionReport,
            db_rows,
            "src_periodic_execution_reports",
            SRCPeriodicExecutionReport.report_id.in_(src_report_ids),
        )
        _delete_query(
            db,
            SRCReport,
            db_rows,
            "src_reports",
            SRCReport.id.in_(src_report_ids),
        )
    if src_periodic_execution_ids:
        _delete_query(
            db,
            SRCPeriodicExecutionReport,
            db_rows,
            "src_periodic_execution_reports",
            SRCPeriodicExecutionReport.periodic_execution_id.in_(
                src_periodic_execution_ids
            ),
        )
        _delete_query(
            db,
            SRCPeriodicExecution,
            db_rows,
            "src_periodic_executions",
            SRCPeriodicExecution.id.in_(src_periodic_execution_ids),
        )
    if src_periodic_task_ids:
        _delete_query(
            db,
            SRCPeriodicExecutionReport,
            db_rows,
            "src_periodic_execution_reports",
            SRCPeriodicExecutionReport.periodic_task_id.in_(
                src_periodic_task_ids
            ),
        )
        _delete_query(
            db,
            SRCPeriodicTask,
            db_rows,
            "src_periodic_tasks",
            SRCPeriodicTask.id.in_(src_periodic_task_ids),
        )
    if imported_report_ids:
        _delete_query(
            db,
            ImportedFinding,
            db_rows,
            "imported_findings",
            ImportedFinding.report_id.in_(imported_report_ids),
        )
        _delete_query(
            db,
            ImportedReport,
            db_rows,
            "imported_reports",
            ImportedReport.id.in_(imported_report_ids),
        )
    _delete_query(
        db,
        ReportShare,
        db_rows,
        "report_shares",
        ReportShare.project_id == project_id,
    )

    _delete_query(
        db,
        ScanDiagnosticEvent,
        db_rows,
        "scan_diagnostic_events",
        ScanDiagnosticEvent.project_id == project_id,
    )
    # Throttle rows reference both the project and the most recent scan task.
    # Delete them before scan tasks so PostgreSQL cannot reject hard delete on
    # either foreign key.
    _delete_query(
        db,
        PRWebhookThrottleState,
        db_rows,
        "pr_webhook_throttle_states",
        PRWebhookThrottleState.project_id == project_id,
    )
    if scan_task_ids:
        _delete_query(
            db,
            VulnSnapshot,
            db_rows,
            "vuln_snapshots",
            or_(
                VulnSnapshot.project_id == project_id,
                VulnSnapshot.scan_task_id.in_(scan_task_ids),
            ),
        )
        db_rows["project_vulnerabilities_scan_refs_detached"] = (
            db.query(ProjectVulnerability)
            .filter(
                ProjectVulnerability.project_id == project_id,
                or_(
                    ProjectVulnerability.first_seen_scan_id.in_(scan_task_ids),
                    ProjectVulnerability.last_seen_scan_id.in_(scan_task_ids),
                    ProjectVulnerability.fixed_by_scan_id.in_(scan_task_ids),
                ),
            )
            .update(
                {
                    ProjectVulnerability.first_seen_scan_id: None,
                    ProjectVulnerability.last_seen_scan_id: None,
                    ProjectVulnerability.fixed_by_scan_id: None,
                },
                synchronize_session=False,
            )
        )
        db_rows["scan_tasks_parent_refs_detached"] = (
            db.query(ScanTask)
            .filter(ScanTask.parent_task_id.in_(scan_task_ids))
            .update(
                {ScanTask.parent_task_id: None},
                synchronize_session=False,
            )
        )
        scan_finding_ids = _ids(
            db.query(ScanFinding.id)
            .filter(ScanFinding.scan_task_id.in_(scan_task_ids))
            .all()
        )
        if scan_finding_ids:
            db_rows["project_vulnerabilities_latest_finding_detached"] = (
                db.query(ProjectVulnerability)
                .filter(
                    ProjectVulnerability.project_id == project_id,
                    ProjectVulnerability.latest_finding_id.in_(
                        scan_finding_ids
                    ),
                )
                .update(
                    {ProjectVulnerability.latest_finding_id: None},
                    synchronize_session=False,
                )
            )
        _delete_query(
            db,
            ScanFinding,
            db_rows,
            "scan_findings",
            ScanFinding.scan_task_id.in_(scan_task_ids),
        )
    if vuln_test_ids:
        db_rows["project_vulnerabilities_dast_refs_detached"] = (
            db.query(ProjectVulnerability)
            .filter(
                ProjectVulnerability.dast_verified_by_test_id.in_(
                    vuln_test_ids
                )
            )
            .update(
                {ProjectVulnerability.dast_verified_by_test_id: None},
                synchronize_session=False,
            )
        )
        _delete_query(
            db,
            VulnTestFinding,
            db_rows,
            "vuln_test_findings",
            VulnTestFinding.vuln_test_id.in_(vuln_test_ids),
        )
        _delete_query(
            db,
            VulnTest,
            db_rows,
            "vuln_tests",
            VulnTest.id.in_(vuln_test_ids),
        )
    if component_ids:
        _delete_query(
            db,
            SCAVulnerability,
            db_rows,
            "sca_vulnerabilities",
            SCAVulnerability.sbom_component_id.in_(component_ids),
        )
        _delete_query(
            db,
            DependencyEdge,
            db_rows,
            "dependency_edges",
            or_(
                DependencyEdge.parent_id.in_(component_ids),
                DependencyEdge.child_id.in_(component_ids),
            ),
        )
        _delete_query(
            db,
            SBOMComponent,
            db_rows,
            "sbom_components",
            SBOMComponent.id.in_(component_ids),
        )
    if sbom_ids:
        _delete_query(
            db,
            ProjectSBOM,
            db_rows,
            "project_sboms",
            ProjectSBOM.id.in_(sbom_ids),
        )
    if scan_task_ids:
        _delete_query(
            db,
            ScanTask,
            db_rows,
            "scan_tasks",
            ScanTask.id.in_(scan_task_ids),
        )

    if not scan_task_ids:
        _delete_query(
            db,
            VulnSnapshot,
            db_rows,
            "vuln_snapshots",
            VulnSnapshot.project_id == project_id,
        )
    _delete_query(
        db,
        ProjectFactEdge,
        db_rows,
        "project_fact_edges",
        ProjectFactEdge.project_id == project_id,
    )
    _delete_query(
        db,
        ProjectFact,
        db_rows,
        "project_facts",
        ProjectFact.project_id == project_id,
    )
    affected_attack_chain_ids = _ids(
        db.query(AttackChainStep.chain_id)
        .filter(AttackChainStep.project_id == project_id)
        .distinct()
        .all()
    )
    _delete_query(
        db,
        AttackChainStep,
        db_rows,
        "attack_chain_steps",
        AttackChainStep.project_id == project_id,
    )
    _delete_query(
        db,
        ProjectVulnerability,
        db_rows,
        "project_vulnerabilities",
        ProjectVulnerability.project_id == project_id,
    )
    _delete_query(
        db,
        GroupProjectEdge,
        db_rows,
        "group_project_edges",
        or_(
            GroupProjectEdge.source_project_id == project_id,
            GroupProjectEdge.target_project_id == project_id,
        ),
    )
    _delete_query(
        db,
        ProjectGroupMapping,
        db_rows,
        "project_group_mappings",
        ProjectGroupMapping.project_id == project_id,
    )
    _delete_query(
        db,
        ScanSchedule,
        db_rows,
        "scan_schedules",
        ScanSchedule.project_id == project_id,
    )
    _delete_query(
        db,
        ScanPolicy,
        db_rows,
        "scan_policies",
        ScanPolicy.project_id == project_id,
    )
    _delete_query(
        db,
        ProjectRuntimeProfile,
        db_rows,
        "project_runtime_profiles",
        ProjectRuntimeProfile.project_id == project_id,
    )
    _delete_query(
        db,
        ProjectSkill,
        db_rows,
        "project_skills",
        ProjectSkill.project_id == project_id,
    )
    _delete_query(
        db,
        ProjectApiKey,
        db_rows,
        "project_api_keys",
        ProjectApiKey.project_id == project_id,
    )
    _delete_query(
        db,
        ProjectMember,
        db_rows,
        "project_members",
        ProjectMember.project_id == project_id,
    )
    _delete_empty_attack_chains(db, db_rows, affected_attack_chain_ids)


def _delete_src_external_actions(
    db: Session,
    db_rows: dict[str, int],
    periodic_task_ids: list[int],
    periodic_execution_ids: list[int],
    report_ids: list[int],
    finding_ids: list[int],
) -> None:
    criteria = []
    if periodic_task_ids:
        criteria.append(
            SRCExternalAction.periodic_task_id.in_(periodic_task_ids)
        )
    if periodic_execution_ids:
        criteria.append(
            SRCExternalAction.periodic_execution_id.in_(periodic_execution_ids)
        )
    if report_ids:
        criteria.append(SRCExternalAction.report_id.in_(report_ids))
    if finding_ids:
        criteria.append(SRCExternalAction.finding_id.in_(finding_ids))
    if not criteria:
        return
    _delete_query(
        db,
        SRCExternalAction,
        db_rows,
        "src_external_actions",
        or_(*criteria),
    )


def _delete_empty_attack_chains(
    db: Session,
    db_rows: dict[str, int],
    chain_ids: list[int],
) -> None:
    for chain_id in chain_ids:
        has_steps = (
            db.query(AttackChainStep.id)
            .filter(AttackChainStep.chain_id == chain_id)
            .first()
        )
        if not has_steps:
            _delete_query(
                db,
                AttackChain,
                db_rows,
                "attack_chains",
                AttackChain.id == chain_id,
            )
