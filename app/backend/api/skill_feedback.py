"""Controlled Skill false-positive feedback API endpoints."""

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, StrictBool
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.database import get_db
from backend.db.models import SkillPatchProposal, User
from backend.services.skill_feedback import (
    apply_skill_patch_proposal,
    assert_proposal_read_access,
    assert_proposal_apply_access,
    assert_proposal_write_access,
    create_skill_patch_proposal,
    regenerate_skill_patch_proposal,
    resolve_proposal_scope,
    rollback_skill_patch_proposal,
    visible_skill_patch_proposals,
)
from backend.services.skill_permissions import require_skills_write_access

router = APIRouter(prefix="/api/skill-feedback", tags=["skill-feedback"])


class SkillPatchProposalCreateRequest(BaseModel):
    source_type: str | None = None
    source_id: int | None = None
    finding_id: int | None = None
    project_vulnerability_id: int | None = None
    agent_scan_finding_id: int | None = None
    skill_id: int | None = None
    target_skill_id: int | None = None
    proposal_scope: Literal["target", "global_skill"] | None = None
    false_positive_reason: str = Field(..., min_length=1)

    def resolved_skill_id(self) -> int | None:
        if (
            self.skill_id is not None
            and self.target_skill_id is not None
            and self.skill_id != self.target_skill_id
        ):
            raise HTTPException(
                status_code=400,
                detail=(
                    "skill_id and target_skill_id must match when both "
                    "provided"
                ),
            )
        return (
            self.skill_id
            if self.skill_id is not None
            else self.target_skill_id
        )

    def validate_single_source_selector(self) -> None:
        has_source_type = bool((self.source_type or "").strip())
        has_source_id = self.source_id is not None
        if has_source_type != has_source_id:
            raise HTTPException(
                status_code=400,
                detail="source_type and source_id must be provided together",
            )

        selectors = [
            has_source_type and has_source_id,
            self.finding_id is not None,
            self.project_vulnerability_id is not None,
            self.agent_scan_finding_id is not None,
        ]
        if sum(1 for selected in selectors if selected) != 1:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Provide exactly one feedback source: "
                    "source_type/source_id, finding_id, or "
                    "project_vulnerability_id, or agent_scan_finding_id"
                ),
            )


class SkillPatchProposalApplyRequest(BaseModel):
    expected_base_content_hash: str | None = Field(None, min_length=1)
    confirm_base_content_hash: str | None = Field(None, min_length=1)
    confirm_global_impact: StrictBool = False
    # Accepted for the planned contract. Current service apply behavior remains
    # unchanged; these flags are intentionally deferred until service support.
    run_quality_gate: bool | None = None
    trigger_rescan: bool | None = None
    trigger_retest: bool | None = None

    def confirmed_hash(self) -> str:
        if (
            self.expected_base_content_hash
            and self.confirm_base_content_hash
            and (
                self.expected_base_content_hash
                != self.confirm_base_content_hash
            )
        ):
            raise HTTPException(
                status_code=400,
                detail=(
                    "expected_base_content_hash and "
                    "confirm_base_content_hash must match when both provided"
                ),
            )
        value = (
            self.expected_base_content_hash
            or self.confirm_base_content_hash
        )
        if not value:
            raise HTTPException(
                status_code=400,
                detail=(
                    "expected_base_content_hash or "
                    "confirm_base_content_hash is required"
                ),
            )
        return value


class SkillPatchProposalRegenerateRequest(BaseModel):
    reviewer_comment: str | None = None
    proposal_mode: str | None = None
    false_positive_reason: str | None = None


def _proposal_or_404(db: Session, proposal_id: int) -> SkillPatchProposal:
    proposal = db.query(SkillPatchProposal).filter_by(id=proposal_id).first()
    if not proposal:
        raise HTTPException(status_code=404, detail="Proposal not found")
    return proposal


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _proposal_capabilities(db: Session, user: User, proposal: SkillPatchProposal) -> dict[str, bool]:
    scope = getattr(proposal, "proposal_scope", None) or "global_skill"
    def allowed(check):
        try:
            if scope == "global_skill":
                require_skills_write_access(db, user)
            check(db, user, proposal)
            return True
        except HTTPException:
            return False
    write = allowed(assert_proposal_write_access)
    apply = allowed(assert_proposal_apply_access)
    return {"apply": apply and proposal.status == "proposed",
            "reject": write and proposal.status == "proposed",
            "regenerate": write and proposal.status == "proposed",
            "rollback": apply and proposal.status == "applied" and scope == "global_skill"}


def _serialize_proposal(proposal: SkillPatchProposal, db: Session, user: User) -> dict[str, Any]:
    skill = getattr(proposal, "skill", None)
    created_by = getattr(proposal, "created_by_user", None)
    applied_by = getattr(proposal, "applied_by_user", None)
    return {
        "id": proposal.id,
        "capabilities": _proposal_capabilities(db, user, proposal),
        "skill_id": proposal.skill_id,
        "skill_name": getattr(skill, "skill_name", None),
        "skill_display_name": getattr(skill, "display_name", None),
        "source_skill_used": proposal.source_skill_used,
        "project_id": proposal.project_id,
        "branch": proposal.branch,
        "scan_task_id": proposal.scan_task_id,
        "finding_id": proposal.finding_id,
        "project_vulnerability_id": proposal.project_vulnerability_id,
        "agent_scan_finding_id": proposal.agent_scan_finding_id,
        "agent_scan_task_id": proposal.agent_scan_task_id,
        "proposal_scope": (
            getattr(proposal, "proposal_scope", None) or "global_skill"
        ),
        "agent_scan_fp_memory_id": proposal.agent_scan_fp_memory_id,
        "fingerprint": proposal.fingerprint,
        "status": proposal.status,
        "fp_reason": proposal.fp_reason,
        "evidence_json": proposal.evidence_json or {},
        "base_skill_version": proposal.base_skill_version,
        "base_content_hash": proposal.base_content_hash,
        "proposal_json": proposal.proposal_json or {},
        "diff_text": proposal.diff_text,
        "risk_summary": proposal.risk_summary,
        "quality_gate_result": proposal.quality_gate_result or {},
        "applied_content_hash": proposal.applied_content_hash,
        "created_by_user_id": proposal.created_by_user_id,
        "created_by_username": getattr(created_by, "username", None),
        "applied_by_user_id": proposal.applied_by_user_id,
        "applied_by_username": getattr(applied_by, "username", None),
        "created_at": _dt(proposal.created_at),
        "updated_at": _dt(proposal.updated_at),
        "applied_at": _dt(proposal.applied_at),
    }


@router.post("/proposals")
def create_proposal(
    request: SkillPatchProposalCreateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create a reviewed Skill patch proposal from false-positive feedback."""
    request.validate_single_source_selector()
    proposal_scope = resolve_proposal_scope(
        request.proposal_scope,
        source_type=request.source_type,
        agent_scan_finding_id=request.agent_scan_finding_id,
    )
    if proposal_scope == "global_skill":
        require_skills_write_access(db, user)
    resolved_skill_id = request.resolved_skill_id()
    proposal = create_skill_patch_proposal(
        db,
        user,
        source_type=request.source_type,
        source_id=request.source_id,
        finding_id=request.finding_id,
        project_vulnerability_id=request.project_vulnerability_id,
        agent_scan_finding_id=request.agent_scan_finding_id,
        target_skill_id=resolved_skill_id,
        skill_id=resolved_skill_id,
        proposal_scope=request.proposal_scope,
        false_positive_reason=request.false_positive_reason,
    )
    return _serialize_proposal(proposal, db, user)


@router.get("/proposals")
def list_proposals(
    status: str | None = Query(None),
    skill_id: int | None = Query(None),
    finding_id: int | None = Query(None),
    project_vulnerability_id: int | None = Query(None),
    agent_scan_finding_id: int | None = Query(None),
    agent_scan_task_id: int | None = Query(None),
    limit: int = Query(50, ge=1),
    page: int | None = Query(None, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    query = visible_skill_patch_proposals(db, user)
    if status:
        query = query.filter(SkillPatchProposal.status == status)
    if skill_id is not None:
        query = query.filter(SkillPatchProposal.skill_id == skill_id)
    if finding_id is not None:
        query = query.filter(SkillPatchProposal.finding_id == finding_id)
    if project_vulnerability_id is not None:
        query = query.filter(
            SkillPatchProposal.project_vulnerability_id
            == project_vulnerability_id
        )
    if agent_scan_finding_id is not None:
        query = query.filter(
            SkillPatchProposal.agent_scan_finding_id
            == agent_scan_finding_id
        )
    if agent_scan_task_id is not None:
        query = query.filter(SkillPatchProposal.agent_scan_task_id == agent_scan_task_id)
    bounded_limit = min(limit, 200)
    ordered = query.order_by(SkillPatchProposal.created_at.desc(), SkillPatchProposal.id.desc())
    if page is not None:
        total = query.count()
        proposals = ordered.offset((page-1)*page_size).limit(page_size).all()
        return {"total": total, "page": page, "page_size": page_size,
                "items": [_serialize_proposal(proposal, db, user) for proposal in proposals]}
    return [_serialize_proposal(proposal, db, user) for proposal in ordered.limit(bounded_limit).all()]


@router.get("/proposals/{proposal_id}")
def get_proposal(
    proposal_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    proposal = _proposal_or_404(db, proposal_id)
    assert_proposal_read_access(db, user, proposal)
    return _serialize_proposal(proposal, db, user)


@router.post("/proposals/{proposal_id}/apply")
def apply_proposal(
    proposal_id: int,
    request: SkillPatchProposalApplyRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    proposal = _proposal_or_404(db, proposal_id)
    proposal_scope = getattr(proposal, "proposal_scope", None)
    if proposal_scope not in {"target", "global_skill"}:
        proposal_scope = "global_skill"
    is_agent_scan = isinstance(
        getattr(proposal, "agent_scan_finding_id", None),
        int,
    )
    if proposal_scope == "global_skill" and is_agent_scan:
        if request.confirm_global_impact is not True:
            raise HTTPException(
                status_code=400,
                detail=(
                    "confirm_global_impact=true is required for global "
                    "Agent Scan apply"
                ),
            )
        require_skills_write_access(db, user)
    proposal = apply_skill_patch_proposal(
        db,
        user,
        proposal_id,
        expected_base_content_hash=request.confirmed_hash(),
        **(
            {"confirm_global_impact": request.confirm_global_impact}
            if proposal_scope == "global_skill" and is_agent_scan
            else {}
        ),
    )
    return _serialize_proposal(proposal, db, user)


@router.post("/proposals/{proposal_id}/reject")
def reject_proposal(
    proposal_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    proposal = _proposal_or_404(db, proposal_id)
    if (getattr(proposal, "proposal_scope", None) or "global_skill") == "global_skill":
        require_skills_write_access(db, user)
    assert_proposal_write_access(db, user, proposal)
    if proposal.status != "proposed":
        raise HTTPException(status_code=409, detail="Proposal is not proposed")
    proposal.status = "rejected"
    db.commit()
    db.refresh(proposal)
    return _serialize_proposal(proposal, db, user)


@router.post("/proposals/{proposal_id}/regenerate")
def regenerate_proposal(
    proposal_id: int,
    request: SkillPatchProposalRegenerateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    prior = _proposal_or_404(db, proposal_id)
    if (getattr(prior, "proposal_scope", None) or "global_skill") == "global_skill":
        require_skills_write_access(db, user)
    proposal = regenerate_skill_patch_proposal(
        db,
        user,
        proposal_id,
        reviewer_comment=request.reviewer_comment,
        proposal_mode=request.proposal_mode,
        false_positive_reason=request.false_positive_reason,
    )
    return _serialize_proposal(proposal, db, user)


@router.post("/proposals/{proposal_id}/rollback")
def rollback_proposal(
    proposal_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    proposal = rollback_skill_patch_proposal(db, user, proposal_id)
    return _serialize_proposal(proposal, db, user)
