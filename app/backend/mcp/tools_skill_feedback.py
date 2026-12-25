"""MCP tools for controlled Skill false-positive feedback proposals."""

import logging
from datetime import datetime
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from backend.core.database import SessionLocal
from backend.db.models import SkillPatchProposal, User
from backend.mcp.auth import get_mcp_user_id
from backend.mcp.server import mcp
from backend.services.skill_content import read_skill_content_for_proposal
from backend.services.skill_feedback import (
    assert_proposal_read_access,
    build_feedback_context,
    create_skill_patch_proposal,
    validate_single_feedback_source,
    visible_skill_patch_proposals,
)

logger = logging.getLogger(__name__)


def _error_response(
    message: Any,
    code: str = "error",
    status_code: int | None = None,
) -> dict:
    response = {"error": True, "code": code, "message": message}
    if status_code is not None:
        response["status_code"] = status_code
    return response


def _http_error_code(exc: HTTPException) -> str:
    return {
        400: "invalid_input",
        403: "forbidden",
        404: "not_found",
        409: "conflict",
        502: "ai_unavailable",
    }.get(exc.status_code, "error")


def _unexpected_error_response(tool_name: str, exc: Exception) -> dict:
    logger.exception("mcp.%s unexpected error: %s", tool_name, exc)
    return _error_response(
        "Unexpected Skill feedback MCP error",
        code="internal_error",
        status_code=500,
    )


def _mcp_user(db: Session) -> User | dict:
    user_id = get_mcp_user_id()
    if not user_id:
        return _error_response(
            "LIANSEC_MCP_USER_ID is not configured",
            code="mcp_user_not_configured",
        )

    user = db.query(User).filter_by(id=user_id, is_active=True).first()
    if not user:
        return _error_response(
            f"MCP user {user_id} was not found",
            code="mcp_user_not_found",
        )
    return user


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _serialize_proposal(proposal: SkillPatchProposal) -> dict[str, Any]:
    skill = getattr(proposal, "skill", None)
    created_by = getattr(proposal, "created_by_user", None)
    applied_by = getattr(proposal, "applied_by_user", None)
    return {
        "id": proposal.id,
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


@mcp.tool()
def skill_feedback_context(
    source_type: str,
    source_id: int,
    target_skill_id: int | None = None,
    false_positive_reason: str | None = None,
) -> dict:
    """Build redacted feedback context for a finding or project vulnerability."""
    db = SessionLocal()
    try:
        user = _mcp_user(db)
        if isinstance(user, dict):
            return user

        context = build_feedback_context(
            db,
            source_type,
            source_id,
            user,
            target_skill_id=target_skill_id,
            false_positive_reason=false_positive_reason,
        )
        return {"context": context}
    except HTTPException as exc:
        return _error_response(exc.detail, _http_error_code(exc), exc.status_code)
    except Exception as exc:
        return _unexpected_error_response("skill_feedback_context", exc)
    finally:
        db.close()


@mcp.tool()
def read_skill_content(skill_id: int) -> dict:
    """Read Skill content for proposal review without allowing writes."""
    db = SessionLocal()
    try:
        user = _mcp_user(db)
        if isinstance(user, dict):
            return user

        snapshot = read_skill_content_for_proposal(db, user, skill_id)
        return {
            "skill_id": snapshot.skill.id,
            "skill_name": snapshot.skill.skill_name,
            "skill_display_name": snapshot.skill.display_name,
            "content": snapshot.content,
            "content_hash": snapshot.content_hash,
            "proposal_only": snapshot.proposal_only,
        }
    except HTTPException as exc:
        return _error_response(exc.detail, _http_error_code(exc), exc.status_code)
    except Exception as exc:
        return _unexpected_error_response("read_skill_content", exc)
    finally:
        db.close()


@mcp.tool()
def propose_skill_patch(
    false_positive_reason: str,
    source_type: str | None = None,
    source_id: int | None = None,
    finding_id: int | None = None,
    project_vulnerability_id: int | None = None,
    agent_scan_finding_id: int | None = None,
    skill_id: int | None = None,
    target_skill_id: int | None = None,
    proposal_scope: str | None = None,
) -> dict:
    """Create a Skill patch proposal record from false-positive feedback."""
    db = SessionLocal()
    try:
        user = _mcp_user(db)
        if isinstance(user, dict):
            return user

        resolved_skill_id = skill_id if skill_id is not None else target_skill_id
        if (
            skill_id is not None
            and target_skill_id is not None
            and skill_id != target_skill_id
        ):
            return _error_response(
                "skill_id and target_skill_id must match when both provided",
                code="invalid_input",
                status_code=400,
            )
        validate_single_feedback_source(
            source_type=source_type,
            source_id=source_id,
            finding_id=finding_id,
            project_vulnerability_id=project_vulnerability_id,
            agent_scan_finding_id=agent_scan_finding_id,
        )

        proposal = create_skill_patch_proposal(
            db,
            user,
            source_type=source_type,
            source_id=source_id,
            finding_id=finding_id,
            project_vulnerability_id=project_vulnerability_id,
            agent_scan_finding_id=agent_scan_finding_id,
            target_skill_id=resolved_skill_id,
            skill_id=resolved_skill_id,
            proposal_scope=proposal_scope,
            false_positive_reason=false_positive_reason,
        )
        return _serialize_proposal(proposal)
    except HTTPException as exc:
        return _error_response(exc.detail, _http_error_code(exc), exc.status_code)
    except Exception as exc:
        return _unexpected_error_response("propose_skill_patch", exc)
    finally:
        db.close()


@mcp.tool()
def list_skill_patch_proposals(
    status: str | None = None,
    skill_id: int | None = None,
    limit: int = 50,
) -> dict:
    """List visible Skill patch proposals."""
    db = SessionLocal()
    try:
        user = _mcp_user(db)
        if isinstance(user, dict):
            return user

        query = visible_skill_patch_proposals(db, user)
        if status:
            query = query.filter(SkillPatchProposal.status == status)
        if skill_id is not None:
            query = query.filter(SkillPatchProposal.skill_id == skill_id)

        bounded_limit = min(max(limit, 1), 200)
        proposals = (
            query.order_by(SkillPatchProposal.created_at.desc())
            .limit(bounded_limit)
            .all()
        )
        return {
            "proposals": [_serialize_proposal(proposal) for proposal in proposals],
            "total": len(proposals),
        }
    except HTTPException as exc:
        return _error_response(exc.detail, _http_error_code(exc), exc.status_code)
    except Exception as exc:
        return _unexpected_error_response("list_skill_patch_proposals", exc)
    finally:
        db.close()


@mcp.tool()
def get_skill_patch_proposal(proposal_id: int) -> dict:
    """Get one Skill patch proposal if visible to the MCP user."""
    db = SessionLocal()
    try:
        user = _mcp_user(db)
        if isinstance(user, dict):
            return user

        proposal = db.query(SkillPatchProposal).filter_by(id=proposal_id).first()
        if not proposal:
            return _error_response(
                "Proposal not found",
                code="not_found",
                status_code=404,
            )
        assert_proposal_read_access(db, user, proposal)
        return _serialize_proposal(proposal)
    except HTTPException as exc:
        return _error_response(exc.detail, _http_error_code(exc), exc.status_code)
    except Exception as exc:
        return _unexpected_error_response("get_skill_patch_proposal", exc)
    finally:
        db.close()
