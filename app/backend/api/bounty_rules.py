"""Rule library API for SRC bounty scoring policies."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.core.audit import audit_logger
from backend.core.auth import get_current_user
from backend.core.database import get_db
from backend.db.models import (
    BountyScoringRuleSet,
    BountyScoringRuleVersion,
    SRCPeriodicTask,
    User,
)
from backend.services.bounty_rules import (
    BountyRuleValidationError,
    normalize_structured_rules,
    parse_rule_policy,
)

router = APIRouter(prefix="/api/bounty-rules", tags=["bounty-rules"])


class RuleParseRequest(BaseModel):
    source_text: str


class RuleSetCreate(BaseModel):
    name: str
    description: str | None = None


class RuleVersionCreate(BaseModel):
    source_text: str
    structured_rules: dict[str, Any]
    parsed_draft: dict[str, Any] | None = None
    publish: bool = False


def _require_admin(user: User) -> None:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin only")


def _require_non_empty(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise HTTPException(
            status_code=400,
            detail=f"{field_name} is required",
        )
    return cleaned


@router.post("/parse")
def parse_rule(
    req: RuleParseRequest,
    user: User = Depends(get_current_user),
):
    _ = user
    source_text = _require_non_empty(req.source_text, "source_text")
    try:
        return {"structured_rules": parse_rule_policy(source_text)}
    except BountyRuleValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("")
def create_rule_set(
    req: RuleSetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_admin(user)
    name = _require_non_empty(req.name, "name")
    rule_set = BountyScoringRuleSet(
        name=name,
        description=req.description,
        status="draft",
        created_by=user.id,
    )
    db.add(rule_set)
    db.commit()
    db.refresh(rule_set)

    audit_logger.log(
        action="bounty_rule_set.create",
        user=user,
        resource_type="bounty_rule_set",
        resource_id=str(rule_set.id),
        details={"name": rule_set.name},
    )
    return _rule_set_to_dict(rule_set, current_version=None)


@router.get("")
def list_rule_sets(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _ = user
    rule_sets = (
        db.query(BountyScoringRuleSet)
        .order_by(BountyScoringRuleSet.id.asc())
        .all()
    )
    current_versions = _load_versions_by_id(
        db,
        [
            rule_set.current_version_id
            for rule_set in rule_sets
            if rule_set.current_version_id
        ],
    )
    return {
        "items": [
            _rule_set_to_dict(
                rule_set,
                current_version=current_versions.get(
                    rule_set.current_version_id
                ),
            )
            for rule_set in rule_sets
        ],
    }


@router.get("/{rule_set_id}")
def get_rule_set(
    rule_set_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _ = user
    rule_set = _get_rule_set_or_404(db, rule_set_id)
    versions = (
        db.query(BountyScoringRuleVersion)
        .filter(BountyScoringRuleVersion.rule_set_id == rule_set_id)
        .order_by(BountyScoringRuleVersion.version_number.desc())
        .all()
    )
    current_version = next(
        (
            version
            for version in versions
            if version.id == rule_set.current_version_id
        ),
        None,
    )
    data = _rule_set_to_dict(rule_set, current_version=current_version)
    data["versions"] = [_version_to_dict(version) for version in versions]
    return data


@router.post("/{rule_set_id}/versions")
def create_rule_version(
    rule_set_id: int,
    req: RuleVersionCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_admin(user)
    rule_set = _get_rule_set_or_404(db, rule_set_id)
    source_text = _require_non_empty(req.source_text, "source_text")

    try:
        structured_rules = normalize_structured_rules(req.structured_rules)
    except BountyRuleValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    version_number = _next_version_number(db, rule_set_id)
    dedup = structured_rules.get("dedup") or {}
    published_at = datetime.utcnow() if req.publish else None
    version = BountyScoringRuleVersion(
        rule_set_id=rule_set_id,
        version_number=version_number,
        source_text=source_text,
        parsed_draft_json=(
            _json_dumps(req.parsed_draft) if req.parsed_draft else None
        ),
        structured_rules_json=_json_dumps(structured_rules),
        default_dedup_candidate_limit=dedup.get("candidate_limit", 10),
        default_dedup_ai_enabled=dedup.get("ai_enabled", True),
        default_similarity_thresholds=dedup.get("similarity_thresholds"),
        status="active" if req.publish else "draft",
        created_by=user.id,
        published_by=user.id if req.publish else None,
        published_at=published_at,
    )
    db.add(version)
    db.flush()

    tasks_bumped = 0
    if req.publish:
        rule_set.status = "active"
        rule_set.current_version_id = version.id
        # 发布即默认：绑定该集任意历史版本的任务自动升到新 current，
        # 免去逐任务手改。绑其它规则集的任务与单条 finding 显式 pin 不受影响
        # （评估版本解析: finding pin → 任务绑定 → 报告快照）。
        old_version_ids = [
            row[0]
            for row in (
                db.query(BountyScoringRuleVersion.id)
                .filter(
                    BountyScoringRuleVersion.rule_set_id == rule_set_id,
                    BountyScoringRuleVersion.id != version.id,
                )
                .all()
            )
        ]
        if old_version_ids:
            tasks_bumped = (
                db.query(SRCPeriodicTask)
                .filter(
                    SRCPeriodicTask.bounty_rule_version_id.in_(old_version_ids)
                )
                .update(
                    {"bounty_rule_version_id": version.id},
                    synchronize_session=False,
                )
            )
    db.commit()
    db.refresh(version)
    db.refresh(rule_set)

    audit_logger.log(
        action="bounty_rule_version.create",
        user=user,
        resource_type="bounty_rule_set",
        resource_id=str(rule_set_id),
        details={
            "version_id": version.id,
            "version_number": version.version_number,
        },
    )
    if req.publish:
        audit_logger.log(
            action="bounty_rule_version.publish",
            user=user,
            resource_type="bounty_rule_set",
            resource_id=str(rule_set_id),
            details={
                "version_id": version.id,
                "version_number": version.version_number,
                "tasks_bumped": tasks_bumped,
            },
        )
    return _version_to_dict(version)


def _get_rule_set_or_404(
    db: Session,
    rule_set_id: int,
) -> BountyScoringRuleSet:
    rule_set = (
        db.query(BountyScoringRuleSet)
        .filter(BountyScoringRuleSet.id == rule_set_id)
        .first()
    )
    if not rule_set:
        raise HTTPException(status_code=404, detail="Rule set not found")
    return rule_set


def _next_version_number(db: Session, rule_set_id: int) -> int:
    current_max = (
        db.query(func.max(BountyScoringRuleVersion.version_number))
        .filter(BountyScoringRuleVersion.rule_set_id == rule_set_id)
        .scalar()
    )
    return int(current_max or 0) + 1


def _load_versions_by_id(
    db: Session,
    version_ids: list[int],
) -> dict[int, BountyScoringRuleVersion]:
    if not version_ids:
        return {}
    versions = (
        db.query(BountyScoringRuleVersion)
        .filter(BountyScoringRuleVersion.id.in_(version_ids))
        .all()
    )
    return {version.id: version for version in versions}


def _rule_set_to_dict(
    rule_set: BountyScoringRuleSet,
    *,
    current_version: BountyScoringRuleVersion | None,
) -> dict[str, Any]:
    return {
        "id": rule_set.id,
        "name": rule_set.name,
        "description": rule_set.description,
        "status": rule_set.status,
        "current_version_id": rule_set.current_version_id,
        "current_version": (
            _version_to_dict(current_version) if current_version else None
        ),
        "created_by": rule_set.created_by,
        "created_at": _isoformat(rule_set.created_at),
        "updated_at": _isoformat(rule_set.updated_at),
    }


def _version_to_dict(version: BountyScoringRuleVersion) -> dict[str, Any]:
    structured_rules = _json_loads(version.structured_rules_json)
    return {
        "id": version.id,
        "rule_set_id": version.rule_set_id,
        "version_number": version.version_number,
        "source_text": version.source_text,
        "structured_rules": structured_rules,
        "default_dedup_candidate_limit": version.default_dedup_candidate_limit,
        "default_dedup_ai_enabled": version.default_dedup_ai_enabled,
        "default_similarity_thresholds": version.default_similarity_thresholds,
        "status": version.status,
        "created_by": version.created_by,
        "published_by": version.published_by,
        "created_at": _isoformat(version.created_at),
        "published_at": _isoformat(version.published_at),
    }


def _json_dumps(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False)


def _json_loads(value: str | None) -> dict[str, Any]:
    if not value:
        return {}
    return json.loads(value)


def _isoformat(value: datetime | None) -> str | None:
    return value.isoformat() if value else None
