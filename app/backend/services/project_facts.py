"""Project-scoped fact DAG service for SRC plan/execute workflows."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.core.redact import redact_text
from backend.db.models import (
    ProjectFact,
    ProjectFactEdge,
    ProjectVulnerability,
)


DEFAULT_LIST_LIMIT = 50
DEFAULT_BLACKBOARD_LIMIT = 20
DEFAULT_TEXT_LIMIT = 800
MAX_LIMIT = 200
MAX_TEXT_LIMIT = 4000
EDGE_LIMIT_MULTIPLIER = 4


def upsert_fact(
    db: Session,
    project_id: int,
    fact_key: str,
    *,
    category: str = "note",
    summary: str | None = None,
    body: str | None = None,
    confidence: str = "tentative",
    pinned: bool = False,
    related_vulnerability_id: int | None = None,
) -> ProjectFact:
    """Create or update a project fact without changing its stable id."""
    key = _normalize_key(fact_key)
    fact = get_fact(db, project_id, key)
    if fact is None:
        fact = ProjectFact(project_id=project_id, fact_key=key)
        db.add(fact)
    _validate_related_vulnerability(
        db,
        project_id,
        related_vulnerability_id,
    )

    fact.category = _clean_token(category, default="note", max_length=32)
    fact.summary = _bounded_text(summary, max_length=500)
    fact.body = _bounded_text(body, max_length=_text_limit())
    fact.confidence = _clean_token(
        confidence,
        default="tentative",
        max_length=32,
    )
    fact.pinned = bool(pinned)
    fact.related_vulnerability_id = related_vulnerability_id
    fact.updated_at = datetime.utcnow()
    db.flush()
    return fact


def get_fact(
    db: Session,
    project_id: int,
    fact_key: str,
) -> ProjectFact | None:
    return (
        db.query(ProjectFact)
        .filter(
            ProjectFact.project_id == project_id,
            ProjectFact.fact_key == _normalize_key(fact_key),
        )
        .first()
    )


def delete_fact(db: Session, project_id: int, fact_key: str) -> bool:
    fact = get_fact(db, project_id, fact_key)
    if fact is None:
        return False
    db.delete(fact)
    db.flush()
    return True


def deprecate_fact(
    db: Session,
    project_id: int,
    fact_key: str,
    *,
    reason: str | None = None,
) -> ProjectFact:
    fact = get_fact(db, project_id, fact_key)
    if fact is None:
        raise ValueError("Fact not found")
    fact.confidence = "deprecated"
    if reason:
        fact.body = _bounded_text(reason, max_length=_text_limit())
    fact.updated_at = datetime.utcnow()
    db.flush()
    return fact


def list_facts(
    db: Session,
    project_id: int,
    *,
    category: str | None = None,
    limit: int | None = None,
) -> list[ProjectFact]:
    query = db.query(ProjectFact).filter(ProjectFact.project_id == project_id)
    if category:
        query = query.filter(ProjectFact.category == category)
    return (
        query.order_by(
            ProjectFact.pinned.desc(),
            ProjectFact.category.asc(),
            ProjectFact.fact_key.asc(),
        )
        .limit(_bounded_limit(limit, DEFAULT_LIST_LIMIT))
        .all()
    )


def search_facts(
    db: Session,
    project_id: int,
    query_text: str,
    *,
    limit: int | None = None,
) -> list[ProjectFact]:
    pattern = f"%{query_text.strip()}%"
    return (
        db.query(ProjectFact)
        .filter(
            ProjectFact.project_id == project_id,
            or_(
                ProjectFact.fact_key.ilike(pattern),
                ProjectFact.category.ilike(pattern),
                ProjectFact.summary.ilike(pattern),
                ProjectFact.body.ilike(pattern),
            ),
        )
        .order_by(
            ProjectFact.pinned.desc(),
            ProjectFact.category.asc(),
            ProjectFact.fact_key.asc(),
        )
        .limit(_bounded_limit(limit, DEFAULT_LIST_LIMIT))
        .all()
    )


def page_facts(db: Session, project_id: int, *, page: int, page_size: int,
               category: str | None = None, search: str | None = None) -> dict[str, Any]:
    """Paginate the same project-scoped knowledge without the legacy list cap."""
    query = db.query(ProjectFact).filter(ProjectFact.project_id == project_id)
    if category:
        query = query.filter(ProjectFact.category == category)
    if search:
        pattern = f"%{search.strip()}%"
        query = query.filter(or_(ProjectFact.fact_key.ilike(pattern),
                                ProjectFact.category.ilike(pattern),
                                ProjectFact.summary.ilike(pattern),
                                ProjectFact.body.ilike(pattern)))
    total = query.count()
    facts = query.order_by(ProjectFact.pinned.desc(), ProjectFact.category.asc(),
                           ProjectFact.fact_key.asc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [fact_to_dict(fact) for fact in facts], "total": total,
            "page": page, "page_size": page_size}


def add_edge(
    db: Session,
    project_id: int,
    source_fact_key: str,
    target_fact_key: str,
    *,
    edge_type: str = "leads_to",
    confidence: str = "confirmed",
) -> ProjectFactEdge:
    source_key = _normalize_key(source_fact_key)
    target_key = _normalize_key(target_fact_key)
    if not get_fact(db, project_id, source_key) or not get_fact(
        db,
        project_id,
        target_key,
    ):
        raise ValueError("Fact edges must reference facts in the same project")

    clean_type = _clean_token(edge_type, default="leads_to", max_length=32)
    edge = (
        db.query(ProjectFactEdge)
        .filter(
            ProjectFactEdge.project_id == project_id,
            ProjectFactEdge.source_fact_key == source_key,
            ProjectFactEdge.target_fact_key == target_key,
            ProjectFactEdge.edge_type == clean_type,
        )
        .first()
    )
    if edge is None:
        edge = ProjectFactEdge(
            project_id=project_id,
            source_fact_key=source_key,
            target_fact_key=target_key,
            edge_type=clean_type,
        )
        db.add(edge)
    edge.confidence = _clean_token(
        confidence,
        default="confirmed",
        max_length=32,
    )
    edge.updated_at = datetime.utcnow()
    db.flush()
    return edge


def delete_edge(
    db: Session,
    project_id: int,
    source_fact_key: str,
    target_fact_key: str,
    *,
    edge_type: str = "leads_to",
) -> bool:
    edge = (
        db.query(ProjectFactEdge)
        .filter(
            ProjectFactEdge.project_id == project_id,
            ProjectFactEdge.source_fact_key == _normalize_key(
                source_fact_key,
            ),
            ProjectFactEdge.target_fact_key == _normalize_key(
                target_fact_key,
            ),
            ProjectFactEdge.edge_type
            == _clean_token(edge_type, default="leads_to", max_length=32),
        )
        .first()
    )
    if edge is None:
        return False
    db.delete(edge)
    db.flush()
    return True


def get_graph(
    db: Session,
    project_id: int,
    *,
    limit: int | None = None,
) -> dict[str, list[dict[str, Any]]]:
    fact_limit = _bounded_limit(limit, DEFAULT_LIST_LIMIT)
    facts = (
        db.query(ProjectFact)
        .filter(ProjectFact.project_id == project_id)
        .order_by(ProjectFact.fact_key.asc())
        .limit(fact_limit)
        .all()
    )
    visible_keys = {fact.fact_key for fact in facts}
    if visible_keys:
        edges = (
            db.query(ProjectFactEdge)
            .filter(
                ProjectFactEdge.project_id == project_id,
                ProjectFactEdge.source_fact_key.in_(visible_keys),
                ProjectFactEdge.target_fact_key.in_(visible_keys),
            )
            .order_by(
                ProjectFactEdge.source_fact_key.asc(),
                ProjectFactEdge.target_fact_key.asc(),
                ProjectFactEdge.edge_type.asc(),
            )
            .limit(fact_limit * EDGE_LIMIT_MULTIPLIER)
            .all()
        )
    else:
        edges = []
    return {
        "nodes": [_fact_to_node(fact) for fact in facts],
        "edges": [_edge_to_dict(edge) for edge in edges],
    }


def build_blackboard(
    db: Session,
    project_id: int,
    *,
    limit: int | None = None,
) -> dict[str, Any]:
    facts = list_facts(
        db,
        project_id,
        limit=_bounded_limit(limit, DEFAULT_BLACKBOARD_LIMIT),
    )
    return {
        "project_id": project_id,
        "facts": [_fact_to_blackboard_item(fact) for fact in facts],
    }


def seed_strategy(
    db: Session,
    project_id: int,
    *,
    asset_key: str,
    vulnerability_key: str,
    objective: str,
) -> dict[str, Any]:
    objective_key = f"objective:{_slugify(objective)}"
    created = [
        _ensure_fact(
            db,
            project_id,
            asset_key,
            category="asset",
            confidence="confirmed",
        ),
        _ensure_fact(
            db,
            project_id,
            objective_key,
            category="objective",
            summary=objective,
            confidence="tentative",
            pinned=True,
        ),
        _ensure_fact(
            db,
            project_id,
            vulnerability_key,
            category="vulnerability",
            confidence="tentative",
        ),
    ]
    add_edge(
        db,
        project_id,
        asset_key,
        vulnerability_key,
        edge_type="attack_surface",
    )
    add_edge(
        db,
        project_id,
        vulnerability_key,
        objective_key,
        edge_type="supports_objective",
    )
    return {
        "created_fact_keys": sorted(fact.fact_key for fact in created),
        "objective_key": objective_key,
    }


def fact_to_dict(fact: ProjectFact) -> dict[str, Any]:
    return {
        "id": fact.id,
        "project_id": fact.project_id,
        "fact_key": fact.fact_key,
        "category": fact.category,
        "summary": fact.summary,
        "body": fact.body,
        "confidence": fact.confidence,
        "pinned": fact.pinned,
        "related_vulnerability_id": fact.related_vulnerability_id,
        "created_at": fact.created_at.isoformat() if fact.created_at else None,
        "updated_at": fact.updated_at.isoformat() if fact.updated_at else None,
    }


def _fact_to_node(fact: ProjectFact) -> dict[str, Any]:
    return {
        "key": fact.fact_key,
        "category": fact.category,
        "summary": redact_text(fact.summary or ""),
        "confidence": fact.confidence,
        "pinned": fact.pinned,
    }


def _edge_to_dict(edge: ProjectFactEdge) -> dict[str, Any]:
    return {
        "source": edge.source_fact_key,
        "target": edge.target_fact_key,
        "type": edge.edge_type,
        "confidence": edge.confidence,
    }


def _fact_to_blackboard_item(fact: ProjectFact) -> dict[str, Any]:
    return {
        "key": fact.fact_key,
        "category": fact.category,
        "summary": redact_text(fact.summary or ""),
        "body": redact_text(fact.body or ""),
        "confidence": fact.confidence,
        "pinned": fact.pinned,
    }


def _bounded_limit(value: int | None, default: int) -> int:
    max_limit = _configured_limit(
        "project_fact_max_limit",
        MAX_LIMIT,
        MAX_LIMIT,
    )
    requested = default if value is None else _safe_int(value, default)
    return max(1, min(requested, max_limit))


def _text_limit() -> int:
    return _configured_limit(
        "project_fact_text_limit",
        DEFAULT_TEXT_LIMIT,
        MAX_TEXT_LIMIT,
    )


def _configured_limit(key: str, default: int, max_cap: int) -> int:
    configured = _safe_int(get_setting(key, str(default)), default)
    return max(1, min(configured, max_cap))


def _bounded_text(value: str | None, *, max_length: int) -> str | None:
    if value is None:
        return None
    text = redact_text(str(value).replace("\x00", "")).strip()
    return text[:max_length]


def _normalize_key(value: str) -> str:
    key = str(value or "").replace("\x00", "").strip()
    if not key:
        raise ValueError("fact_key is required")
    if "/" in key:
        raise ValueError("fact_key must not contain '/'")
    if len(key) > 255:
        raise ValueError("fact_key is too long")
    return key


def _clean_token(value: str, *, default: str, max_length: int) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.:-]+", "_", str(value or "").strip())
    return (cleaned or default)[:max_length]


def _safe_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return slug[:120] or "objective"


def _ensure_fact(
    db: Session,
    project_id: int,
    fact_key: str,
    *,
    category: str,
    summary: str | None = None,
    confidence: str,
    pinned: bool = False,
) -> ProjectFact:
    existing = get_fact(db, project_id, fact_key)
    if existing is not None:
        return existing
    return upsert_fact(
        db,
        project_id,
        fact_key,
        category=category,
        summary=summary,
        confidence=confidence,
        pinned=pinned,
    )


def _validate_related_vulnerability(
    db: Session,
    project_id: int,
    related_vulnerability_id: int | None,
) -> None:
    if related_vulnerability_id is None:
        return
    exists = (
        db.query(ProjectVulnerability.id)
        .filter(
            ProjectVulnerability.project_id == project_id,
            ProjectVulnerability.id == related_vulnerability_id,
        )
        .first()
    )
    if not exists:
        raise ValueError("related_vulnerability_id must belong to project")
