"""Local deployment capabilities and usage accounting, without commercial licenses."""

import json
from datetime import datetime
from uuid import uuid4

from backend.core.license_errors import raise_license_error
from backend.db.models import AuditLog, LocalUsageEvent, Project, User

EDITION = "local"
FEATURES = ("sast", "sca", "agent_scan", "vuln_test", "sast_verify")


def capabilities(db=None):
    # `active` is a compatibility capability flag for the recovered UI, not a signed license.
    return {
        "edition": EDITION, "activation_required": False, "commercial_license": False,
        "active": True, "is_expired": False, "licensed_to": "Local deployment",
        "features": list(FEATURES), "max_projects": None, "max_users": None,
        "expires_at": None, "days_remaining": None, "applied_licenses": [],
        "current_projects": db.query(Project).count() if db is not None else None,
        "current_users": db.query(User).filter(User.is_active.is_(True)).count() if db is not None else None,
        "quotas": {m: {"enabled": True, "limit": None, "remaining": None, "unlimited": True} for m in FEATURES},
    }


def validate_units(units):
    if not isinstance(units, dict):
        raise_license_error("USAGE_INVALID_UNITS", "Usage units must be an object", status_code=400)
    for module, count in units.items():
        if module not in FEATURES or isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise_license_error("USAGE_INVALID_UNITS", "Unknown module or invalid usage count", status_code=400)
    return units


def preflight(db, units, context=None):
    validate_units(units)
    return {"allowed": True, "edition": EDITION, "activation_required": False,
            "quotas": {m: {"remaining_after": None, "unlimited": True} for m, n in units.items() if n}}


def record_usage(db, units, *, reason="scan_create", task_type=None, task_ids=None,
                 project_id=None, group_id=None, request_id=None, metadata=None, created_by=None):
    result = preflight(db, units, context=metadata)
    if reason not in ("scan_create", "migration", "admin_adjustment"):
        raise_license_error("USAGE_INVALID_REASON", "Unknown usage reason", status_code=400)
    # Shared transaction with the task creation; this function never commits task state.
    request_id = request_id or str(uuid4())
    task_ids = task_ids or {}
    for module, count in units.items():
        for ordinal in range(count):
            existing = db.query(LocalUsageEvent.id).filter_by(
                request_id=request_id, module=module, ordinal=ordinal).first()
            if existing:
                continue
            ids = task_ids.get(module) or []
            db.add(LocalUsageEvent(
                request_id=request_id, module=module, ordinal=ordinal, delta=1,
                task_type=task_type, task_id=ids[ordinal] if ordinal < len(ids) else None,
                project_id=project_id, group_id=group_id, reason=reason,
                created_by=created_by, metadata_json=json.dumps(metadata or {}, sort_keys=True),
            ))
    return result


def require_feature(db, module, context=None):
    if module not in FEATURES:
        raise_license_error("FEATURE_UNAVAILABLE", "Feature is not part of this local edition", status_code=400)
    return True


def no_commercial_limit(db, *, requested_new=1, context=None):
    if isinstance(requested_new, bool) or not isinstance(requested_new, int) or requested_new < 0:
        raise_license_error("INVALID_RESOURCE_COUNT", "Resource count must be a nonnegative integer", status_code=400)
    return True
