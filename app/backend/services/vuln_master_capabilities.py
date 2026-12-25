"""VulnMaster Settings/license/module-role capability resolution."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.core.license import get_licensed_features_cached
from backend.core.module_permissions import (
    get_user_module_role,
    has_module_access,
    user_has_module_groups,
)
from backend.db.models import User

FEATURE_TO_LICENSE = {
    "base": "vuln_master",
    "c2": "vuln_master_c2",
    "webshell": "vuln_master_webshell",
    "payload": "vuln_master_payload",
    "docker_socket": "vuln_master_docker_socket",
}

FEATURE_TO_SETTING = {
    "base": "vuln_master_enabled",
    "c2": "vuln_master_c2_enabled",
    "webshell": "vuln_master_webshell_enabled",
    "payload": "vuln_master_payload_enabled",
    "docker_socket": "vuln_master_docker_socket_enabled",
}

ROLE_RANK = {
    "module_viewer": 0,
    "module_user": 1,
    "module_admin": 2,
}

RUNTIME_UNAVAILABLE_FEATURES = {"docker_socket"}


def _setting_enabled(key: str, default: str = "false") -> bool:
    return str(get_setting(key, default) or default).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _licensed(feature: str) -> bool:
    features = get_licensed_features_cached()
    return True if features is None else feature in features


def _module_role(db: Session, user: User) -> str | None:
    if getattr(user, "role", None) == "admin":
        return "module_admin"
    if not user_has_module_groups(db, user):
        return "module_user"
    return get_user_module_role(db, user, "vuln_master")


def _role_allows(
    db: Session,
    user: User,
    capability: str,
) -> tuple[bool, str | None]:
    if capability == "docker_socket":
        return (
            getattr(user, "role", None) == "admin",
            "requires_platform_admin",
        )
    if capability in {"c2", "webshell", "payload"}:
        role = _module_role(db, user)
        return (
            ROLE_RANK.get(role or "", -1) >= ROLE_RANK["module_admin"],
            "requires_module_admin",
        )
    if capability == "base":
        return (
            has_module_access(db, user, "vuln_master"),
            "requires_module_access",
        )
    role = _module_role(db, user)
    return (
        ROLE_RANK.get(role or "", -1) >= ROLE_RANK["module_user"],
        "requires_module_user",
    )


def _feature_state(
    db: Session,
    user: User,
    capability: str,
) -> tuple[bool, str | None]:
    setting_key = FEATURE_TO_SETTING[capability]
    if not _setting_enabled(setting_key, "false"):
        return False, "disabled_by_setting"
    license_feature = FEATURE_TO_LICENSE[capability]
    if not _licensed(license_feature):
        return False, "missing_license"
    allowed, denial = _role_allows(db, user, capability)
    if not allowed:
        return False, denial
    if capability in RUNTIME_UNAVAILABLE_FEATURES:
        return False, "runtime_unavailable"
    return True, None


def resolve_vuln_master_capabilities(db: Session, user: User) -> dict:
    features: dict[str, bool] = {}
    reasons: dict[str, str] = {}
    base_enabled, base_reason = _feature_state(db, user, "base")
    features["base"] = base_enabled
    if base_reason:
        reasons["base"] = base_reason
    for capability in ("c2", "webshell", "payload", "docker_socket"):
        if not base_enabled:
            features[capability] = False
            reasons[capability] = "disabled_by_base"
            continue
        enabled, reason = _feature_state(db, user, capability)
        features[capability] = enabled
        if reason:
            reasons[capability] = reason
    return {
        "enabled": features["base"],
        "url": get_setting("vuln_master_url", "/vuln-master/")
        or "/vuln-master/",
        "features": features,
        "reasons": reasons,
    }
