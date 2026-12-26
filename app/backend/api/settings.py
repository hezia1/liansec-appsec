"""System settings API — admin only."""

import hashlib
import json
import logging
import secrets
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.retired_settings import is_retired_setting
from backend.core.audit import audit_logger
from backend.core.config import config, get_setting
from backend.core.database import get_db
from backend.db.models import ProjectApiKey, SystemSetting, User
from backend.agent_scan.sandbox.runtime_profile import (
    SandboxRuntimeProfileError,
    validate_runtime_profiles_json,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/settings", tags=["settings"])

SENSITIVE_KEYS = {
    "claude_oauth_token",
    "claude_api_key",
    "cai_api_key",
    "local_ai_api_key",
    "sandbox_openai_api_key",
    "sandbox_gemini_api_key",
    "sandbox_cline_api_key",
    "sandbox_openclaw_api_key",
    "sandbox_hermes_api_key",
    "bitbucket_token",
    "bitbucket_webhook_secret",
    "gitlab_token",
    "gitlab_webhook_secret",
    "github_token",
    "github_webhook_secret",
}
MASKED_SECRET = "********"
SAST_BUDGET_DEFAULTS = {
    'scan_timeout_seconds': ('0', '源码 AI 分析超时秒数。默认 0（主站手动源码审计不设总时限）。'),
    'sast_audit_concurrency': ('4', '蓝方独立复核与 SCA 降噪批次并发数（1–16，默认 4）。提高可显著缩短等待，实际速度取决于模型服务并发限额。'),
    'sast_audit_max_calls': ('0', '源码审计调用次数：0 为不设额外额度，可自行填写正整数上限。'),
    'sast_audit_max_prompt_chars': ('80000', '单次输入字符上限（16000–120000），包含系统提示和源码。'),
    'sast_audit_max_total_prompt_chars': ('0', '累计输入字符额度：0 为不设额外额度；每批仍按上下文大小完整分片。'),
    'sast_audit_per_call_seconds': ('0', '源码审计单批最长秒数。默认 0（不设单批时限）；如需限时可填 10–3600。'),
}
MAVEN_CREDENTIALS_KEY = "maven_repo_credentials"
SANDBOX_RUNTIME_SETTING_KEYS = {
    "sandbox_openai_api_key",
    "sandbox_gemini_api_key",
    "sandbox_cline_api_key",
    "sandbox_openclaw_api_key",
    "sandbox_hermes_api_key",
    "sandbox_runtime_profiles",
}


def _mask_value(value: str) -> str:
    """Mask sensitive value, showing only last 4 chars."""
    if not value:
        return ""
    if len(value) <= 8:
        return "****"
    return "****" + value[-4:]


class SettingUpdate(BaseModel):
    key: str
    value: str


class SettingsBatchUpdate(BaseModel):
    settings: list[SettingUpdate]


def _require_admin(user: User):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")


def _validate_setting_value(key: str, value: str) -> str:
    if key == 'sast_audit_max_output_tokens':
        raise HTTPException(status_code=400, detail='已取消平台输出额度设置，源码审计按网关支持的最大输出能力请求')
    if key in SAST_BUDGET_DEFAULTS:
        bounds = {'scan_timeout_seconds': (0, None), 'sast_audit_max_calls': (0, None), 'sast_audit_max_prompt_chars': (16000, 120000),
                  'sast_audit_max_total_prompt_chars': (0, None), 'sast_audit_per_call_seconds': (10, 3600), 'sast_audit_concurrency': (1, 16)}
        try:
            n = int(value)
            low, high = bounds[key]
            if key == 'sast_audit_per_call_seconds' and n == 0:
                return '0'
            if n < low or (high is not None and n > high):
                raise ValueError()
        except ValueError:
            raise HTTPException(status_code=400, detail='源码审计预算必须是允许范围内的整数')
        return str(n)
    if key != "sandbox_runtime_profiles":
        return value
    try:
        parsed = json.loads(value)
        normalized = validate_runtime_profiles_json(parsed)
        return json.dumps(normalized, separators=(",", ":"))
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid sandbox_runtime_profiles JSON: {exc}",
        ) from exc
    except SandboxRuntimeProfileError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _credential_identity(row: dict) -> tuple[str, str]:
    return (_credential_field(row, "url").rstrip("/"), _credential_field(row, "username"))


def _credential_previous_identity(row: dict) -> tuple[str, str] | None:
    url = _credential_field(row, "previous_url") or _credential_field(row, "original_url")
    username = _credential_field(row, "previous_username") or _credential_field(row, "original_username")
    if not url:
        return None
    return (url.rstrip("/"), username)


def _credential_field(row: dict, key: str) -> str:
    value = row.get(key, "")
    return "" if value is None else str(value)


def _load_credential_rows(value: str | None) -> list[dict]:
    try:
        parsed = json.loads(value or "[]")
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, list):
        return []

    rows = []
    for item in parsed:
        if not isinstance(item, dict) or not item.get("url"):
            continue
        rows.append(
            {
                "url": _credential_field(item, "url"),
                "username": _credential_field(item, "username"),
                "password": _credential_field(item, "password"),
                "label": _credential_field(item, "label"),
            }
        )
    return rows


def _load_credential_rows_for_update(value: str | None) -> list[dict]:
    try:
        parsed = json.loads(value or "[]")
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {MAVEN_CREDENTIALS_KEY} JSON: {exc}",
        ) from exc
    if not isinstance(parsed, list):
        raise HTTPException(
            status_code=400,
            detail=f"{MAVEN_CREDENTIALS_KEY} must be a JSON array",
        )

    rows = []
    for index, item in enumerate(parsed):
        if not isinstance(item, dict) or not item.get("url"):
            raise HTTPException(
                status_code=400,
                detail=f"{MAVEN_CREDENTIALS_KEY}[{index}] must be an object with url",
            )
        rows.append(
            {
                "url": _credential_field(item, "url"),
                "username": _credential_field(item, "username"),
                "password": _credential_field(item, "password"),
                "label": _credential_field(item, "label"),
                "previous_url": _credential_field(item, "previous_url"),
                "previous_username": _credential_field(item, "previous_username"),
                "original_url": _credential_field(item, "original_url"),
                "original_username": _credential_field(item, "original_username"),
            }
        )
    return rows


def _mask_maven_repo_credentials(value: str | None) -> str:
    rows = []
    for row in _load_credential_rows(value):
        masked = dict(row)
        if masked.get("password"):
            masked["password"] = MASKED_SECRET
        rows.append(masked)
    return json.dumps(rows, separators=(",", ":"))


def _merge_maven_repo_credentials(existing_value: str | None, incoming_value: str | None) -> str:
    existing_by_identity = {
        _credential_identity(row): row.get("password", "")
        for row in _load_credential_rows(existing_value)
    }
    merged = []
    for row in _load_credential_rows_for_update(incoming_value):
        password = row.get("password", "")
        identity = _credential_identity(row)
        previous_identity = _credential_previous_identity(row)
        if password == MASKED_SECRET:
            if identity in existing_by_identity:
                row["password"] = existing_by_identity[identity]
            elif previous_identity and previous_identity in existing_by_identity:
                row["password"] = existing_by_identity[previous_identity]
            else:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"{MAVEN_CREDENTIALS_KEY} contains a masked password "
                        "that does not match an existing repository credential"
                    ),
                )
        elif not password:
            if identity in existing_by_identity:
                row["password"] = existing_by_identity[identity]
            elif previous_identity and previous_identity in existing_by_identity:
                row["password"] = existing_by_identity[previous_identity]
        merged.append(
            {
                "url": row.get("url", ""),
                "username": row.get("username", ""),
                "password": row.get("password", ""),
                "label": row.get("label", ""),
            }
        )
    return json.dumps(merged, separators=(",", ":"))


def _is_sensitive_key(key: str) -> bool:
    normalized = (key or "").strip().lower()
    return (
        key in SENSITIVE_KEYS
        or normalized.endswith("_api_key")
        or key == MAVEN_CREDENTIALS_KEY
    )


def _serialized_setting_value(key: str, value: str | None) -> str | None:
    if key == MAVEN_CREDENTIALS_KEY:
        return _mask_maven_repo_credentials(value)
    if _is_sensitive_key(key):
        return _mask_value(value or "")
    return value


def _serialize_setting_row(row) -> dict:
    return {
        "key": row.key,
        "value": _serialized_setting_value(row.key, row.value),
        "description": SAST_BUDGET_DEFAULTS[row.key][1] if row.key in SAST_BUDGET_DEFAULTS else row.description,
        "category": row.category,
        "requires_restart": row.category == "worker",
        "is_sensitive": _is_sensitive_key(row.key),
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "updated_by": row.updated_by,
    }


def _category_for_new_setting(key: str) -> str:
    if key in SAST_BUDGET_DEFAULTS:
        return 'scan'
    if key in SANDBOX_RUNTIME_SETTING_KEYS:
        return "ai"
    return "sca"


@router.get("")
async def list_settings(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Return all system settings (admin only)."""
    _require_admin(user)
    rows = db.query(SystemSetting).order_by(SystemSetting.category, SystemSetting.key).all()
    result = [_serialize_setting_row(r) for r in rows if r.key != 'sast_audit_max_output_tokens' and not is_retired_setting(r.key)]
    existing = {r.key for r in rows}
    # Display defaults without writing or migrating existing user settings.
    result += [dict(key=k, value=v, description=d, category='scan', requires_restart=False,
                    is_sensitive=False, updated_at=None, updated_by=None)
               for k, (v, d) in SAST_BUDGET_DEFAULTS.items() if k not in existing]
    return result


@router.put("")
async def update_settings(
    body: SettingsBatchUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Batch update system settings (admin only)."""
    _require_admin(user)
    if any(is_retired_setting(item.key) for item in body.settings):
        raise HTTPException(410, "旧执行器配置已退役；渗透模型请在独立工作区设置")

    updated = []
    for item in body.settings:
        # Skip masked values (user didn't change the sensitive field)
        if item.key != MAVEN_CREDENTIALS_KEY and _is_sensitive_key(item.key) and "****" in item.value:
            continue
        value = _validate_setting_value(item.key, item.value)
        row = db.query(SystemSetting).filter_by(key=item.key).first()
        if item.key == MAVEN_CREDENTIALS_KEY:
            value = _merge_maven_repo_credentials(row.value if row else "[]", value)
        if not row:
            # Auto-create setting if it doesn't exist (e.g. newly added keys)
            row = SystemSetting(
                key=item.key,
                value=value,
                category=_category_for_new_setting(item.key),
            )
            db.add(row)
        else:
            row.value = value
        row.updated_at = datetime.utcnow()
        row.updated_by = user.username
        updated.append(item.key)

    db.commit()

    from backend.core.config import invalidate_setting_cache
    for key in updated:
        invalidate_setting_cache(key)

    # Refresh CA bundle if the cert setting was changed
    if "custom_ca_cert" in updated:
        try:
            from backend.core.ca_bundle import ensure_ca_bundle
            ensure_ca_bundle()
        except Exception:
            pass

    audit_logger.log(
        action="settings.update",
        user=user,
        resource_type="settings",
        details={"updated_keys": updated},
    )

    return {"message": f"Updated {len(updated)} settings", "updated": updated}






# --- Global API Keys ---


class GlobalApiKeyCreate(BaseModel):
    name: str
    expires_days: Optional[int] = None  # None = never expires


@router.get("/api-keys")
def list_global_api_keys(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """List global (non-project) API keys. Admin only."""
    _require_admin(user)
    keys = (
        db.query(ProjectApiKey)
        .filter(
            ProjectApiKey.project_id.is_(None),
            or_(
                ProjectApiKey.key_type == "global",
                ProjectApiKey.key_type.is_(None),
            ),
        )
        .order_by(ProjectApiKey.created_at.desc())
        .all()
    )
    now = datetime.utcnow()
    return [
        {
            "id": k.id,
            "name": k.name,
            "is_active": k.is_active,
            "key_prefix": k.key_hash[:8] + "...",
            "expires_at": k.expires_at.isoformat() if k.expires_at else None,
            "is_expired": k.expires_at < now if k.expires_at else False,
            "created_by": k.created_by,
            "created_at": k.created_at.isoformat() if k.created_at else None,
        }
        for k in keys
    ]


@router.post("/api-keys")
def create_global_api_key(
    req: GlobalApiKeyCreate,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create a global API key (not bound to any project). Admin only."""
    _require_admin(user)

    raw_key = f"vxg_{secrets.token_urlsafe(32)}"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()

    expires_at = None
    if req.expires_days and req.expires_days > 0:
        expires_at = datetime.utcnow() + timedelta(days=req.expires_days)

    api_key = ProjectApiKey(
        project_id=None,
        key_hash=key_hash,
        name=req.name,
        expires_at=expires_at,
        created_by=user.username,
        key_type="global",
    )
    db.add(api_key)
    db.commit()
    db.refresh(api_key)
    response.headers["Cache-Control"] = "no-store"

    audit_logger.log(
        action="global_apikey.create", user=user, resource_type="global_api_key",
        resource_id=str(api_key.id), details={"name": req.name, "expires_days": req.expires_days},
    )

    return {
        "id": api_key.id,
        "name": api_key.name,
        "key": raw_key,
        "expires_at": expires_at.isoformat() if expires_at else None,
        "message": "Save this key — it will not be shown again.",
    }


@router.delete("/api-keys/{key_id}")
def revoke_global_api_key(key_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Revoke a global API key. Admin only."""
    _require_admin(user)

    api_key = (
        db.query(ProjectApiKey)
        .filter(
            ProjectApiKey.id == key_id,
            ProjectApiKey.project_id.is_(None),
            or_(
                ProjectApiKey.key_type == "global",
                ProjectApiKey.key_type.is_(None),
            ),
        )
        .first()
    )
    if not api_key:
        raise HTTPException(status_code=404, detail="Global API key not found")

    api_key.is_active = False
    db.commit()

    audit_logger.log(
        action="global_apikey.revoke", user=user, resource_type="global_api_key",
        resource_id=str(key_id), details={"key_name": api_key.name},
    )
    return {"message": "API key revoked"}
