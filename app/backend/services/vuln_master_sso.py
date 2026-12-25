"""One-time VulnMaster SSO code issuance and consumption."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta

from sqlalchemy import update
from sqlalchemy.orm import Session

from backend.core.audit import audit_logger
from backend.db.models import User, VulnMasterSsoCode
from backend.services.vuln_master_capabilities import (
    resolve_vuln_master_capabilities,
)


class VulnMasterSsoError(RuntimeError):
    pass


def _hash_code(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _sidecar_secret() -> str:
    return os.getenv("VULNMASTER_SIDECAR_SECRET", "").strip()


def issue_vuln_master_sso_code(
    db: Session,
    user: User,
    request=None,
    nonce: str | None = None,
) -> dict:
    capabilities = resolve_vuln_master_capabilities(db, user)
    if not capabilities["enabled"]:
        audit_logger.log(
            action="vuln_master.denied",
            user=user,
            resource_type="vuln_master",
            details={
                "reason": capabilities["reasons"].get("base", "disabled"),
            },
            request=request,
            success=False,
        )
        raise VulnMasterSsoError("vuln_master_disabled")

    raw_code = secrets.token_urlsafe(32)
    expires_at = datetime.utcnow() + timedelta(seconds=60)
    row = VulnMasterSsoCode(
        code_hash=_hash_code(raw_code),
        user_id=user.id,
        username=user.username,
        nonce=nonce,
        capabilities_json=json.dumps(capabilities, separators=(",", ":")),
        expires_at=expires_at,
    )
    db.add(row)
    db.commit()
    audit_logger.log(
        action="vuln_master.sso.exchange",
        user=user,
        resource_type="vuln_master",
        resource_id=str(row.id),
        details={"expires_at": expires_at.isoformat(), "nonce": nonce},
        request=request,
    )
    return {
        "sso_code": raw_code,
        "expires_at": expires_at.isoformat(),
        "launch_url": f"{capabilities['url']}?sso_code={raw_code}",
    }


def consume_vuln_master_sso_code(
    db: Session,
    code: str,
    sidecar_secret: str,
) -> dict:
    expected_secret = _sidecar_secret()
    if not expected_secret or not secrets.compare_digest(
        sidecar_secret or "",
        expected_secret,
    ):
        raise VulnMasterSsoError("invalid_sidecar_secret")
    code_hash = _hash_code(code)
    now = datetime.utcnow()
    result = db.execute(
        update(VulnMasterSsoCode)
        .where(VulnMasterSsoCode.code_hash == code_hash)
        .where(VulnMasterSsoCode.consumed_at.is_(None))
        .where(VulnMasterSsoCode.expires_at >= now)
        .values(consumed_at=now)
    )
    if result.rowcount != 1:
        db.expire_all()
        row = (
            db.query(VulnMasterSsoCode)
            .populate_existing()
            .filter_by(code_hash=code_hash)
            .first()
        )
        if row is None:
            raise VulnMasterSsoError("not_found")
        if row.consumed_at is not None:
            raise VulnMasterSsoError("already_consumed")
        if row.expires_at < now:
            raise VulnMasterSsoError("expired")
        raise VulnMasterSsoError("not_found")
    db.expire_all()
    row = (
        db.query(VulnMasterSsoCode)
        .populate_existing()
        .filter_by(code_hash=code_hash)
        .one()
    )
    db.commit()
    payload = {
        "user": {
            "id": row.user_id,
            "username": row.username,
        },
        "capabilities": json.loads(row.capabilities_json),
        "nonce": row.nonce,
    }
    audit_logger.log(
        action="vuln_master.sso.consume",
        resource_type="vuln_master",
        resource_id=str(row.id),
        details={"user_id": row.user_id, "username": row.username},
    )
    return payload
