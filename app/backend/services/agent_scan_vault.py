"""Encrypted vault for Agent Scan runtime-only secrets."""

from __future__ import annotations

import base64
import hashlib
import os
import uuid

from cryptography.fernet import Fernet, InvalidToken

from backend.db.models import CredentialProfile


class AgentScanVaultError(Exception):
    """Raised when an Agent Scan vault secret cannot be created or resolved."""


def _vault_fernet() -> Fernet:
    raw_key = os.environ.get("AGENT_SCAN_SECRET_KEY", "").strip()
    if not raw_key:
        raise AgentScanVaultError(
            "AGENT_SCAN_SECRET_KEY is required to use Agent Scan vault secrets"
        )

    encoded = raw_key.encode()
    try:
        return Fernet(encoded)
    except ValueError:
        digest = hashlib.sha256(encoded).digest()
        return Fernet(base64.urlsafe_b64encode(digest))


def parse_vault_ref(secret_ref: str) -> int:
    """Return the CredentialProfile id embedded in a vault:<id> reference."""
    if not isinstance(secret_ref, str) or not secret_ref.startswith("vault:"):
        raise AgentScanVaultError("Invalid vault secret reference")
    raw_id = secret_ref.split(":", 1)[1].strip()
    try:
        secret_id = int(raw_id)
    except (TypeError, ValueError) as exc:
        raise AgentScanVaultError("Invalid vault secret reference") from exc
    if secret_id <= 0:
        raise AgentScanVaultError("Invalid vault secret reference")
    return secret_id


def create_vault_secret(
    db,
    plaintext: str,
    owner_user_id: int | None,
    *,
    commit: bool = True,
) -> str:
    """Encrypt plaintext into a CredentialProfile-backed vault record."""
    if plaintext is None:
        raise AgentScanVaultError("Vault secret value is required")
    token = _vault_fernet().encrypt(str(plaintext).encode()).decode()
    profile = CredentialProfile(
        name=f"agent-scan-vault-{uuid.uuid4()}",
        kind="agent_scan_vault",
        secret_refs={"value": token},
        config={"vault_version": 1},
        allowed_hosts=[],
        created_by=owner_user_id,
    )
    db.add(profile)
    if commit:
        db.commit()
        db.refresh(profile)
    else:
        db.flush()
    return f"vault:{profile.id}"


def resolve_vault_secret(
    db,
    secret_ref: str,
    requester_user_id: int | None,
) -> str:
    """Resolve an owned vault secret reference to plaintext."""
    if requester_user_id is None:
        raise AgentScanVaultError("Vault secret access is not allowed")
    profile_id = parse_vault_ref(secret_ref)
    profile = (
        db.query(CredentialProfile)
        .filter_by(id=profile_id, kind="agent_scan_vault")
        .first()
    )
    if not profile:
        raise AgentScanVaultError("Vault secret not found")
    if profile.created_by != requester_user_id:
        raise AgentScanVaultError("Vault secret access is not allowed")

    encrypted = (profile.secret_refs or {}).get("value")
    if not isinstance(encrypted, str) or not encrypted:
        raise AgentScanVaultError("Vault secret is malformed")
    try:
        return _vault_fernet().decrypt(encrypted.encode()).decode()
    except (InvalidToken, ValueError) as exc:
        raise AgentScanVaultError(
            "Vault secret could not be decrypted"
        ) from exc
