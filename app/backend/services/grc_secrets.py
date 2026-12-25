"""Encryption boundary for project and delivery GRC callback secrets."""

from __future__ import annotations

from cryptography.fernet import InvalidToken

from backend.services.agent_scan_vault import (
    AgentScanVaultError,
    _vault_fernet,
)


class GRCSecretError(Exception):
    """Raised when a GRC callback secret cannot be encrypted or decrypted."""


def _fernet():
    try:
        return _vault_fernet()
    except AgentScanVaultError as exc:
        raise GRCSecretError(
            "GRC callback vault key is not configured"
        ) from exc


def encrypt_grc_secret(plaintext: str) -> str:
    """Encrypt one non-empty callback secret with the application vault key."""
    if not isinstance(plaintext, str) or not plaintext:
        raise GRCSecretError("Callback secret is required")
    try:
        return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")
    except (ValueError, UnicodeError) as exc:
        raise GRCSecretError("Callback secret could not be encrypted") from exc


def decrypt_grc_secret(ciphertext: str) -> str:
    """Decrypt one callback secret without exposing its encrypted form."""
    if not isinstance(ciphertext, str) or not ciphertext:
        raise GRCSecretError("Callback secret could not be decrypted")
    try:
        return _fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeError) as exc:
        raise GRCSecretError("Callback secret could not be decrypted") from exc
