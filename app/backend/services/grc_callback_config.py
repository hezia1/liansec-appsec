"""Project callback configuration, resolution, and SSRF policy."""

from __future__ import annotations

import ipaddress
import queue
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, quote, urlsplit, urlunsplit

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.db.models import (
    GRCCallbackDelivery,
    ProjectGRCIntegration,
)
from backend.services import credential_resolver
from backend.services.grc_secrets import (
    decrypt_grc_secret,
    encrypt_grc_secret,
)


_DNS_RESOLVER_CAPACITY = 4
_DNS_RESOLVER_SLOTS = threading.BoundedSemaphore(_DNS_RESOLVER_CAPACITY)


class GRCCallbackConfigError(HTTPException):
    """Stable client error for incomplete or unsafe callback configuration."""

    def __init__(self, message: str):
        super().__init__(
            status_code=422,
            detail={
                "code": "GRC_CALLBACK_CONFIG_ERROR",
                "message": message,
            },
        )

    def __str__(self) -> str:
        return str(self.detail["message"])


def _validate_callback_app_id(value: str | None) -> str | None:
    if value is not None and any(
        not 33 <= ord(character) <= 126 for character in value
    ):
        raise ValueError(
            "Callback app_id must contain visible ASCII characters only"
        )
    return value


class GRCCallbackRequest(BaseModel):
    """Structured per-scan callback override owned by the GRC service."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    url: str | None = Field(None, max_length=2000)
    app_id: str | None = Field(None, min_length=1, max_length=200)
    secret: str | None = Field(None, min_length=1)
    context: str | None = Field(None, max_length=4000)

    _safe_app_id = field_validator("app_id")(_validate_callback_app_id)


class ProjectGRCIntegrationUpdate(BaseModel):
    """Full project-default update with an optional write-only secret."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool
    url: str | None = Field(None, max_length=2000)
    app_id: str | None = Field(None, min_length=1, max_length=200)
    secret: str | None = Field(None, min_length=1)
    allow_private_network: bool = False

    _safe_app_id = field_validator("app_id")(_validate_callback_app_id)


@dataclass(frozen=True)
class ResolvedGRCCallback:
    url: str
    app_id: str
    secret: str
    context: str | None
    allow_private_network: bool


@dataclass(frozen=True)
class ValidatedCallbackTarget:
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    request_target: str
    validated_ips: tuple[str, ...]
    is_private: bool


@dataclass(frozen=True)
class _ParsedCallbackURL:
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    path: str
    query: str
    request_target: str

    @property
    def registration_key(self) -> tuple[str, str, int, str, str]:
        return (
            self.scheme,
            self.hostname,
            self.port,
            self.path,
            self.query,
        )


def _callback_error(message: str) -> GRCCallbackConfigError:
    return GRCCallbackConfigError(message)


def _callback_registration_timeout_seconds() -> float:
    raw = get_setting("grc_callback_timeout_seconds", "30")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return 30
    return value if 1 <= value <= 300 else 30


def _validate_registered_callback_url(
    url: str,
    *,
    allow_private_network: bool,
) -> ValidatedCallbackTarget:
    deadline = time.monotonic() + _callback_registration_timeout_seconds()
    try:
        return _validate_callback_url(
            url,
            allow_private_network=allow_private_network,
            deadline=deadline,
        )
    except TimeoutError as exc:
        raise _callback_error(
            "Callback hostname resolution timed out"
        ) from exc


def _parse_callback_url(url: str) -> _ParsedCallbackURL:
    if (
        not isinstance(url, str)
        or not url
        or any(
            char.isspace() or ord(char) < 32 or ord(char) == 127
            for char in url
        )
    ):
        raise _callback_error("Callback URL is invalid")
    if "\\" in url:
        raise _callback_error("Callback URL is invalid")
    try:
        parsed: SplitResult = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise _callback_error("Callback URL is invalid") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise _callback_error("Callback URL must use HTTP or HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise _callback_error("Callback URL credentials are not allowed")
    if parsed.fragment:
        raise _callback_error("Callback URL fragments are not allowed")
    if not parsed.hostname:
        raise _callback_error("Callback URL hostname is required")

    try:
        hostname = (
            parsed.hostname.encode("idna")
            .decode("ascii")
            .lower()
            .rstrip(".")
        )
    except UnicodeError as exc:
        raise _callback_error("Callback URL hostname is invalid") from exc
    if not hostname or "%" in hostname:
        raise _callback_error("Callback URL hostname is invalid")

    effective_port = (
        port if port is not None else (443 if scheme == "https" else 80)
    )
    if effective_port < 1 or effective_port > 65535:
        raise _callback_error("Callback URL port is invalid")

    path = quote(
        parsed.path or "/",
        safe="/!$&'()*+,;=:@-._~%",
    )
    query = quote(
        parsed.query,
        safe="!$&'()*+,;=:@/?-._~%",
    )
    request_target = path + (f"?{query}" if query else "")
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    netloc = (
        display_host
        if effective_port == default_port
        else f"{display_host}:{effective_port}"
    )
    normalized = urlunsplit((scheme, netloc, path, query, ""))
    return _ParsedCallbackURL(
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=effective_port,
        path=path,
        query=query,
        request_target=request_target,
    )


def _resolve_host_ips_before_deadline(
    hostname: str,
    deadline: float,
) -> list[str]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("GRC callback attempt timed out")
    if not _DNS_RESOLVER_SLOTS.acquire(timeout=remaining):
        raise TimeoutError("GRC callback attempt timed out")
    result_queue: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)

    def resolve() -> None:
        try:
            try:
                result = credential_resolver._resolve_host_ips(hostname)
                result_queue.put((True, result))
            except Exception as exc:
                result_queue.put((False, exc))
        finally:
            _DNS_RESOLVER_SLOTS.release()

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        _DNS_RESOLVER_SLOTS.release()
        raise TimeoutError("GRC callback attempt timed out")
    resolver = threading.Thread(
        target=resolve,
        daemon=True,
        name="grc-callback-dns-resolver",
    )
    try:
        resolver.start()
    except Exception:
        _DNS_RESOLVER_SLOTS.release()
        raise
    try:
        succeeded, value = result_queue.get(timeout=remaining)
    except queue.Empty as exc:
        raise TimeoutError("GRC callback attempt timed out") from exc
    if not succeeded:
        if isinstance(value, Exception):
            raise value
        raise RuntimeError("GRC callback hostname resolution failed")
    return list(value)


def _resolve_callback_ips(
    hostname: str,
    *,
    deadline: float | None = None,
) -> tuple[tuple[str, ...], bool]:
    try:
        raw_ips = (
            credential_resolver._resolve_host_ips(hostname)
            if deadline is None
            else _resolve_host_ips_before_deadline(hostname, deadline)
        )
    except TimeoutError:
        raise
    except OSError as exc:
        raise _callback_error(
            "Callback hostname could not be resolved"
        ) from exc

    validated: list[str] = []
    seen: set[str] = set()
    is_private = False
    for raw_ip in raw_ips:
        try:
            address = ipaddress.ip_address(str(raw_ip))
        except ValueError as exc:
            raise _callback_error(
                "Callback hostname returned an invalid address"
            ) from exc
        if (
            address.is_multicast
            or address.is_unspecified
            or (address.is_reserved and not address.is_loopback)
        ):
            raise _callback_error("Callback target address is not allowed")
        canonical = str(address)
        if canonical in seen:
            continue
        seen.add(canonical)
        validated.append(canonical)
        if not address.is_global or getattr(address, "is_site_local", False):
            is_private = True
    if not validated:
        raise _callback_error("Callback hostname could not be resolved")
    return tuple(validated), is_private


def _validate_callback_url(
    url: str,
    *,
    allow_private_network: bool,
    deadline: float | None = None,
) -> ValidatedCallbackTarget:
    parsed = _parse_callback_url(url)
    validated_ips, is_private = _resolve_callback_ips(
        parsed.hostname,
        deadline=deadline,
    )
    if is_private and not allow_private_network:
        raise _callback_error("Private callback target is not registered")
    if not is_private and parsed.scheme != "https":
        raise _callback_error("Public callback URLs require HTTPS")
    return ValidatedCallbackTarget(
        normalized_url=parsed.normalized_url,
        scheme=parsed.scheme,
        hostname=parsed.hostname,
        port=parsed.port,
        request_target=parsed.request_target,
        validated_ips=validated_ips,
        is_private=is_private,
    )


def validate_project_callback_url(
    url: str,
    *,
    allow_private_network: bool,
) -> ValidatedCallbackTarget:
    """Validate and resolve a project-registered callback URL."""
    return _validate_registered_callback_url(
        url,
        allow_private_network=allow_private_network,
    )


def validate_request_callback_url(
    url: str,
    *,
    saved: ProjectGRCIntegration | None,
) -> ValidatedCallbackTarget:
    """Require exact project registration for private request targets."""
    candidate = _validate_registered_callback_url(
        url,
        allow_private_network=bool(saved and saved.allow_private_network),
    )
    if not candidate.is_private:
        return candidate
    if not saved or not saved.allow_private_network or not saved.callback_url:
        raise _callback_error("Private callback target is not registered")
    registered = _parse_callback_url(saved.callback_url)
    candidate_parsed = _parse_callback_url(candidate.normalized_url)
    if candidate_parsed.registration_key != registered.registration_key:
        raise _callback_error(
            "Private callback URL must exactly match its registration"
        )
    return candidate


def validate_delivery_callback_url(
    url: str,
    *,
    allow_private_network: bool,
    deadline: float | None = None,
) -> ValidatedCallbackTarget:
    """Re-resolve and freeze the URL target immediately before delivery."""
    return _validate_callback_url(
        url,
        allow_private_network=allow_private_network,
        deadline=deadline,
    )


def load_project_grc_config(
    db: Session,
    project_id: int,
) -> ProjectGRCIntegration | None:
    return (
        db.query(ProjectGRCIntegration)
        .filter(ProjectGRCIntegration.project_id == project_id)
        .first()
    )


def _require_complete(url: Any, app_id: Any, secret: Any) -> None:
    missing = []
    for name, value in (("url", url), ("app_id", app_id), ("secret", secret)):
        if not isinstance(value, str) or not value.strip():
            missing.append(name)
    if missing:
        raise _callback_error(
            "Enabled callback configuration requires: " + ", ".join(missing)
        )


def resolve_grc_callback(
    db: Session,
    *,
    project_id: int,
    request_callback: GRCCallbackRequest | None,
) -> ResolvedGRCCallback | None:
    """Resolve request-over-project precedence for runtime-only use."""
    saved = load_project_grc_config(db, project_id)
    if request_callback is not None and request_callback.enabled is False:
        return None
    if request_callback is None and (saved is None or not saved.enabled):
        return None

    url = (
        request_callback.url
        if request_callback is not None and request_callback.url is not None
        else saved.callback_url if saved is not None else None
    )
    app_id = (
        request_callback.app_id
        if request_callback is not None and request_callback.app_id is not None
        else saved.app_id if saved is not None else None
    )
    if request_callback is not None and request_callback.secret is not None:
        secret = request_callback.secret
    elif saved is not None and saved.secret_ciphertext:
        secret = decrypt_grc_secret(saved.secret_ciphertext)
    else:
        secret = None

    _require_complete(url, app_id, secret)
    target = validate_request_callback_url(url, saved=saved)
    return ResolvedGRCCallback(
        url=target.normalized_url,
        app_id=app_id,
        secret=secret,
        context=(
            request_callback.context
            if request_callback is not None
            else None
        ),
        allow_private_network=target.is_private,
    )


def _changed(current: Any, replacement: Any) -> bool:
    return current != replacement


def upsert_project_grc_integration(
    db: Session,
    project_id: int,
    user_id: int,
    body: ProjectGRCIntegrationUpdate,
) -> tuple[ProjectGRCIntegration, list[str]]:
    """Validate and stage one project callback configuration update."""
    row = load_project_grc_config(db, project_id)
    creating = row is None
    if row is None:
        row = ProjectGRCIntegration(project_id=project_id, created_by=user_id)

    normalized_url = body.url
    if body.url is not None:
        target = validate_project_callback_url(
            body.url,
            allow_private_network=body.allow_private_network,
        )
        normalized_url = target.normalized_url

    secret_was_supplied = "secret" in body.model_fields_set
    plaintext_secret: str | None = None
    if secret_was_supplied:
        plaintext_secret = body.secret
        if plaintext_secret is not None and not plaintext_secret.strip():
            raise _callback_error("Callback secret must not be blank")
        secret_ciphertext = (
            encrypt_grc_secret(plaintext_secret)
            if plaintext_secret is not None
            else None
        )
        secret_changed = True if creating else _changed(
            row.secret_ciphertext,
            secret_ciphertext,
        )
    else:
        secret_ciphertext = row.secret_ciphertext
        secret_changed = False

    if body.enabled:
        if not secret_was_supplied and secret_ciphertext is not None:
            plaintext_secret = decrypt_grc_secret(secret_ciphertext)
        _require_complete(
            normalized_url,
            body.app_id,
            plaintext_secret,
        )

    replacements = {
        "enabled": body.enabled,
        "url": normalized_url,
        "app_id": body.app_id,
        "allow_private_network": body.allow_private_network,
    }
    changed_fields = [
        name
        for name, value in replacements.items()
        if creating or _changed(
            getattr(row, "callback_url" if name == "url" else name),
            value,
        )
    ]
    if secret_changed:
        changed_fields.append("secret")

    row.enabled = body.enabled
    row.callback_url = normalized_url
    row.app_id = body.app_id
    row.secret_ciphertext = secret_ciphertext
    row.allow_private_network = body.allow_private_network
    row.updated_by = user_id
    if creating:
        db.add(row)
    db.flush()
    return row, changed_fields


def serialize_project_grc_integration(
    row: ProjectGRCIntegration | None,
) -> dict[str, Any]:
    if row is None:
        return {
            "enabled": False,
            "url": None,
            "app_id": None,
            "allow_private_network": False,
            "secret_configured": False,
        }
    return {
        "enabled": bool(row.enabled),
        "url": row.callback_url,
        "app_id": row.app_id,
        "allow_private_network": bool(row.allow_private_network),
        "secret_configured": bool(row.secret_ciphertext),
    }


def create_waiting_delivery(
    db: Session,
    *,
    group_id: str,
    project_id: int,
    callback: ResolvedGRCCallback,
) -> int:
    """Stage an encrypted waiting delivery and return its scalar ID."""
    row = GRCCallbackDelivery(
        group_id=group_id,
        project_id=project_id,
        callback_url=callback.url,
        app_id=callback.app_id,
        secret_ciphertext=encrypt_grc_secret(callback.secret),
        allow_private_network=callback.allow_private_network,
        callback_context=callback.context,
        status="waiting",
    )
    db.add(row)
    db.flush()
    return int(row.id)
