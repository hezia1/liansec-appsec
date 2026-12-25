"""Canonical signing and durable GRC callback delivery state machine."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import time
from typing import Any

from fastapi import HTTPException
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.core.database import SessionLocal
from backend.db.models import GRCCallbackAttempt, GRCCallbackDelivery
from backend.services.grc_callback_config import (
    validate_delivery_callback_url,
)
from backend.services.grc_http import (
    PinnedHTTPResponse,
    post_pinned_json,
    redact_callback_text,
)
from backend.services.grc_result_assembler import (
    assemble_terminal_group_payload,
    canonical_payload_bytes,
    payload_hash,
)
from backend.services.grc_secrets import decrypt_grc_secret


DEFAULT_RETRY_DELAYS = (30, 60, 120, 300, 600)
DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_STALE_SECONDS = 300
DEFAULT_RESPONSE_BODY_MAX_BYTES = 4096

# Task 8 recovery/deletion code must use these semantic sets instead of
# duplicating string pairs. All three active states block logical deletion;
# only pending-due and stale-sending rows are claimable for HTTP delivery.
DELIVERY_ACTIVE_STATUSES = frozenset({"waiting", "pending", "sending"})
DELIVERY_TERMINAL_STATUSES = frozenset({"succeeded", "exhausted"})
GRC_GROUP_DELIVERY_ACTIVE = {
    "code": "GRC_GROUP_DELIVERY_ACTIVE",
    "message": (
        "Cannot delete a GRC group lane while callback delivery is active"
    ),
}
GRC_GROUP_RETRY_REQUIRES_NEW_GROUP = {
    "code": "GRC_GROUP_RETRY_REQUIRES_NEW_GROUP",
    "message": (
        "Retry requires a new unified group after callback delivery "
        "has started"
    ),
}


@dataclass(frozen=True)
class GRCDeliveryClaim:
    delivery_id: int
    attempt_no: int
    requested_at: datetime
    callback_url: str
    app_id: str
    secret_ciphertext: str
    allow_private_network: bool
    payload_json: dict[str, Any] | None
    payload_hash: str | None


@dataclass(frozen=True)
class GRCDeliveryResult:
    status: str
    attempt_no: int
    next_attempt_at: datetime | None = None
    success: bool = False
    superseded: bool = False
    response_status: int | None = None

    def as_dict(self) -> dict[str, Any]:
        (
            "Return a Celery-result JSON-safe projection for the Task 8 "
            "wrapper."
        )
        return {
            "status": self.status,
            "attempt_no": self.attempt_no,
            "next_attempt_at": (
                self.next_attempt_at.isoformat()
                if self.next_attempt_at is not None
                else None
            ),
            "success": self.success,
            "superseded": self.superseded,
            "response_status": self.response_status,
        }


def _normalized_now(value: datetime | None = None) -> datetime:
    current = value or datetime.utcnow()
    if current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    return current


def _timestamp_header(value: datetime) -> str:
    aware = value.replace(tzinfo=timezone.utc)
    return str(int(aware.timestamp()))


def _bounded_int_setting(
    key: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    raw = get_setting(key, str(default))
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        return default
    return parsed if minimum <= parsed <= maximum else default


def retry_delays() -> tuple[int, ...]:
    raw = get_setting(
        "grc_callback_retry_delays_seconds",
        "30,60,120,300,600",
    )
    try:
        values = tuple(
            int(part.strip())
            for part in str(raw).split(",")
            if part.strip()
        )
    except (TypeError, ValueError):
        return DEFAULT_RETRY_DELAYS
    if len(values) != 5 or any(value < 1 or value > 86400 for value in values):
        return DEFAULT_RETRY_DELAYS
    return values


def timeout_seconds() -> int:
    return _bounded_int_setting(
        "grc_callback_timeout_seconds",
        DEFAULT_TIMEOUT_SECONDS,
        minimum=1,
        maximum=300,
    )


def stale_seconds() -> int:
    return _bounded_int_setting(
        "grc_callback_stale_seconds",
        DEFAULT_STALE_SECONDS,
        minimum=1,
        maximum=86400,
    )


def response_body_max_bytes() -> int:
    return _bounded_int_setting(
        "grc_callback_response_body_max_bytes",
        DEFAULT_RESPONSE_BODY_MAX_BYTES,
        minimum=0,
        maximum=65536,
    )


def sign_callback(
    *,
    secret: str,
    app_id: str,
    timestamp: str,
    body_bytes: bytes,
) -> str:
    """Sign the exact request bytes using the public GRC HMAC contract."""
    signing_input = (
        app_id.encode("utf-8")
        + b"\n"
        + timestamp.encode("utf-8")
        + b"\n"
        + body_bytes
    )
    return hmac.new(
        secret.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).hexdigest()


def _redact_text(
    value: str,
    *,
    secret: str | None,
    signature: str | None = None,
) -> str:
    exact_values = tuple(
        exact_value for exact_value in (secret, signature) if exact_value
    )
    return redact_callback_text(value, exact_values=exact_values)


def _truncate_utf8(value: str, maximum_bytes: int) -> str:
    if maximum_bytes <= 0:
        return ""
    encoded = value.encode("utf-8")[:maximum_bytes]
    return encoded.decode("utf-8", errors="ignore")


def _bounded_redacted_text(
    value: str | bytes | None,
    *,
    secret: str | None,
    signature: str | None = None,
    maximum_bytes: int,
) -> str | None:
    if value is None:
        return None
    text = (
        value.decode("utf-8", errors="replace")
        if isinstance(value, bytes)
        else str(value)
    )
    return _truncate_utf8(
        _redact_text(text, secret=secret, signature=signature),
        maximum_bytes,
    )


def _close_session(db: Session, *, rollback: bool) -> None:
    try:
        if rollback:
            db.rollback()
    finally:
        db.close()


def require_grc_lane_delete_allowed(
    db: Session,
    group_id: str | None,
) -> None:
    """Lock a group's delivery and reject lane deletion while it is active."""
    if not group_id:
        return
    delivery = (
        db.query(GRCCallbackDelivery)
        .filter(GRCCallbackDelivery.group_id == group_id)
        .with_for_update()
        .first()
    )
    if delivery is not None and delivery.status in DELIVERY_ACTIVE_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=dict(GRC_GROUP_DELIVERY_ACTIVE),
        )


def require_grc_lane_retry_allowed(
    db: Session,
    group_id: str | None,
) -> None:
    """Lock delivery and allow an in-place retry only before finalization."""
    if not group_id:
        return
    delivery = (
        db.query(GRCCallbackDelivery)
        .filter(GRCCallbackDelivery.group_id == group_id)
        .with_for_update()
        .first()
    )
    if delivery is not None and delivery.status != "waiting":
        raise HTTPException(
            status_code=409,
            detail=dict(GRC_GROUP_RETRY_REQUIRES_NEW_GROUP),
        )


def finalize_grc_group(
    group_id: str,
    now: datetime | None = None,
) -> int | None:
    """Atomically freeze one terminal group and make its delivery pending."""
    transition_at = _normalized_now(now)
    db = SessionLocal()
    committed = False
    try:
        delivery = (
            db.query(GRCCallbackDelivery)
            .filter(GRCCallbackDelivery.group_id == group_id)
            .with_for_update()
            .first()
        )
        if delivery is None or delivery.status != "waiting":
            return None
        delivery_id = int(delivery.id)
        payload = assemble_terminal_group_payload(db, group_id)
        if payload is None:
            return None
        body_bytes = canonical_payload_bytes(payload)
        changed = (
            db.query(GRCCallbackDelivery)
            .filter(
                GRCCallbackDelivery.id == delivery_id,
                GRCCallbackDelivery.status == "waiting",
            )
            .update(
                {
                    GRCCallbackDelivery.payload_json: payload,
                    GRCCallbackDelivery.payload_hash: payload_hash(body_bytes),
                    GRCCallbackDelivery.status: "pending",
                    GRCCallbackDelivery.next_attempt_at: transition_at,
                    GRCCallbackDelivery.updated_at: transition_at,
                },
                synchronize_session=False,
            )
        )
        db.commit()
        committed = True
        return delivery_id if changed == 1 else None
    finally:
        _close_session(db, rollback=not committed)


def claim_grc_delivery_attempt(
    delivery_id: int,
    now: datetime | None = None,
    recovery_lease: dict[str, str] | None = None,
) -> GRCDeliveryClaim | None:
    """Commit one due/stale claim and return detached scalar delivery data."""
    requested_at = _normalized_now(now)
    stale_before = requested_at - timedelta(seconds=stale_seconds())
    maximum_attempts = 1 + len(retry_delays())
    db = SessionLocal()
    committed = False
    try:
        delivery = (
            db.query(GRCCallbackDelivery)
            .filter(GRCCallbackDelivery.id == delivery_id)
            .with_for_update()
            .first()
        )
        if delivery is None:
            return None
        lease_state = None
        leased_at = None
        lease_until = None
        if recovery_lease:
            try:
                lease_state = recovery_lease["state"]
                leased_at = _normalized_now(
                    datetime.fromisoformat(recovery_lease["leased_at"])
                )
                lease_until = _normalized_now(
                    datetime.fromisoformat(recovery_lease["lease_until"])
                )
            except (KeyError, TypeError, ValueError):
                return None
        if lease_state == "pending":
            due_pending = (
                delivery.status == "pending"
                and delivery.updated_at == leased_at
                and delivery.next_attempt_at == lease_until
            )
            stale_sending = False
        elif lease_state == "sending":
            due_pending = False
            stale_sending = (
                delivery.status == "sending"
                and delivery.updated_at == leased_at
            )
        elif recovery_lease:
            return None
        else:
            due_pending = delivery.status == "pending" and (
                delivery.next_attempt_at is None
                or delivery.next_attempt_at <= requested_at
            )
            stale_sending = delivery.status == "sending" and (
                delivery.updated_at is None
                or delivery.updated_at <= stale_before
            )
        if not due_pending and not stale_sending:
            return None

        delivery_id_value = int(delivery.id)
        prior_attempt_count = int(delivery.attempt_count or 0)
        claim_values = {
            "callback_url": str(delivery.callback_url),
            "app_id": str(delivery.app_id),
            "secret_ciphertext": str(delivery.secret_ciphertext),
            "allow_private_network": bool(delivery.allow_private_network),
            "payload_json": deepcopy(delivery.payload_json),
            "payload_hash": delivery.payload_hash,
        }
        # SQLite ignores FOR UPDATE. End its read snapshot before the CAS so
        # concurrent writers serialize on the conditional UPDATE instead of
        # trying to upgrade two stale read transactions.
        if db.get_bind().dialect.name == "sqlite":
            db.rollback()

        if lease_state == "pending":
            eligible = and_(
                GRCCallbackDelivery.status == "pending",
                GRCCallbackDelivery.updated_at == leased_at,
                GRCCallbackDelivery.next_attempt_at == lease_until,
            )
        elif lease_state == "sending":
            eligible = and_(
                GRCCallbackDelivery.status == "sending",
                GRCCallbackDelivery.updated_at == leased_at,
            )
        else:
            eligible = or_(
                and_(
                    GRCCallbackDelivery.status == "pending",
                    or_(
                        GRCCallbackDelivery.next_attempt_at.is_(None),
                        GRCCallbackDelivery.next_attempt_at <= requested_at,
                    ),
                ),
                and_(
                    GRCCallbackDelivery.status == "sending",
                    or_(
                        GRCCallbackDelivery.updated_at.is_(None),
                        GRCCallbackDelivery.updated_at <= stale_before,
                    ),
                ),
            )
        cas_filter = (
            GRCCallbackDelivery.id == delivery_id_value,
            GRCCallbackDelivery.attempt_count == prior_attempt_count,
            eligible,
        )
        if prior_attempt_count >= maximum_attempts:
            changed = (
                db.query(GRCCallbackDelivery)
                .filter(*cas_filter)
                .update(
                    {
                        GRCCallbackDelivery.status: "exhausted",
                        GRCCallbackDelivery.next_attempt_at: None,
                        GRCCallbackDelivery.completed_at: requested_at,
                        GRCCallbackDelivery.updated_at: requested_at,
                    },
                    synchronize_session=False,
                )
            )
            if changed == 1:
                db.commit()
                committed = True
            return None

        attempt_no = prior_attempt_count + 1
        changed = (
            db.query(GRCCallbackDelivery)
            .filter(*cas_filter)
            .update(
                {
                    GRCCallbackDelivery.status: "sending",
                    GRCCallbackDelivery.attempt_count: attempt_no,
                    GRCCallbackDelivery.next_attempt_at: None,
                    GRCCallbackDelivery.updated_at: requested_at,
                },
                synchronize_session=False,
            )
        )
        if changed != 1:
            return None
        claim = GRCDeliveryClaim(
            delivery_id=delivery_id_value,
            attempt_no=attempt_no,
            requested_at=requested_at,
            **claim_values,
        )
        db.commit()
        committed = True
        return claim
    finally:
        _close_session(db, rollback=not committed)


def _completion_values(
    *,
    success: bool,
    attempt_no: int,
    completed_at: datetime,
    last_error: str | None,
) -> tuple[dict[Any, Any], datetime | None, str]:
    if success:
        return (
            {
                GRCCallbackDelivery.status: "succeeded",
                GRCCallbackDelivery.next_attempt_at: None,
                GRCCallbackDelivery.last_error: None,
                GRCCallbackDelivery.completed_at: completed_at,
                GRCCallbackDelivery.updated_at: completed_at,
            },
            None,
            "succeeded",
        )
    delays = retry_delays()
    if attempt_no <= len(delays):
        next_attempt_at = completed_at + timedelta(
            seconds=delays[attempt_no - 1]
        )
        return (
            {
                GRCCallbackDelivery.status: "pending",
                GRCCallbackDelivery.next_attempt_at: next_attempt_at,
                GRCCallbackDelivery.last_error: last_error,
                GRCCallbackDelivery.completed_at: None,
                GRCCallbackDelivery.updated_at: completed_at,
            },
            next_attempt_at,
            "pending",
        )
    return (
        {
            GRCCallbackDelivery.status: "exhausted",
            GRCCallbackDelivery.next_attempt_at: None,
            GRCCallbackDelivery.last_error: last_error,
            GRCCallbackDelivery.completed_at: completed_at,
            GRCCallbackDelivery.updated_at: completed_at,
        },
        None,
        "exhausted",
    )


def _record_attempt_completion(
    claim: GRCDeliveryClaim,
    *,
    completed_at: datetime,
    duration_ms: int,
    timestamp: str,
    response: PinnedHTTPResponse | None,
    error: str | None,
    secret: str | None,
    signature: str | None,
) -> GRCDeliveryResult:
    response_cap = response_body_max_bytes()
    response_status = response.status_code if response is not None else None
    success = response_status is not None and 200 <= response_status < 300
    response_body = _bounded_redacted_text(
        response.body if response is not None else None,
        secret=secret,
        signature=signature,
        maximum_bytes=response_cap,
    )
    raw_error = error
    if raw_error is None and response_status is not None and not success:
        raw_error = f"HTTP {response_status}"
    bounded_error = _bounded_redacted_text(
        raw_error,
        secret=secret,
        signature=signature,
        maximum_bytes=min(response_cap, 2000),
    )
    values, next_attempt_at, status = _completion_values(
        success=success,
        attempt_no=claim.attempt_no,
        completed_at=completed_at,
        last_error=bounded_error,
    )

    db = SessionLocal()
    committed = False
    try:
        delivery = (
            db.query(GRCCallbackDelivery)
            .filter(GRCCallbackDelivery.id == claim.delivery_id)
            .with_for_update()
            .first()
        )
        if delivery is None:
            return GRCDeliveryResult(
                status="superseded",
                attempt_no=claim.attempt_no,
                success=False,
                superseded=True,
                response_status=response_status,
            )
        db.add(
            GRCCallbackAttempt(
                delivery_id=claim.delivery_id,
                attempt_no=claim.attempt_no,
                requested_at=claim.requested_at,
                completed_at=completed_at,
                duration_ms=max(0, duration_ms),
                timestamp_header=timestamp,
                response_status=response_status,
                response_body=response_body,
                error_message=bounded_error,
                success=success,
            )
        )
        changed = (
            db.query(GRCCallbackDelivery)
            .filter(
                GRCCallbackDelivery.id == claim.delivery_id,
                GRCCallbackDelivery.status == "sending",
                GRCCallbackDelivery.attempt_count == claim.attempt_no,
            )
            .update(values, synchronize_session=False)
        )
        db.commit()
        committed = True
        if changed == 0:
            return GRCDeliveryResult(
                status="superseded",
                attempt_no=claim.attempt_no,
                success=False,
                superseded=True,
                response_status=response_status,
            )
        return GRCDeliveryResult(
            status=status,
            attempt_no=claim.attempt_no,
            next_attempt_at=next_attempt_at,
            success=success,
            response_status=response_status,
        )
    finally:
        _close_session(db, rollback=not committed)


def deliver_grc_callback(
    delivery_id: int,
    now: datetime | None = None,
    recovery_lease: dict[str, str] | None = None,
) -> GRCDeliveryResult:
    (
        "Claim, close the DB session, send, then persist in a fresh "
        "transaction."
    )
    attempt_now = _normalized_now(now)
    claim = claim_grc_delivery_attempt(
        delivery_id,
        now=attempt_now,
        recovery_lease=recovery_lease,
    )
    if claim is None:
        return GRCDeliveryResult(status="not_claimed", attempt_no=0)

    timestamp = _timestamp_header(attempt_now)
    response: PinnedHTTPResponse | None = None
    error: str | None = None
    secret: str | None = None
    signature: str | None = None
    started = time.monotonic()
    try:
        if not isinstance(claim.payload_json, dict) or not claim.payload_hash:
            raise ValueError("Frozen callback payload is missing")
        body_bytes = canonical_payload_bytes(claim.payload_json)
        calculated_hash = payload_hash(body_bytes)
        if not hmac.compare_digest(calculated_hash, claim.payload_hash):
            raise ValueError("Frozen callback payload hash mismatch")

        http_timeout = timeout_seconds()
        evidence_cap = response_body_max_bytes()
        deadline = time.monotonic() + http_timeout
        target = validate_delivery_callback_url(
            claim.callback_url,
            allow_private_network=claim.allow_private_network,
            deadline=deadline,
        )
        secret = decrypt_grc_secret(claim.secret_ciphertext)
        signature = sign_callback(
            secret=secret,
            app_id=claim.app_id,
            timestamp=timestamp,
            body_bytes=body_bytes,
        )
        response = post_pinned_json(
            target,
            body_bytes=body_bytes,
            headers={
                "Content-Type": "application/json",
                "X-LianSec-AppId": claim.app_id,
                "X-LianSec-Timestamp": timestamp,
                "X-LianSec-Sign": signature,
                # Retain protocol aliases for existing callback receivers.
                "X-LianSec-AppId": claim.app_id,
                "X-LianSec-Timestamp": timestamp,
                "X-LianSec-Sign": signature,
            },
            timeout_seconds=http_timeout,
            response_body_max_bytes=evidence_cap,
            redaction_values=(secret, signature),
            deadline=deadline,
        )
    except Exception as exc:
        error = str(exc) or type(exc).__name__
    duration_ms = int((time.monotonic() - started) * 1000)
    completed_at = attempt_now if now is not None else _normalized_now()
    try:
        return _record_attempt_completion(
            claim,
            completed_at=completed_at,
            duration_ms=duration_ms,
            timestamp=timestamp,
            response=response,
            error=error,
            secret=secret,
            signature=signature,
        )
    finally:
        secret = None
        signature = None
