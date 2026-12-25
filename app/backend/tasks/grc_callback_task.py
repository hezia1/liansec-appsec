"""Celery delivery wrapper and durable recovery for GRC callbacks."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_

from backend.core.celery_app import celery_app
from backend.core.config import get_setting
from backend.core.database import SessionLocal
from backend.db.models import GRCCallbackDelivery
from backend.services.grc_callback import (
    deliver_grc_callback,
    finalize_grc_group,
    stale_seconds,
)


logger = logging.getLogger(__name__)


def _normalized_now(value: datetime | None = None) -> datetime:
    current = value or datetime.utcnow()
    if current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    return current


@celery_app.task(bind=True, name="grc_callback.deliver")
def deliver_grc_callback_task(
    self,
    delivery_id: int,
    recovery_lease: dict[str, str] | None = None,
):
    """Run one persisted attempt and schedule only its persisted retry ETA."""
    result = (
        deliver_grc_callback(delivery_id)
        if recovery_lease is None
        else deliver_grc_callback(
            delivery_id,
            recovery_lease=recovery_lease,
        )
    )
    if result.next_attempt_at is not None:
        self.apply_async((delivery_id,), eta=result.next_attempt_at)
    return result.as_dict()


def notify_grc_group_terminal(group_id: str | None) -> None:
    (
        "Finalize and queue one terminal group without affecting lane "
        "outcomes."
    )
    if not group_id:
        return
    try:
        delivery_id = finalize_grc_group(group_id)
        if delivery_id is not None:
            deliver_grc_callback_task.delay(delivery_id)
    except Exception:
        logger.exception(
            "GRC group finalization failed: group_id=%s",
            group_id,
        )


def _recovery_batch_size() -> int:
    raw = get_setting("grc_callback_recovery_batch_size", "100")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return 100
    return value if 1 <= value <= 1000 else 100


def _recovery_candidate_snapshot(
    now: datetime,
) -> tuple[list[str], list[int], list[int]]:
    """Read state-specific indexed candidate pages before any queue I/O."""
    stale_before = now - timedelta(seconds=stale_seconds())
    batch_size = _recovery_batch_size()
    db = SessionLocal()
    try:
        waiting = [
            str(row.group_id)
            for row in (
                db.query(GRCCallbackDelivery.group_id)
                .filter(GRCCallbackDelivery.status == "waiting")
                .order_by(
                    GRCCallbackDelivery.updated_at,
                    GRCCallbackDelivery.id,
                )
                .limit(batch_size)
                .all()
            )
        ]
        due = [
            int(row.id)
            for row in (
                db.query(GRCCallbackDelivery.id)
                .filter(
                    GRCCallbackDelivery.status == "pending",
                    or_(
                        GRCCallbackDelivery.next_attempt_at.is_(None),
                        GRCCallbackDelivery.next_attempt_at <= now,
                    ),
                )
                .order_by(
                    GRCCallbackDelivery.next_attempt_at,
                    GRCCallbackDelivery.id,
                )
                .limit(batch_size)
                .all()
            )
        ]
        stale = [
            int(row.id)
            for row in (
                db.query(GRCCallbackDelivery.id)
                .filter(
                    GRCCallbackDelivery.status == "sending",
                    or_(
                        GRCCallbackDelivery.updated_at.is_(None),
                        GRCCallbackDelivery.updated_at <= stale_before,
                    ),
                )
                .order_by(
                    GRCCallbackDelivery.updated_at,
                    GRCCallbackDelivery.id,
                )
                .limit(batch_size)
                .all()
            )
        ]
        return waiting, due, stale
    finally:
        db.close()


def _lease_recovered_delivery(
    delivery_id: int,
    *,
    state: str,
    now: datetime,
) -> dict[str, str] | None:
    """CAS a queue-publication lease without consuming an HTTP attempt."""
    stale_before = now - timedelta(seconds=stale_seconds())
    lease_until = now + timedelta(seconds=stale_seconds())
    db = SessionLocal()
    try:
        query = db.query(GRCCallbackDelivery).filter(
            GRCCallbackDelivery.id == delivery_id
        )
        if state == "pending":
            query = query.filter(
                GRCCallbackDelivery.status == "pending",
                or_(
                    GRCCallbackDelivery.next_attempt_at.is_(None),
                    GRCCallbackDelivery.next_attempt_at <= now,
                ),
            )
            values = {
                GRCCallbackDelivery.next_attempt_at: lease_until,
                GRCCallbackDelivery.updated_at: now,
            }
        elif state == "sending":
            query = query.filter(
                GRCCallbackDelivery.status == "sending",
                or_(
                    GRCCallbackDelivery.updated_at.is_(None),
                    GRCCallbackDelivery.updated_at <= stale_before,
                ),
            )
            values = {GRCCallbackDelivery.updated_at: now}
        else:
            raise ValueError(f"Unsupported GRC recovery lease state: {state}")
        changed = query.update(values, synchronize_session=False)
        if changed != 1:
            db.rollback()
            return None
        db.commit()
        return {
            "state": state,
            "leased_at": now.isoformat(),
            "lease_until": lease_until.isoformat(),
        }
    finally:
        db.close()


def _touch_waiting_delivery(group_id: str, now: datetime) -> None:
    """Rotate a non-terminal group through the bounded waiting page."""
    db = SessionLocal()
    try:
        db.query(GRCCallbackDelivery).filter(
            GRCCallbackDelivery.group_id == group_id,
            GRCCallbackDelivery.status == "waiting",
        ).update(
            {GRCCallbackDelivery.updated_at: now},
            synchronize_session=False,
        )
        db.commit()
    finally:
        db.close()


def _dispatch_recovered(
    delivery_id: int,
    *,
    reason: str,
    state: str,
    now: datetime,
) -> bool:
    lease = _lease_recovered_delivery(
        delivery_id,
        state=state,
        now=now,
    )
    if lease is None:
        return False
    try:
        deliver_grc_callback_task.delay(delivery_id, lease)
        return True
    except Exception:
        logger.exception(
            "GRC callback recovery dispatch failed: delivery_id=%s reason=%s",
            delivery_id,
            reason,
        )
        return False


def recover_grc_callback_deliveries(
    now: datetime | None = None,
) -> dict[str, int]:
    """Finalize waiting groups and dispatch due/stale rows without HTTP I/O."""
    recovery_now = _normalized_now(now)
    waiting_groups, due_ids, stale_ids = _recovery_candidate_snapshot(
        recovery_now
    )
    counts = {
        "waiting_finalized": 0,
        "waiting_unchanged": 0,
        "due_dispatched": 0,
        "stale_dispatched": 0,
    }

    for group_id in waiting_groups:
        try:
            delivery_id = finalize_grc_group(group_id, now=recovery_now)
        except Exception:
            logger.exception(
                "GRC callback waiting recovery failed: group_id=%s",
                group_id,
            )
            counts["waiting_unchanged"] += 1
            try:
                _touch_waiting_delivery(group_id, recovery_now)
            except Exception:
                logger.exception(
                    "GRC callback waiting recovery touch failed: "
                    "group_id=%s",
                    group_id,
                )
            continue
        if delivery_id is None:
            counts["waiting_unchanged"] += 1
            _touch_waiting_delivery(group_id, recovery_now)
            continue
        counts["waiting_finalized"] += 1
        _dispatch_recovered(
            delivery_id,
            reason="waiting_finalized",
            state="pending",
            now=recovery_now,
        )

    for delivery_id in due_ids:
        if _dispatch_recovered(
            delivery_id,
            reason="due_pending",
            state="pending",
            now=recovery_now,
        ):
            counts["due_dispatched"] += 1

    for delivery_id in stale_ids:
        if _dispatch_recovered(
            delivery_id,
            reason="stale_sending",
            state="sending",
            now=recovery_now,
        ):
            counts["stale_dispatched"] += 1

    return counts
