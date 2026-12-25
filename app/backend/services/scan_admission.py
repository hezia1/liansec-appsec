"""Transactional serialization for the global scan-capacity invariant."""

from sqlalchemy import text
from sqlalchemy.orm import Session


GLOBAL_SCAN_ADMISSION_LOCK_KEY = 836_220_184


def acquire_global_scan_admission(db: Session) -> None:
    """Serialize COUNT-to-task-create admission transactions on PostgreSQL."""
    bind = db.get_bind() if hasattr(db, "get_bind") else db.bind
    if not bind or bind.dialect.name != "postgresql":
        return
    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": GLOBAL_SCAN_ADMISSION_LOCK_KEY},
    )
