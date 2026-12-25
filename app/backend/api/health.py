"""Enhanced health check endpoint."""

import logging
import os
import time

from fastapi import APIRouter

logger = logging.getLogger(__name__)
router = APIRouter(tags=["health"])

_start_time = time.time()


@router.get("/health")
async def health_check():
    """Enhanced health check: DB + Redis + AI service."""
    status = "healthy"
    checks = {}

    # DB check
    try:
        from backend.core.database import SessionLocal
        db = SessionLocal()
        try:
            db.execute(__import__("sqlalchemy").text("SELECT 1"))
            checks["db"] = "ok"
        finally:
            db.close()
    except Exception as e:
        checks["db"] = f"error: {e}"
        status = "degraded"

    # Redis check
    try:
        import redis
        from backend.core.celery_app import CELERY_BROKER_URL
        r = redis.from_url(CELERY_BROKER_URL, socket_timeout=2)
        r.ping()
        checks["redis"] = "ok"
    except ImportError:
        checks["redis"] = "disabled"
    except Exception:
        checks["redis"] = "unavailable"

    # Readiness is configuration-only: a health probe must never invoke a paid model.
    from backend.core.ai_runtime import ai_state
    checks["ai_service"] = ai_state()["status"]

    return {
        "status": status,
        **checks,
        "version": os.environ.get("LIANSEC_VERSION", "dev"),
        "uptime_seconds": int(time.time() - _start_time),
    }
