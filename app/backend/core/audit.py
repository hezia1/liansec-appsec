"""Audit logging for sensitive operations."""

import json
import logging
import functools
from datetime import datetime
from typing import Optional

from backend.core.database import SessionLocal
from backend.core.trace_context import get_trace_id
from backend.db.models import AuditLog

logger = logging.getLogger(__name__)


class AuditLogger:
    """Log sensitive operations to the audit_logs table."""

    def log(
        self,
        action: str,
        user=None,
        resource_type: str = "",
        resource_id: str = "",
        details: dict | None = None,
        request=None,
        success: bool = True,
        trace_id: Optional[str] = None,
    ):
        """Write an audit log entry.

        ``trace_id`` (Phase 2.5) is auto-injected from the current ContextVar
        when the caller does not pass it explicitly. The single funnel here
        means individual call sites do not need to thread the trace id
        through. Explicit callers (background jobs replaying a saved trace)
        can override.
        """
        effective_trace_id = trace_id if trace_id is not None else get_trace_id()
        db = SessionLocal()
        try:
            entry = AuditLog(
                timestamp=datetime.utcnow(),
                user_id=getattr(user, "id", None) if user else None,
                username=getattr(user, "username", "system") if user else "system",
                action=action,
                resource_type=resource_type,
                resource_id=str(resource_id) if resource_id else None,
                details=json.dumps(details) if details else None,
                ip_address=self._get_ip(request),
                user_agent=self._get_ua(request),
                success=success,
                trace_id=effective_trace_id,
            )
            db.add(entry)
            db.commit()
        except Exception as e:
            logger.error(f"Failed to write audit log: {e}")
            db.rollback()
        finally:
            db.close()

    @staticmethod
    def _get_ip(request) -> Optional[str]:
        if not request:
            return None
        # Check X-Forwarded-For first (behind proxy)
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        if hasattr(request, "client") and request.client:
            return request.client.host
        return None

    @staticmethod
    def _get_ua(request) -> Optional[str]:
        if not request:
            return None
        return request.headers.get("user-agent", "")[:500]


# Global singleton
audit_logger = AuditLogger()


def audit(action: str, resource_type: str = ""):
    """Decorator to automatically audit a FastAPI endpoint.

    The decorated function must accept `request` and `user` (from Depends).
    """
    def decorator(func):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            request = kwargs.get("request")
            user = kwargs.get("user")
            resource_id = kwargs.get("id") or kwargs.get("project_id") or kwargs.get("finding_id") or ""
            try:
                result = await func(*args, **kwargs)
                audit_logger.log(
                    action=action,
                    user=user,
                    resource_type=resource_type,
                    resource_id=str(resource_id),
                    request=request,
                    success=True,
                )
                return result
            except Exception as e:
                audit_logger.log(
                    action=action,
                    user=user,
                    resource_type=resource_type,
                    resource_id=str(resource_id),
                    request=request,
                    success=False,
                    details={"error": str(e)},
                )
                raise
        return wrapper
    return decorator
