"""Rate limiter using Redis sliding window (with thread-safe in-memory fallback)."""

import logging
import threading
import time
import uuid
from collections import defaultdict
from typing import Optional

from fastapi import HTTPException, Request

from backend.core.config import config

logger = logging.getLogger(__name__)

# Thread-safe in-memory fallback with bounded key eviction
_memory_lock = threading.Lock()
_memory_store: dict[str, list[float]] = defaultdict(list)
_MEMORY_MAX_KEYS = 4096


def _get_redis():
    """Return shared pooled Redis client, or None if unavailable."""
    try:
        from backend.core.redis_client import get_redis_client
        return get_redis_client()
    except Exception:
        return None


def check_rate_limit(key: str, max_requests: int, window_seconds: int = 3600) -> tuple[bool, int]:
    """Check if request is within rate limit.

    Returns:
        (allowed: bool, retry_after_seconds: int)
    """
    r = _get_redis()
    if r is not None:
        try:
            return _check_redis(r, key, max_requests, window_seconds)
        except Exception:
            pass
    return _check_memory(key, max_requests, window_seconds)


def _check_redis(r, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
    """Redis sliding window counter using unique member IDs."""
    now = time.time()
    member = f"{now}:{uuid.uuid4().hex}"
    pipe = r.pipeline()
    pipe.zremrangebyscore(key, 0, now - window_seconds)
    pipe.zadd(key, {member: now})
    pipe.zcard(key)
    pipe.expire(key, window_seconds)
    results = pipe.execute()
    count = results[2]

    if count > max_requests:
        r.zrem(key, member)
        oldest = r.zrange(key, 0, 0, withscores=True)
        retry_after = int(oldest[0][1] + window_seconds - now) if oldest else window_seconds
        return False, max(retry_after, 1)

    return True, 0


def _check_memory(key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
    """Thread-safe in-memory sliding window fallback with eviction."""
    now = time.time()
    cutoff = now - window_seconds

    with _memory_lock:
        entries = [t for t in _memory_store.get(key, ()) if t > cutoff]
        if len(entries) >= max_requests:
            _memory_store[key] = entries
            oldest = entries[0] if entries else now
            retry_after = int(oldest + window_seconds - now)
            return False, max(retry_after, 1)

        entries.append(now)
        _memory_store[key] = entries

        # Periodic eviction to keep memory bounded under high cardinality
        if len(_memory_store) > _MEMORY_MAX_KEYS:
            stale_keys = [k for k, vals in _memory_store.items() if not vals or vals[-1] <= cutoff]
            for stale_key in stale_keys:
                _memory_store.pop(stale_key, None)

    return True, 0


def rate_limit_scan(project_id: int, user_id: Optional[int] = None):
    """Check rate limits for scan creation. Raises 429 if exceeded."""
    project_limit = int(
        config.__class__.RATE_LIMIT_PROJECT_SCANS_PER_HOUR
        if hasattr(config, "RATE_LIMIT_PROJECT_SCANS_PER_HOUR")
        else 10
    )
    user_limit = int(
        config.__class__.RATE_LIMIT_USER_SCANS_PER_HOUR
        if hasattr(config, "RATE_LIMIT_USER_SCANS_PER_HOUR")
        else 20
    )

    # Project rate limit
    allowed, retry = check_rate_limit(f"ratelimit:project:{project_id}", project_limit, 3600)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded for project (max {project_limit} scans/hour). Retry after {retry}s.",
            headers={"Retry-After": str(retry)},
        )

    # User rate limit
    if user_id:
        allowed, retry = check_rate_limit(f"ratelimit:user:{user_id}", user_limit, 3600)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded for user (max {user_limit} scans/hour). Retry after {retry}s.",
                headers={"Retry-After": str(retry)},
            )
