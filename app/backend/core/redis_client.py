"""Redis event bus for real-time vuln test streaming.

Channels:
    vuln_test:{test_id}:events   — harness events (pub/sub)
    vuln_test:{test_id}:guidance — human guidance messages (pub/sub)
    vuln_test:{test_id}:log      — persisted event log (Redis list, for replay)
"""

import json
import logging
from typing import AsyncIterator, Optional

logger = logging.getLogger(__name__)

# Async Redis (redis-py >= 4.2 supports asyncio natively)
_async_redis = None


def _get_redis_url() -> str:
    from backend.core.config import config
    return config.REDIS_URL


def get_sync_redis():
    """Get a synchronous Redis client."""
    import redis
    return redis.from_url(_get_redis_url(), socket_timeout=5, decode_responses=True)


async def get_async_redis():
    """Get an async Redis client (lazy singleton)."""
    global _async_redis
    if _async_redis is None:
        try:
            import redis.asyncio as aioredis
            _async_redis = aioredis.from_url(
                _get_redis_url(), decode_responses=True, socket_timeout=5
            )
        except ImportError:
            logger.warning("redis.asyncio not available, async Redis disabled")
            return None
    return _async_redis


# Channel helpers
def _events_channel(test_id: int) -> str:
    return f"vuln_test:{test_id}:events"


def _guidance_channel(test_id: int) -> str:
    return f"vuln_test:{test_id}:guidance"


def _log_key(test_id: int) -> str:
    return f"vuln_test:{test_id}:log"


def _event_counter_key(test_id: int) -> str:
    return f"vuln_test:{test_id}:event_counter"


def _strategy_key(test_id: int) -> str:
    return f"vuln_test:{test_id}:strategy"


class RedisEventBus:
    """Publish and subscribe to vuln test events via Redis pub/sub.

    Usage (publisher — in Celery worker):
        bus = RedisEventBus(test_id=42)
        bus.publish_event(event_dict)

    Usage (subscriber — in SSE endpoint):
        bus = RedisEventBus(test_id=42)
        async for event in bus.subscribe_events():
            yield f"data: {json.dumps(event)}\\n\\n"
    """

    def __init__(self, test_id: int):
        self.test_id = test_id
        self._events_ch = _events_channel(test_id)
        self._guidance_ch = _guidance_channel(test_id)
        self._log_key = _log_key(test_id)

    # ------------------------------------------------------------------
    # Publishing (sync — for use in Celery workers)
    # ------------------------------------------------------------------

    def publish_event(self, event: dict):
        """Publish an event to Redis pub/sub and persist to log list.

        Injects a unique ``event_id`` so consumers can detect duplicates across
        SSE reconnections (the log replay + pub/sub double-delivery problem).
        """
        try:
            r = get_sync_redis()
            # Assign a monotonically increasing event_id for deduplication
            event_id = r.incr(_event_counter_key(self.test_id))
            event["event_id"] = event_id
            payload = json.dumps(event, ensure_ascii=False, default=str)
            r.publish(self._events_ch, payload)
            # Also persist to list for replay (TTL: 24h)
            r.rpush(self._log_key, payload)
            r.expire(self._log_key, 86400)
            r.expire(_event_counter_key(self.test_id), 86400)
        except Exception as e:
            logger.warning(f"Failed to publish event for test {self.test_id}: {e}")

    def publish_guidance(self, message: str):
        """Publish a human guidance message."""
        try:
            r = get_sync_redis()
            payload = json.dumps({"guidance": message}, ensure_ascii=False)
            return int(r.publish(self._guidance_ch, payload))
        except Exception as e:
            logger.warning(f"Failed to publish guidance for test {self.test_id}: {e}")
            raise

    def publish_strategy_tree(self, tree_dict: dict):
        """Persist the current strategy tree snapshot to a dedicated Redis key."""
        try:
            r = get_sync_redis()
            payload = json.dumps(tree_dict, ensure_ascii=False, default=str)
            r.set(_strategy_key(self.test_id), payload, ex=86400)
        except Exception as e:
            logger.warning(f"Failed to persist strategy tree for test {self.test_id}: {e}")

    def get_strategy_tree(self) -> dict | None:
        """Retrieve the latest strategy tree snapshot, or None if unavailable."""
        try:
            r = get_sync_redis()
            raw = r.get(_strategy_key(self.test_id))
            if raw:
                return json.loads(raw)
        except Exception:
            pass
        return None

    # ------------------------------------------------------------------
    # Subscribing (async — for use in FastAPI SSE endpoints)
    # ------------------------------------------------------------------

    async def subscribe_events(self) -> AsyncIterator[dict]:
        """Subscribe to events via async Redis pub/sub.

        Yields event dicts. Stops when a 'complete' or 'error' event is received,
        or when the connection drops.

        Deduplication: events carry a monotonically-increasing ``event_id``.
        After replaying the log we skip pub/sub messages whose ``event_id``
        was already replayed, so the consumer never sees the same event twice.
        """
        import asyncio
        import redis.asyncio as aioredis

        # Dedicated connection WITHOUT socket_timeout for long-lived pub/sub
        pubsub_redis = aioredis.from_url(
            _get_redis_url(), decode_responses=True, socket_timeout=None
        )
        pubsub = pubsub_redis.pubsub()
        await pubsub.subscribe(self._events_ch)

        # Highest event_id delivered during log replay — skip pub/sub dupes
        max_replayed_id = 0

        try:
            # First replay any existing events from the log (catch up)
            try:
                sync_r = get_sync_redis()
                raw_events = sync_r.lrange(self._log_key, 0, -1)
                for raw in raw_events:
                    try:
                        event = json.loads(raw)
                        yield event
                        eid = event.get("event_id")
                        if isinstance(eid, (int, float)) and eid > max_replayed_id:
                            max_replayed_id = eid
                        if event.get("type") == "complete":
                            return
                    except (json.JSONDecodeError, TypeError):
                        continue
            except Exception:
                pass

            # Then listen for live events via pub/sub
            idle_seconds = 0
            while idle_seconds < 300:  # 5 min guard
                # Drain all buffered messages in a tight loop (no blocking)
                got_any = False
                while True:
                    msg = await pubsub.get_message(
                        ignore_subscribe_messages=True, timeout=0.01
                    )
                    if msg is None:
                        break
                    if msg["type"] != "message":
                        continue
                    try:
                        event = json.loads(msg["data"])
                    except (json.JSONDecodeError, TypeError):
                        continue

                    # Skip events whose event_id we already delivered during log replay
                    eid = event.get("event_id")
                    if isinstance(eid, (int, float)) and eid <= max_replayed_id:
                        continue

                    got_any = True
                    idle_seconds = 0
                    yield event

                    if event.get("type") == "complete":
                        return

                if got_any:
                    continue

                # Nothing in buffer — short sleep then retry
                await asyncio.sleep(0.2)
                idle_seconds += 0.2

            # Timed out
            yield {"type": "error", "data": {"error": "Stream timeout (no events for 5 minutes)"}}
        finally:
            await pubsub.unsubscribe(self._events_ch)
            await pubsub.close()
            await pubsub_redis.close()

    async def subscribe_guidance(self) -> AsyncIterator[str]:
        """Subscribe to human guidance messages."""
        import redis.asyncio as aioredis

        # Dedicated connection WITHOUT socket_timeout for long-lived pub/sub
        pubsub_redis = aioredis.from_url(
            _get_redis_url(), decode_responses=True, socket_timeout=None
        )
        pubsub = pubsub_redis.pubsub()
        await pubsub.subscribe(self._guidance_ch)

        try:
            async for message in pubsub.listen():
                if message["type"] != "message":
                    continue
                try:
                    data = json.loads(message["data"])
                    yield data.get("guidance", "")
                except (json.JSONDecodeError, TypeError):
                    continue
        finally:
            await pubsub.unsubscribe(self._guidance_ch)
            await pubsub.close()
            await pubsub_redis.close()

    # ------------------------------------------------------------------
    # Log replay (for /execution-log endpoint)
    # ------------------------------------------------------------------

    def get_event_log(self, start: int = 0, end: int = -1) -> list[dict]:
        """Get persisted event log from Redis list."""
        try:
            r = get_sync_redis()
            raw_events = r.lrange(self._log_key, start, end)
            return [json.loads(e) for e in raw_events]
        except Exception as e:
            logger.warning(f"Failed to get event log for test {self.test_id}: {e}")
            return []

    def clear_log(self):
        """Clear the event log, counter, and strategy tree for a test."""
        try:
            r = get_sync_redis()
            r.delete(self._log_key, _event_counter_key(self.test_id), _strategy_key(self.test_id))
        except Exception:
            pass
