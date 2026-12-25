import logging
import os
import time

from sqlalchemy import String, create_engine, event
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker, DeclarativeBase

from backend.core.config import config, get_setting

logger = logging.getLogger(__name__)

DB_RETRY_MAX_ATTEMPTS_SETTING = "worker_db_retry_max_attempts"
DB_RETRY_BASE_DELAY_SETTING = "worker_db_retry_base_delay_seconds"
DEFAULT_DB_RETRY_MAX_ATTEMPTS = 3
DEFAULT_DB_RETRY_BASE_DELAY_SECONDS = 0.5
DB_RETRY_UNSAFE_EXTERNAL_SIDE_EFFECT_ATTR = (
    "_db_retry_external_side_effect_unsafe"
)
DB_RETRY_EMITTED_EXTERNAL_SIDE_EFFECT_ATTR = (
    "_db_retry_external_side_effect_emitted"
)

TRANSIENT_POSTGRES_CONNECTION_SQLSTATES = {
    "57P01",  # admin_shutdown
    "57P02",  # crash_shutdown
    "57P03",  # cannot_connect_now (startup/shutdown/recovery)
}

connect_args = {}
engine_kwargs = {"echo": False}

_db_url = config.get_database_url()


def _int_env(name: str, default: int) -> int:
    value = os.getenv(name)
    if not value:
        return default
    try:
        parsed = int(value)
    except ValueError:
        logger.warning(
            "Invalid integer for %s=%r, using default %s", name, value, default
        )
        return default
    if parsed < 0:
        logger.warning(
            "Invalid negative integer for %s=%r, using default %s",
            name,
            value,
            default,
        )
        return default
    return parsed


if _db_url.startswith("sqlite"):
    connect_args["check_same_thread"] = False
else:
    # PostgreSQL connection pool settings
    pool_size = _int_env("DB_POOL_SIZE", 10)
    max_overflow = _int_env("DB_POOL_MAX_OVERFLOW", 20)
    pool_timeout = _int_env("DB_POOL_TIMEOUT", 30)
    pool_recycle = _int_env("DB_POOL_RECYCLE_SECONDS", 300)
    logger.info(
        "Database pool config: pool_size=%s max_overflow=%s "
        "pool_timeout=%s pool_recycle=%s",
        pool_size,
        max_overflow,
        pool_timeout,
        pool_recycle,
    )
    engine_kwargs.update(
        {
            "pool_size": pool_size,
            "max_overflow": max_overflow,
            "pool_timeout": pool_timeout,
            "pool_pre_ping": True,  # auto-reconnect on stale connections
            "pool_recycle": pool_recycle,
            "pool_reset_on_return": "rollback",
        }
    )

engine = create_engine(_db_url, connect_args=connect_args, **engine_kwargs)

if _db_url.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _configure_sqlite_pragmas(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

SessionLocal = sessionmaker(bind=engine)


class Base(DeclarativeBase):
    pass


def _coerce_retry_attempts(value) -> int:
    try:
        attempts = int(value)
    except (TypeError, ValueError):
        logger.warning(
            "Invalid %s=%r, using default %s",
            DB_RETRY_MAX_ATTEMPTS_SETTING,
            value,
            DEFAULT_DB_RETRY_MAX_ATTEMPTS,
        )
        return DEFAULT_DB_RETRY_MAX_ATTEMPTS
    if attempts < 1:
        logger.warning(
            "Invalid %s=%r, using minimum 1",
            DB_RETRY_MAX_ATTEMPTS_SETTING,
            value,
        )
        return 1
    return attempts


def _coerce_retry_base_delay(value) -> float:
    try:
        delay = float(value)
    except (TypeError, ValueError):
        logger.warning(
            "Invalid %s=%r, using default %s",
            DB_RETRY_BASE_DELAY_SETTING,
            value,
            DEFAULT_DB_RETRY_BASE_DELAY_SECONDS,
        )
        return DEFAULT_DB_RETRY_BASE_DELAY_SECONDS
    if delay < 0:
        logger.warning(
            "Invalid %s=%r, using minimum 0",
            DB_RETRY_BASE_DELAY_SETTING,
            value,
        )
        return 0.0
    return delay


def _sqlstate_from_exception(exc: OperationalError) -> str | None:
    original = getattr(exc, "orig", None)
    for attr in ("pgcode", "sqlstate"):
        sqlstate = getattr(original, attr, None)
        if sqlstate:
            return str(sqlstate)
    diag = getattr(original, "diag", None)
    sqlstate = getattr(diag, "sqlstate", None)
    if sqlstate:
        return str(sqlstate)
    return None


def is_transient_connection_error(exc: OperationalError) -> bool:
    """Return True only for retry-safe transient connection failures."""
    if getattr(exc, "connection_invalidated", False):
        return True

    sqlstate = _sqlstate_from_exception(exc)
    if not sqlstate:
        return False
    return (
        sqlstate.startswith("08")
        or sqlstate in TRANSIENT_POSTGRES_CONNECTION_SQLSTATES
    )


def mark_db_retry_unsafe(operation):
    """Mark an operation as unsafe for DB retry after external side effects."""
    setattr(operation, DB_RETRY_UNSAFE_EXTERNAL_SIDE_EFFECT_ATTR, True)
    return operation


def mark_db_retry_external_side_effect_emitted(operation):
    """Mark that an operation already emitted an external side effect."""
    setattr(operation, DB_RETRY_EMITTED_EXTERNAL_SIDE_EFFECT_ATTR, True)
    return operation


def _operation_may_have_external_side_effect(operation) -> bool:
    return bool(
        getattr(operation, DB_RETRY_UNSAFE_EXTERNAL_SIDE_EFFECT_ATTR, False)
        or getattr(
            operation,
            DB_RETRY_EMITTED_EXTERNAL_SIDE_EFFECT_ATTR,
            False,
        )
    )


def run_with_db_retry(session_factory, operation):
    """Run an operation in a fresh DB session.

    Each retry opens a new session from ``session_factory`` after the failed
    context manager exits. Operations marked unsafe are never retried because a
    repeated callback could duplicate an external side effect.
    """
    attempts = _coerce_retry_attempts(
        get_setting(
            DB_RETRY_MAX_ATTEMPTS_SETTING,
            DEFAULT_DB_RETRY_MAX_ATTEMPTS,
        )
    )
    base_delay = _coerce_retry_base_delay(
        get_setting(
            DB_RETRY_BASE_DELAY_SETTING,
            DEFAULT_DB_RETRY_BASE_DELAY_SECONDS,
        )
    )

    for attempt in range(attempts):
        try:
            session_context = session_factory()
        except OperationalError as exc:
            if (
                not is_transient_connection_error(exc)
                or attempt + 1 == attempts
            ):
                raise
            time.sleep(base_delay * (2**attempt))
            continue

        with session_context as db:
            try:
                return operation(db)
            except OperationalError as exc:
                if (
                    not is_transient_connection_error(exc)
                    or _operation_may_have_external_side_effect(operation)
                    or attempt + 1 == attempts
                ):
                    raise
        time.sleep(base_delay * (2**attempt))

    raise RuntimeError("database retry attempts exhausted without raising")


# -----------------------------------------------------------------------------
# Defensive string truncation
# -----------------------------------------------------------------------------
# External tool parsers (semgrep, grype, JFrog PDF, AI models, …) occasionally
# produce values that exceed hard-coded VARCHAR(N) lengths on finding models.
# Previously this raised `StringDataRightTruncation` mid-insert, rolling back
# whole scan and left the task stuck at `running`. We prefer to truncate with a
# loud warning instead of crashing the pipeline: a slightly clipped value is
# far better than losing the entire scan. See docs/pitfalls/database.md.
def _truncate_long_strings(mapper, connection, target):  # noqa: ARG001
    for column in mapper.columns:
        ctype = column.type
        # Only bounded String columns; Text/unlimited String have no `length`.
        if not isinstance(ctype, String):
            continue
        limit = getattr(ctype, "length", None)
        if not limit:
            continue
        value = getattr(target, column.key, None)
        if isinstance(value, str) and len(value) > limit:
            logger.warning(
                "db.truncate table=%s col=%s limit=%d actual=%d value=%r",
                mapper.mapped_table.name,
                column.key,
                limit,
                len(value),
                value[:80] + ("…" if len(value) > 80 else ""),
            )
            setattr(target, column.key, value[:limit])


event.listen(Base, "before_insert", _truncate_long_strings, propagate=True)
event.listen(Base, "before_update", _truncate_long_strings, propagate=True)


def get_db():
    """FastAPI dependency for DB sessions."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
