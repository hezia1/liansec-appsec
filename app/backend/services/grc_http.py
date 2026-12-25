"""Direct, DNS-pinned HTTP transport for GRC callback delivery."""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time

from backend.core.redact import redact_text
from backend.services.grc_callback_config import ValidatedCallbackTarget


_MAX_CAPTURED_RESPONSE_BYTES = 65536
_RESPONSE_READ_CHUNK_BYTES = 8192
_REDACTION_OVERLAP_BYTES = 1024

_AUTHORIZATION_VALUE_RE = re.compile(
    r"(?i)(\bauthorization\s*[:=]\s*)(?:basic|bearer)\s+[^\s,;\r\n]+"
)
_SIGNATURE_VALUE_RE = re.compile(
    r"(?i)([\"']?(?:x[-_][a-z0-9]+[-_]sign(?:ature)?|signature|"
    r"signing[-_]?key|sig)[\"']?\s*[:=]\s*[\"']?)[^\"'\s,;&}\r\n]+"
)
_SENSITIVE_FIELD_PREFIX_RE = re.compile(
    r"(?i)(?P<prefix>[\"']?(?:authorization|cookie|"
    r"x[\s_-]*api[\s_-]*key|x[\s_-]*[a-z0-9]+[\s_-]*sign(?:ature)?|"
    r"signature|signing[\s_-]*key|sig|"
    r"[a-z0-9_.-]*(?:password|secret|token|api[\s_-]*key)"
    r"[a-z0-9_.-]*)[\"']?\s*[:=]\s*)"
)


@dataclass
class _SSLContextBuild:
    done: threading.Event
    customer_ca: str | None = None
    metadata: tuple[int, int, int, int] | None = None
    context: ssl.SSLContext | None = None
    error: Exception | None = None
    retry: bool = False


_SSL_CONTEXT_LOCK = threading.Lock()
_SSL_CONTEXT_CACHE: tuple[
    tuple[str | None, tuple[int, int, int, int] | None],
    ssl.SSLContext,
] | None = None
_SSL_CONTEXT_BUILD: _SSLContextBuild | None = None


@dataclass(frozen=True)
class PinnedHTTPResponse:
    """The bounded response evidence needed by the delivery state machine."""

    status_code: int
    body: bytes


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection whose socket destination is already validated."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        connect_ip: str,
        timeout: float,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._connect_ip, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to an IP while retaining original-host TLS."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        connect_ip: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            context=context,
        )
        self._connect_ip = connect_ip

    def connect(self) -> None:
        pinned_socket = socket.create_connection(
            (self._connect_ip, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = pinned_socket
        try:
            self.sock = self._context.wrap_socket(
                pinned_socket,
                server_hostname=self.host,
            )
        except Exception:
            pinned_socket.close()
            raise


def _redact_sensitive_field_values(value: str) -> str:
    (
        "Mask a sensitive field value even when its quoted value is "
        "incomplete."
    )
    pieces: list[str] = []
    cursor = 0
    while match := _SENSITIVE_FIELD_PREFIX_RE.search(value, cursor):
        pieces.append(value[slice(cursor, match.end())])
        position = match.end()
        if position < len(value) and value[position] in {'"', "'"}:
            quote = value[position]
            pieces.append(quote)
            pieces.append("[REDACTED]")
            position += 1
            escaped = False
            while position < len(value):
                character = value[position]
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == quote:
                    pieces.append(quote)
                    position += 1
                    break
                position += 1
            cursor = position
            continue

        pieces.append("[REDACTED]")
        while position < len(value) and value[position] not in ",;&}\r\n":
            position += 1
        cursor = position
    pieces.append(value[cursor:])
    return "".join(pieces)


def _exact_redaction_variants(
    exact_values: tuple[str, ...],
) -> tuple[str, ...]:
    variants: list[str] = []
    for exact_value in exact_values:
        if not exact_value:
            continue
        candidates = [exact_value]
        for ensure_ascii in (True, False):
            serialized = json.dumps(
                exact_value,
                ensure_ascii=ensure_ascii,
            )
            candidates.append(serialized[1:-1])
        for candidate in candidates:
            if candidate and candidate not in variants:
                variants.append(candidate)
    return tuple(sorted(variants, key=len, reverse=True))


def redact_callback_text(
    value: str,
    *,
    exact_values: tuple[str, ...] = (),
) -> str:
    """Redact callback credentials and signing material from evidence text."""
    redacted = _redact_sensitive_field_values(value)
    redacted = redact_text(redacted)
    redacted = _AUTHORIZATION_VALUE_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _SIGNATURE_VALUE_RE.sub(r"\1[REDACTED]", redacted)
    for exact_value in _exact_redaction_variants(exact_values):
        redacted = redacted.replace(exact_value, "[REDACTED]")
    return redacted


def _redact_exact_bytes(raw: bytes, exact_value: str) -> bytes:
    exact = exact_value.encode("utf-8")
    if not exact:
        return raw
    redacted = raw.replace(exact, b"[REDACTED]")
    maximum_prefix = min(len(exact) - 1, len(redacted))
    for prefix_length in range(maximum_prefix, 0, -1):
        if redacted.endswith(exact[:prefix_length]):
            # The bounded evidence window ended in any non-empty prefix of an
            # exact secret (including a partial UTF-8 code point). Replace the
            # whole suffix before decoding or applying the persistence cap.
            return redacted[:-prefix_length] + b"[REDACTED]"
    return redacted


class _StreamingRedactionBuffer:
    (
        "Hold one bounded evidence window so chunk boundaries cannot leak "
        "keys."
    )

    def __init__(
        self,
        maximum_bytes: int,
        *,
        exact_values: tuple[str, ...],
    ) -> None:
        self.maximum_bytes = min(
            _MAX_CAPTURED_RESPONSE_BYTES,
            max(0, int(maximum_bytes)),
        )
        self.exact_values = exact_values
        # The overlap lets a credential marker or exact secret beginning just
        # before the persisted cap complete before redaction. Network and
        # memory stay bounded by the evidence cap plus this fixed redaction
        # window; incomplete generic values are redacted through buffer end.
        self.read_ceiling = self.maximum_bytes + _REDACTION_OVERLAP_BYTES
        self.raw = bytearray()

    @property
    def remaining(self) -> int:
        return max(0, self.read_ceiling - len(self.raw))

    def feed(self, chunk: bytes) -> None:
        if self.remaining:
            self.raw.extend(chunk[: self.remaining])

    def finish(self) -> bytes:
        if self.maximum_bytes <= 0:
            return b""
        raw = bytes(self.raw)
        for exact_value in _exact_redaction_variants(self.exact_values):
            raw = _redact_exact_bytes(raw, exact_value)
        text = raw.decode("utf-8", errors="replace")
        safe = redact_callback_text(text, exact_values=self.exact_values)
        return safe.encode("utf-8")[: self.maximum_bytes]


def _remaining_seconds(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("GRC callback attempt timed out")
    return remaining


def _apply_remaining_timeout(connection, deadline: float) -> float:
    remaining = _remaining_seconds(deadline)
    connection.timeout = remaining
    active_socket = getattr(connection, "sock", None)
    settimeout = getattr(active_socket, "settimeout", None)
    if callable(settimeout):
        settimeout(remaining)
    return remaining


def _abort_connection(connection) -> None:
    active_socket = getattr(connection, "sock", None)
    shutdown = getattr(active_socket, "shutdown", None)
    if callable(shutdown):
        try:
            shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        connection.close()
    except OSError:
        pass


def _read_redacted_body(
    response,
    *,
    connection,
    deadline: float,
    maximum_bytes: int,
    exact_values: tuple[str, ...],
) -> bytes:
    buffer = _StreamingRedactionBuffer(
        maximum_bytes,
        exact_values=exact_values,
    )
    if buffer.maximum_bytes <= 0:
        return b""

    read_one = getattr(response, "read1", None)
    if not callable(read_one):
        _apply_remaining_timeout(connection, deadline)
        buffer.feed(response.read(buffer.remaining))
        _remaining_seconds(deadline)
        return buffer.finish()

    while buffer.remaining:
        _apply_remaining_timeout(connection, deadline)
        chunk = read_one(min(_RESPONSE_READ_CHUNK_BYTES, buffer.remaining))
        if not chunk:
            break
        buffer.feed(chunk)
    _remaining_seconds(deadline)
    return buffer.finish()


def _customer_ca_metadata(
    customer_ca: str | None,
) -> tuple[int, int, int, int] | None:
    if customer_ca is None:
        return None
    try:
        file_stat = os.stat(customer_ca)
    except OSError:
        return None
    return (
        file_stat.st_dev,
        file_stat.st_ino,
        file_stat.st_size,
        file_stat.st_mtime_ns,
    )


def _sample_customer_ca_generation(
) -> tuple[
    bool,
    str | None,
    tuple[int, int, int, int] | None,
]:
    customer_ca = os.getenv("SSL_CERT_FILE") or None
    try:
        metadata = _customer_ca_metadata(customer_ca)
    except Exception:
        if (os.getenv("SSL_CERT_FILE") or None) != customer_ca:
            return False, customer_ca, None
        raise
    stable = (os.getenv("SSL_CERT_FILE") or None) == customer_ca
    return stable, customer_ca, metadata


def _ssl_context_generation_changed(build: _SSLContextBuild) -> bool:
    stable, customer_ca, metadata = _sample_customer_ca_generation()
    return (
        not stable
        or customer_ca != build.customer_ca
        or metadata != build.metadata
    )


def _complete_ssl_context_build(build: _SSLContextBuild) -> None:
    global _SSL_CONTEXT_BUILD, _SSL_CONTEXT_CACHE
    try:
        stable, build.customer_ca, build.metadata = (
            _sample_customer_ca_generation()
        )
        if not stable:
            build.retry = True
            return
        cache_key = (build.customer_ca, build.metadata)
        with _SSL_CONTEXT_LOCK:
            cached = (
                _SSL_CONTEXT_CACHE[1]
                if _SSL_CONTEXT_CACHE is not None
                and _SSL_CONTEXT_CACHE[0] == cache_key
                else None
            )
        if cached is not None:
            context = cached
        else:
            try:
                context = ssl.create_default_context(cafile=build.customer_ca)
            except Exception as exc:
                if _ssl_context_generation_changed(build):
                    build.retry = True
                else:
                    build.error = exc
                return
        if _ssl_context_generation_changed(build):
            build.retry = True
        else:
            build.context = context
    except Exception as exc:
        build.error = exc
    finally:
        with _SSL_CONTEXT_LOCK:
            if _SSL_CONTEXT_BUILD is build:
                if (
                    build.error is None
                    and not build.retry
                    and build.context is not None
                ):
                    _SSL_CONTEXT_CACHE = (
                        (build.customer_ca, build.metadata),
                        build.context,
                    )
                _SSL_CONTEXT_BUILD = None
            build.done.set()


def _ssl_context_before_deadline(deadline: float) -> ssl.SSLContext:
    """Return one validated cached context without outliving caller budget."""
    global _SSL_CONTEXT_BUILD
    while True:
        _remaining_seconds(deadline)
        start_build = False
        with _SSL_CONTEXT_LOCK:
            build = _SSL_CONTEXT_BUILD
            if build is None:
                build = _SSLContextBuild(done=threading.Event())
                _SSL_CONTEXT_BUILD = build
                start_build = True
        if start_build:
            builder = threading.Thread(
                target=_complete_ssl_context_build,
                args=(build,),
                daemon=True,
            )
            try:
                builder.start()
            except Exception as exc:
                with _SSL_CONTEXT_LOCK:
                    build.error = exc
                    if _SSL_CONTEXT_BUILD is build:
                        _SSL_CONTEXT_BUILD = None
                    build.done.set()
        if not build.done.wait(timeout=_remaining_seconds(deadline)):
            raise TimeoutError("GRC callback attempt timed out")
        if build.error is not None:
            raise build.error
        if build.retry:
            continue
        if build.context is None:
            raise RuntimeError("GRC callback TLS context construction failed")
        return build.context


def _connection(
    target: ValidatedCallbackTarget,
    *,
    connect_ip: str,
    timeout: float,
    context: ssl.SSLContext | None,
):
    if target.scheme == "https":
        if context is None:
            raise ValueError("HTTPS callback requires a verification context")
        return _PinnedHTTPSConnection(
            target.hostname,
            target.port,
            connect_ip=connect_ip,
            timeout=timeout,
            context=context,
        )
    if target.scheme == "http":
        return _PinnedHTTPConnection(
            target.hostname,
            target.port,
            connect_ip=connect_ip,
            timeout=timeout,
        )
    raise ValueError("Unsupported callback URL scheme")


def post_pinned_json(
    target: ValidatedCallbackTarget,
    *,
    body_bytes: bytes,
    headers: dict[str, str],
    timeout_seconds: int,
    response_body_max_bytes: int = _MAX_CAPTURED_RESPONSE_BYTES,
    redaction_values: tuple[str, ...] = (),
    deadline: float | None = None,
) -> PinnedHTTPResponse:
    """POST once, trying only the immutable validated IP set on I/O errors.

    This deliberately uses no URL opener, proxy discovery, redirect handler,
    or hostname resolver. One total timeout budget is shared across the frozen
    addresses, and an HTTP response (including 3xx/4xx/5xx) ends the attempt.
    """
    if not target.validated_ips:
        raise ValueError("Callback target has no validated addresses")
    if timeout_seconds <= 0:
        raise ValueError("Callback timeout must be positive")
    try:
        connect_ips = tuple(
            str(ipaddress.ip_address(value))
            for value in target.validated_ips
        )
    except ValueError as exc:
        raise ValueError(
            "Callback target has an invalid validated IP address"
        ) from exc

    safe_headers = {
        name: value
        for name, value in headers.items()
        if name.lower() != "host"
    }
    if deadline is None:
        deadline = time.monotonic() + timeout_seconds
    else:
        _remaining_seconds(deadline)
    context = (
        _ssl_context_before_deadline(deadline)
        if target.scheme == "https"
        else None
    )
    last_error: Exception | None = None

    for connect_ip in connect_ips:
        try:
            remaining = _remaining_seconds(deadline)
        except TimeoutError as exc:
            last_error = exc
            break
        connection = _connection(
            target,
            connect_ip=connect_ip,
            timeout=remaining,
            context=context,
        )
        deadline_expired = threading.Event()

        def expire_connection(
            active_connection=connection,
            expired=deadline_expired,
        ) -> None:
            expired.set()
            _abort_connection(active_connection)

        watchdog = threading.Timer(remaining, expire_connection)
        watchdog.daemon = True
        watchdog.start()
        try:
            _apply_remaining_timeout(connection, deadline)
            connection.request(
                "POST",
                target.request_target,
                body=body_bytes,
                headers=safe_headers,
            )
            _apply_remaining_timeout(connection, deadline)
            response = connection.getresponse()
            response_body = _read_redacted_body(
                response,
                connection=connection,
                deadline=deadline,
                maximum_bytes=response_body_max_bytes,
                exact_values=tuple(redaction_values),
            )
            _remaining_seconds(deadline)
            return PinnedHTTPResponse(
                status_code=int(response.status),
                body=response_body,
            )
        except (OSError, http.client.HTTPException) as exc:
            if deadline_expired.is_set() or time.monotonic() >= deadline:
                last_error = TimeoutError("GRC callback attempt timed out")
            else:
                last_error = exc
        finally:
            watchdog.cancel()
            connection.close()

        if time.monotonic() >= deadline:
            last_error = TimeoutError("GRC callback attempt timed out")
            break

    if last_error is None:
        raise OSError("GRC callback connection failed")
    raise last_error
