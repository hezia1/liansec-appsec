"""Request meta redaction for the platform observability sink (line A).

Invariant #7: redact ``body`` + ``query_params`` + ``headers`` + ``path``.
Hard rules:
* Authorization / Cookie / X-API-Key headers are NEVER stored.
* SENSITIVE_KEYS from settings.py + a local extension are masked everywhere.
* ``/api/auth/login`` and ``/api/license/activate`` bodies are dropped wholesale.
* ``/api/settings`` body keeps the key NAMES but masks every value.
* ``/api/webhooks/{platform}/{secret}/...`` masks path segment 4.
* ``brief_message`` is ``f"{type(exc).__name__}: {str(exc)[:200]}"`` — no
  ``repr(exc)`` and no traceback (CWE-532; ORM IntegrityError args may carry
  bound parameters such as password hashes).
"""

from __future__ import annotations

import re
from typing import Any, Dict, Mapping, Optional

# Reuse settings.py SENSITIVE_KEYS as the seed list.
try:
    from backend.api.settings import SENSITIVE_KEYS as _SETTINGS_SENSITIVE
except Exception:  # pragma: no cover - defensive: settings imports during tests
    _SETTINGS_SENSITIVE = set()

# Local extensions for credentials / tokens not covered by settings.py.
_EXTRA_SENSITIVE = {
    "password",
    "old_password",
    "new_password",
    "license_key",
    "jwt_secret",
    "refresh_token",
    "access_token",
    "authorization",
    "cookie",
    "maven_repo_credentials",
    "session",
    "token",
    "secret",
    "api_key",
    "apikey",
}

SENSITIVE_KEYS_LC = {k.lower() for k in _SETTINGS_SENSITIVE} | _EXTRA_SENSITIVE

# Headers that must NEVER be persisted.
_BLOCKED_HEADERS = {"authorization", "cookie", "x-api-key", "set-cookie"}

# Body fully discarded — keep only the path placeholder.
_BODY_DROP_PATHS = {
    "/api/auth/login",
    "/api/license/activate",
}

# Query parameters are also dropped for these paths — login / license-activate
# may carry credentials or keys in the query string (M-2 fix).
_QUERY_DROP_PATHS = _BODY_DROP_PATHS

# Body keeps key names but masks every value.
_BODY_MASK_VALUE_PATHS = {
    "/api/settings",
}

_MASK = "***"

# Standalone provider tokens can appear in operator prose without a sensitive
# key label. Keep minimum lengths and provider-specific prefixes conservative
# so ordinary paths, prose, and hashes are not mistaken for credentials.
_STANDALONE_TOKEN_PATTERNS = (
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"), "gh*_***"),
    (
        re.compile(
            r"\bgithub_pat_[A-Za-z0-9]{20,}_[A-Za-z0-9]{20,}\b"
        ),
        "github_pat_***",
    ),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{24,}\b"), "sk_***"),
    (
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\."
            r"[A-Za-z0-9_-]{8,}\."
            r"[A-Za-z0-9_-]{8,}\b"
        ),
        _MASK,
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), _MASK),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{32,}\b"), "sk-***"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "glpat-***"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "npm_***"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}\b"), "pypi-***"),
    (re.compile(r"\bvxg_[A-Za-z0-9_-]{16,}\b"), "vxg_***"),
)

# Chat tool output and streaming deltas are untrusted, fragmented text. Keep
# their historical lower threshold explicit instead of weakening the global
# diagnostic redactor and masking ordinary source identifiers.
_AGGRESSIVE_STANDALONE_TOKEN_PATTERNS = (
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"), "sk-***"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{8,}\b"), "gh*_***"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}\b"), "github_pat_***"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{8,}\b"), "glpat-***"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{8,}\b"), "npm_***"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{8,}\b"), "pypi-***"),
    (re.compile(r"\bvxg_[A-Za-z0-9_-]{16,}\b"), "vxg_***"),
)

# Words that contain a sensitive substring ("key"/"auth"/"sig") but are
# NOT credentials — explicit allowlist to avoid false-positives from the
# aggressive substring match below (H-1 fix).
_SENSITIVE_ALLOWLIST = {
    "keyword",
    "keywords",
    "keyboard",
    "authority",
    "authoring",
    "author",
    "authored",
    "authors",
}


def _is_sensitive_key(key: str) -> bool:
    """Return True if a dict key matches any sensitive blocklist entry."""
    if not isinstance(key, str):
        return False
    k = key.lower()
    if k in _SENSITIVE_ALLOWLIST:
        return False
    if k in SENSITIVE_KEYS_LC:
        return True
    # Substring matching for *_token / *_secret / *_password / *_key / etc.
    # H-1: added key / session / auth / sig / signature to cover query param
    # names that previously landed unredacted (?key=, ?signing_key=,
    # ?session=, ?auth=, ?sig=, ?signature=).
    for needle in (
        "password",
        "secret",
        "token",
        "api_key",
        "apikey",
        "license_key",
        "key",
        "session",
        "auth",
        "sig",
        "signature",
    ):
        if needle in k:
            return True
    return False


def redact_json_leaves(obj: Any) -> Any:
    """Recursively redact sensitive leaves in an arbitrary JSON-like value.

    Used by callers that persist user-authored JSON blobs (e.g. ``audit_logs.details``)
    and need to mask credential-bearing fields without losing structural context.
    """
    if isinstance(obj, dict):
        setting_key = obj.get("key")
        if isinstance(setting_key, str) and _is_sensitive_key(setting_key) and "value" in obj:
            return {
                k: (_MASK if k == "value" else redact_json_leaves(v))
                for k, v in obj.items()
            }
        return {k: (_MASK if _is_sensitive_key(k) else redact_json_leaves(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_json_leaves(v) for v in obj]
    return obj


def redact_text(value: str) -> str:
    """Redact common credential patterns from unstructured diagnostic text."""
    if not isinstance(value, str):
        return str(value) if value is not None else ""

    redacted = value
    # URL userinfo, e.g. https://user:pass@example.com/path
    redacted = re.sub(
        r"(?P<scheme>https?://)[^/\s:@]+:[^@\s/]+@",
        r"\g<scheme>***:***@",
        redacted,
        flags=re.IGNORECASE,
    )
    # Authorization header fragments commonly echoed by CLI tools.
    redacted = re.sub(
        r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+",
        r"\1 ***",
        redacted,
        flags=re.IGNORECASE,
    )
    for pattern, replacement in _STANDALONE_TOKEN_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    for key in SENSITIVE_KEYS_LC:
        key_pattern = re.escape(key).replace("_", r"[\s_-]*")
        redacted = re.sub(
            rf'((?:\\+)?"{key_pattern}(?:\\+)?"\s*:\s*(?:\\+)?")[^"\\]*(?=(?:\\+)?")',
            r"\1***",
            redacted,
            flags=re.IGNORECASE,
        )
        redacted = re.sub(
            rf'("{key_pattern}"\s*:\s*)"[^"]*"',
            r'\1"***"',
            redacted,
            flags=re.IGNORECASE,
        )
        redacted = re.sub(
            rf"('{key_pattern}'\s*:\s*)'[^']*'",
            r"\1'***'",
            redacted,
            flags=re.IGNORECASE,
        )
        redacted = re.sub(
            rf"({key_pattern}\s*[=:]\s*)[^\s\"',;]+",
            r"\1***",
            redacted,
            flags=re.IGNORECASE,
        )
        redacted = re.sub(
            rf"({key_pattern}\s*[=:]\s*)\"[^\"]*\"",
            r'\1"***"',
            redacted,
            flags=re.IGNORECASE,
        )
        redacted = re.sub(
            rf"({key_pattern}\s*[=:]\s*)'[^']*'",
            r"\1'***'",
            redacted,
            flags=re.IGNORECASE,
        )
    generic_secret_key_pattern = (
        r"[A-Za-z0-9_.-]*(?:api[\s_-]*key|secret|token|password)[A-Za-z0-9_.-]*"
    )
    redacted = re.sub(
        rf'((?:\\+)?"{generic_secret_key_pattern}(?:\\+)?"\s*:\s*(?:\\+)?")[^"\\]*(?=(?:\\+)?")',
        r"\1***",
        redacted,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        rf'("{generic_secret_key_pattern}"\s*:\s*)"[^"]*"',
        r'\1"***"',
        redacted,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        rf"({generic_secret_key_pattern}\s*[=:]\s*)[^\s\"',;]+",
        r"\1***",
        redacted,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        rf"({generic_secret_key_pattern}\s*[=:]\s*)\"[^\"]*\"",
        r'\1"***"',
        redacted,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        rf"({generic_secret_key_pattern}\s*[=:]\s*)'[^']*'",
        r"\1'***'",
        redacted,
        flags=re.IGNORECASE,
    )
    return redacted


def redact_text_with_aggressive_tokens(value: str) -> str:
    """Redact short token-like fragments in untrusted stream/log text."""
    redacted = redact_text(value)
    for pattern, replacement in _AGGRESSIVE_STANDALONE_TOKEN_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


_SENSITIVE_ARG_FLAGS = {
    "access-token",
    "api-key",
    "apikey",
    "auth",
    "authorization",
    "bearer-token",
    "key",
    "license-key",
    "password",
    "passwd",
    "secret",
    "session",
    "sig",
    "signature",
    "token",
}


def redact_command_args(command: list[str]) -> list[str]:
    """Redact command arguments, including split flag/value secret forms."""
    redacted: list[str] = []
    redact_next = False
    for part in command:
        text = str(part)
        if redact_next:
            redacted.append(_MASK)
            redact_next = False
            continue

        safe_text = redact_text(text)
        redacted.append(safe_text)

        normalized = text.strip().lower().replace("_", "-")
        if "=" in normalized:
            continue
        flag = normalized.lstrip("-")
        if normalized.startswith("-") and (
            flag in _SENSITIVE_ARG_FLAGS or _is_sensitive_key(flag)
        ):
            redact_next = True
    return redacted


def _redact_value(key: str, value: Any) -> Any:
    if _is_sensitive_key(key):
        return _MASK
    if isinstance(value, dict):
        return {k: _redact_value(k, v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(key, v) for v in value]
    return value


def _redact_dict(d: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    if d is None:
        return None
    return {k: _redact_value(k, v) for k, v in d.items()}


def _redact_settings_body(d: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """Settings: keep key names but mask every leaf value."""
    if d is None:
        return None

    def _walk(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: _walk(val) for k, val in v.items()}
        if isinstance(v, list):
            return [_walk(x) for x in v]
        return _MASK

    return {k: _walk(v) for k, v in d.items()}


def _mask_webhook_path(path: str) -> str:
    """Mask segment-4 in webhook URLs.

    Covers both ``/api/webhooks/{platform}/{secret}/...`` (canonical, mounted
    API prefix) and ``/webhook/{platform}/{secret}/...`` (singular alias that
    ``main.py`` license middleware also exempts — M-5 fix).
    """
    if path.startswith("/api/webhooks/"):
        segments = path.split("/")
        # ['', 'api', 'webhooks', '{platform}', '{secret}', ...]
        if len(segments) >= 5 and segments[4]:
            segments[4] = _MASK
        return "/".join(segments)
    if path.startswith("/webhook/") or path.startswith("/webhooks/"):
        segments = path.split("/")
        # ['', 'webhook(s)', '{platform}', '{secret}', ...]
        if len(segments) >= 4 and segments[3]:
            segments[3] = _MASK
        return "/".join(segments)
    return path


def _redact_headers(headers: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    if headers is None:
        return None
    out: Dict[str, Any] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in _BLOCKED_HEADERS:
            continue
        if _is_sensitive_key(k):
            out[k] = _MASK
        else:
            out[k] = v
    return out


def redact_meta(
    path: str,
    body: Optional[Mapping[str, Any]],
    query_params: Optional[Mapping[str, Any]],
    headers: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Redact a request's meta fields. Always returns a serialisable dict."""
    safe_path = _mask_webhook_path(path or "")

    # Body strategy depends on path.
    if path in _BODY_DROP_PATHS:
        safe_body: Any = None
    elif path in _BODY_MASK_VALUE_PATHS:
        safe_body = _redact_settings_body(body) if isinstance(body, Mapping) else None
    else:
        safe_body = _redact_dict(body) if isinstance(body, Mapping) else body

    # M-2: on login / license-activate, drop query params wholesale too —
    # the whole request surface may carry credentials, not just the body.
    if path in _QUERY_DROP_PATHS:
        safe_query: Any = {}
    else:
        safe_query = _redact_dict(query_params)
    safe_headers = _redact_headers(headers)

    return {
        "path": safe_path,
        "body": safe_body,
        "query": safe_query,
        "headers": safe_headers,
    }


def brief_message(exc: BaseException) -> str:
    """Compact, redaction-friendly exception message.

    Invariant #7: NO ``repr(exc)`` and no full ``str(exc)`` when the exception
    carries multiple positional args — ORM exceptions (``IntegrityError``,
    ``StatementError``) stash bound parameters, including password hashes, in
    ``exc.args[1:]``. Only the first arg (the human-readable statement) is
    considered safe, and we still cap at 200 characters.
    """
    try:
        args = getattr(exc, "args", None) or ()
        if args:
            first = args[0]
            if isinstance(first, str):
                msg = first
            else:
                # Non-string first arg — fall back to class name only.
                msg = ""
        else:
            msg = ""
    except Exception:
        msg = "<unprintable exception>"
    return f"{type(exc).__name__}: {msg[:200]}"
