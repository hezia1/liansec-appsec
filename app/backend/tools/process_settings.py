"""Shared bounds and redaction for local tool processes."""
from backend.core.config import get_setting
from backend.core.redact import redact_command_args, redact_text


def _bounded_int(
    value,
    default: str,
    *,
    minimum: int = 1,
    maximum: int = 3600,
) -> int:
    """Parse an integer timeout and keep it in an operationally safe range."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return int(default)
    if parsed < minimum:
        return int(default)
    if maximum is not None and parsed > maximum:
        return maximum
    return parsed


def _setting_int(
    key: str,
    default: str,
    *,
    minimum: int = 1,
    maximum: int = 3600,
) -> int:
    """Read a bounded integer setting with a safe fallback."""
    return _bounded_int(
        get_setting(key, default),
        default,
        minimum=minimum,
        maximum=maximum,
    )


def _subprocess_diagnostic(
    command: list[str],
    timeout: int | float,
    proc=None,
    *,
    stdout: str | bytes | None = None,
    stderr: str | bytes | None = None,
    timed_out: bool = False,
) -> dict:
    """Build JSON-safe subprocess diagnostics."""
    stdout = getattr(proc, "stdout", stdout) or ""
    stderr = getattr(proc, "stderr", stderr) or ""
    if isinstance(stdout, bytes):
        stdout = stdout.decode(errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode(errors="replace")
    return {
        "command": redact_command_args(command),
        "timeout": timeout,
        "return_code": getattr(proc, "returncode", None),
        "stdout_length": len(stdout),
        "stderr_length": len(stderr),
        "stderr_tail": redact_text(stderr[-4000:]) if stderr else "",
        "timed_out": timed_out,
    }
