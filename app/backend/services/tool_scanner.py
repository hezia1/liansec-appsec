"""Traditional tool-based security scanner — uses ToolPlugin native execution.

Replaces the previous Docker-in-Docker approach. Tools (semgrep, gitleaks,
syft, grype) are installed directly in the worker container.
"""

import asyncio
import logging
import threading
from dataclasses import dataclass, field

from backend.core.config import config

logger = logging.getLogger(__name__)

_SEMGREP_DIAGNOSTIC_LOCK = threading.Lock()


@dataclass
class ToolScanResult:
    success: bool
    tool_name: str
    findings: list = field(default_factory=list)
    error: str | None = None
    raw_output: str | None = None
    diagnostic: dict = field(default_factory=dict)


def run_tool_scan(
    workspace_dir: str,
    tool_types: list[str] | None = None,
    language: str | None = None,
    timeout: int | None = None,
    diagnostic_context: dict | None = None,
    languages: list[str] | None = None,
) -> list[ToolScanResult]:
    """Run traditional security tools via ToolPlugin.

    Args:
        workspace_dir: Project directory to scan
        tool_types: Tools to run (semgrep, gitleaks, sca). None = all.
        language: Programming language (used for semgrep rule selection)
        timeout: Timeout in seconds per tool
        diagnostic_context: Optional scan diagnostic persistence context

    Returns:
        List of ToolScanResult, one per tool
    """
    from backend.tools import register_default_plugins
    register_default_plugins()

    if tool_types is None:
        tool_types = ["semgrep", "gitleaks"]

    scan_timeout = timeout or config.SCAN_TIMEOUT_SECONDS
    results = []

    loop = asyncio.new_event_loop()
    try:
        for tool_name in tool_types:
            result = _run_single_tool(
                loop,
                tool_name,
                workspace_dir,
                language,
                scan_timeout,
                diagnostic_context=diagnostic_context,
                languages=languages,
            )
            results.append(result)
    finally:
        loop.close()

    return results


def _run_single_tool(
    loop: asyncio.AbstractEventLoop,
    tool_name: str,
    workspace_dir: str,
    language: str,
    timeout: int,
    diagnostic_context: dict | None = None,
    languages: list[str] | None = None,
) -> ToolScanResult:
    """Run a single tool via ToolPlugin."""
    from backend.tools import tool_registry

    # "sca" is a virtual tool that runs grype (and optionally syft)
    actual_name = "grype" if tool_name == "sca" else tool_name
    plugin = tool_registry.get(actual_name)

    if not plugin:
        return ToolScanResult(
            success=False,
            tool_name=tool_name,
            error=f"Unknown tool: {tool_name} (not registered)",
        )

    if not plugin.is_available():
        if actual_name == "semgrep" and diagnostic_context:
            _record_semgrep_diagnostic(
                diagnostic_context,
                level="error",
                message="Semgrep unavailable",
                data={
                    "phase": "unavailable",
                    "language": language,
                    "timeout": timeout,
                    "error": f"{tool_name} not installed in worker container",
                },
            )
        return ToolScanResult(
            success=False,
            tool_name=tool_name,
            error=f"{tool_name} not installed in worker container",
        )

    try:
        tool_config = {"timeout": timeout, "language": language}
        if languages is not None:
            tool_config["languages"] = languages
        if actual_name == "semgrep" and diagnostic_context:
            _record_semgrep_diagnostic(
                diagnostic_context,
                message="Semgrep scan started",
                data={
                    "phase": "start",
                    "language": language,
                    "timeout": timeout,
                },
            )
        if actual_name == "semgrep":
            with _SEMGREP_DIAGNOSTIC_LOCK:
                findings = loop.run_until_complete(
                    plugin.scan(workspace_dir, config=tool_config),
                )
                diagnostic = getattr(plugin, "last_diagnostic", None) or {}
        else:
            findings = loop.run_until_complete(
                plugin.scan(workspace_dir, config=tool_config),
            )
            diagnostic = {}

        if actual_name == "semgrep" and diagnostic_context:
            message = "Semgrep scan completed"
            if diagnostic.get("timed_out"):
                message = "Semgrep scan timed out"
            elif diagnostic.get("failed"):
                message = "Semgrep scan failed"
            _record_semgrep_diagnostic(
                diagnostic_context,
                level=(
                    "error"
                    if diagnostic.get("failed") or diagnostic.get("timed_out")
                    else "info"
                ),
                message=message,
                data={"phase": "complete", **diagnostic},
            )

        # Ensure each finding has correct source
        source = tool_name if tool_name != "sca" else "grype"
        for f in findings:
            f.setdefault("source", source)

        logger.info(f"Tool {tool_name}: {len(findings)} findings")
        return ToolScanResult(
            success=not (diagnostic.get("failed") or diagnostic.get("timed_out")),
            tool_name=tool_name,
            findings=findings,
            diagnostic=diagnostic,
            error=diagnostic.get("error") if diagnostic.get("failed") else ("Tool timed out" if diagnostic.get("timed_out") else None),
        )
    except Exception as e:
        logger.error(f"Tool {tool_name} failed: {e}", exc_info=True)
        if actual_name == "semgrep" and diagnostic_context:
            _record_semgrep_diagnostic(
                diagnostic_context,
                level="error",
                message="Semgrep scan failed",
                data={"phase": "error", "error": str(e)},
            )
        return ToolScanResult(
            success=False,
            tool_name=tool_name,
            error=str(e),
        )


def _record_semgrep_diagnostic(
    diagnostic_context: dict,
    *,
    message: str,
    data: dict,
    level: str = "info",
) -> None:
    """Best-effort Semgrep diagnostic event recording."""
    try:
        db = diagnostic_context.get("db")
        task_id = diagnostic_context.get("task_id")
        if db is None or task_id is None:
            return

        from backend.services.scan_diagnostics import record_scan_diagnostic

        record_scan_diagnostic(
            db,
            task_type="scan",
            task_id=int(task_id),
            project_id=diagnostic_context.get("project_id"),
            stage="sast_semgrep",
            tool="semgrep",
            level=level,
            message=message,
            data=data,
        )
    except Exception as exc:
        logger.warning(
            "semgrep_diagnostic.record_failed error=%s",
            type(exc).__name__,
        )
