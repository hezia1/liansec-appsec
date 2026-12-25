"""PR Gate — evaluate scan results against project policy."""

import logging

import httpx

from backend.services.service_url import normalize_service_url as _normalize_service_url
from backend.core.config import config

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _scan_url(scan_id: int = 0) -> str:
    from backend.core.config import get_setting

    service_url = _normalize_service_url(get_setting("service_url", "") or "")
    if service_url and scan_id:
        return f"{service_url}/scans/{scan_id}"
    return service_url


async def evaluate_pr_gate(scan_task, findings: list[dict], policy) -> dict:
    """Evaluate findings against project scan policy.

    Returns:
        {passed: bool, reason: str, findings_above_threshold: int}
    """
    if not policy or not policy.severity_threshold:
        return {"passed": True, "reason": "No policy threshold configured", "findings_above_threshold": 0}

    threshold_level = SEVERITY_ORDER.get(policy.severity_threshold.upper(), 2)

    # Count findings at or above threshold (exclude suppressed/accepted)
    above = 0
    for f in findings:
        if isinstance(f, dict):
            sev = f.get("severity", "MEDIUM").upper()
            status = f.get("status", "open")
        else:
            sev = (f.severity or "MEDIUM").upper()
            status = getattr(f, "status", "open") or "open"

        if status in ("suppressed", "accepted_risk"):
            continue
        if SEVERITY_ORDER.get(sev, 2) <= threshold_level:
            above += 1

    # Check max findings limit
    max_findings = policy.max_findings_before_block
    if max_findings is not None and above > max_findings:
        return {
            "passed": False,
            "reason": f"{above} findings at or above {policy.severity_threshold} (limit: {max_findings})",
            "findings_above_threshold": above,
        }

    if above > 0 and max_findings is None:
        # If no max set, any finding above threshold blocks
        return {
            "passed": False,
            "reason": f"{above} findings at or above {policy.severity_threshold}",
            "findings_above_threshold": above,
        }

    return {"passed": True, "reason": "All checks passed", "findings_above_threshold": above}


async def set_build_status(scan_task, passed: bool, description: str) -> bool:
    """Set build status on the PR's commit in Bitbucket/GitLab."""
    if not scan_task.commit_sha:
        return True

    pr_source = scan_task.pr_source or ""

    if pr_source == "bitbucket":
        return await _set_bitbucket_build_status(
            scan_task.commit_sha,
            passed,
            description,
            scan_task.id,
        )
    elif pr_source == "gitlab":
        project = scan_task.project
        gitlab_project_id = project.gitlab_project_id if project else None
        if gitlab_project_id:
            return await _set_gitlab_commit_status(
                gitlab_project_id,
                scan_task.commit_sha,
                passed,
                description,
            )
    elif pr_source == "github":
        project = scan_task.project
        github_owner = project.github_owner if project else None
        github_repo = project.github_repo if project else None
        if github_owner and github_repo:
            return await _set_github_check_run(
                github_owner, github_repo, scan_task.commit_sha,
                passed, description, scan_task.id,
            )
    return False


async def _set_bitbucket_build_status(
    commit_sha: str,
    passed: bool,
    description: str,
    scan_id: int = 0,
) -> bool:
    """POST build status to Bitbucket."""
    from backend.core.config import get_setting

    bb_base = get_setting("bitbucket_base_url", "") or config.BITBUCKET_BASE_URL
    bb_username = get_setting("bitbucket_username", "") or config.BITBUCKET_USERNAME
    bb_token = get_setting("bitbucket_token", "") or config.BITBUCKET_TOKEN
    if not bb_base or not bb_token:
        return False

    api_url = f"{bb_base}/rest/build-status/1.0/commits/{commit_sha}"
    build_url = _scan_url(scan_id) or bb_base
    payload = {
        "state": "SUCCESSFUL" if passed else "FAILED",
        "key": "security-scan",
        "name": "Security Scan Gate",
        "url": build_url,
        "description": description[:255],
    }
    headers = {}
    auth = (bb_username, bb_token) if bb_username else None
    if not auth:
        headers["Authorization"] = f"Bearer {bb_token}"

    try:
        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            resp = await client.post(api_url, json=payload, headers=headers, auth=auth)
            if resp.status_code >= 400:
                logger.warning(f"Bitbucket build status for {commit_sha[:8]}: {resp.status_code} {resp.text[:200]}")
                return False
            else:
                logger.info(f"Bitbucket build status for {commit_sha[:8]}: {resp.status_code}")
                return True
    except Exception as e:
        logger.error(f"Failed to set Bitbucket build status: {e}")
    return False


async def _set_gitlab_commit_status(
    project_id: int,
    commit_sha: str,
    passed: bool,
    description: str,
) -> bool:
    """POST commit status to GitLab."""
    from backend.core.config import get_setting

    gl_base = get_setting("gitlab_base_url", "") or config.GITLAB_BASE_URL
    gl_token = get_setting("gitlab_token", "") or config.GITLAB_TOKEN
    if not gl_base or not gl_token:
        return False

    url = f"{gl_base}/api/v4/projects/{project_id}/statuses/{commit_sha}"
    payload = {
        "state": "success" if passed else "failed",
        "name": "security-scan",
        "description": description[:255],
    }
    headers = {"PRIVATE-TOKEN": gl_token}

    try:
        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            resp = await client.post(url, json=payload, headers=headers)
            logger.info(f"GitLab commit status for {commit_sha[:8]}: {resp.status_code}")
            return 200 <= resp.status_code < 300
    except Exception as e:
        logger.error(f"Failed to set GitLab commit status: {e}")
    return False


async def _set_github_check_run(
    owner: str, repo: str, commit_sha: str,
    passed: bool, description: str, scan_id: int = 0,
) -> bool:
    """POST check run to GitHub Checks API. Falls back to commit status if 403."""
    from backend.core.config import get_setting

    token = get_setting("github_token", "")
    if not token:
        return False

    base_url = get_setting("github_base_url", "https://api.github.com")
    scan_url = _scan_url(scan_id)
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
    }

    # Try Checks API first (requires checks:write permission)
    check_url = f"{base_url}/repos/{owner}/{repo}/check-runs"
    payload = {
        "name": "LianSec Security Scan",
        "head_sha": commit_sha,
        "status": "completed",
        "conclusion": "success" if passed else "failure",
        "output": {
            "title": "Security Scan Results",
            "summary": description[:65535],
        },
    }
    if scan_url:
        payload["details_url"] = scan_url

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(check_url, json=payload, headers=headers)
            if resp.status_code in (200, 201):
                logger.info(f"GitHub check run for {commit_sha[:8]}: {resp.status_code}")
                return True
            if resp.status_code == 403:
                logger.warning("GitHub Checks API 403, falling back to commit status")
            else:
                logger.warning(f"GitHub check run failed ({resp.status_code}): {resp.text[:200]}")
    except Exception as e:
        logger.error(f"GitHub check run error: {e}")

    # Fallback: commit status API
    status_url = f"{base_url}/repos/{owner}/{repo}/statuses/{commit_sha}"
    status_payload = {
        "state": "success" if passed else "failure",
        "context": "security-scan",
        "description": description[:140],
    }
    if scan_url:
        status_payload["target_url"] = scan_url

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(status_url, json=status_payload, headers=headers)
            logger.info(f"GitHub commit status for {commit_sha[:8]}: {resp.status_code}")
            return 200 <= resp.status_code < 300
    except Exception as e:
        logger.error(f"GitHub commit status error: {e}")
    return False
