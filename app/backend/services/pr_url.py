"""PR URL parsing and notification target helpers."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import unquote, urlparse


@dataclass(frozen=True)
class ParsedPRUrl:
    pr_url: str
    pr_source: str
    pr_id: str
    notify: dict


def _path_segments(pr_url: str) -> tuple[str, list[str]]:
    url = (pr_url or "").strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("Unsupported PR URL")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Unsupported PR URL")
    segments = [unquote(part) for part in parsed.path.split("/") if part]
    if any(
        ord(char) < 32 or ord(char) == 127
        for segment in segments
        for char in segment
    ):
        raise ValueError("Unsupported PR URL")
    return url, segments


def parse_pr_url(pr_url: str) -> ParsedPRUrl:
    """Parse a PR/MR browser URL into the existing notify config shape."""
    url, segments = _path_segments(pr_url)

    if (
        len(segments) >= 6
        and segments[0] == "projects"
        and segments[2] == "repos"
        and segments[4] == "pull-requests"
    ):
        project_key = segments[1]
        repo_slug = segments[3]
        pr_id = segments[5]
        if project_key and repo_slug and pr_id:
            return ParsedPRUrl(
                pr_url=url,
                pr_source="bitbucket",
                pr_id=pr_id,
                notify={
                    "bitbucket_pr": {
                        "project_key": project_key,
                        "repo_slug": repo_slug,
                        "pr_id": pr_id,
                    }
                },
            )

    if len(segments) >= 4 and segments[2] == "pull":
        owner = segments[0]
        repo = segments[1]
        pr_number = segments[3]
        if owner and repo and pr_number:
            return ParsedPRUrl(
                pr_url=url,
                pr_source="github",
                pr_id=pr_number,
                notify={
                    "github_pr": {
                        "owner": owner,
                        "repo": repo,
                        "pr_number": pr_number,
                    }
                },
            )

    try:
        marker = segments.index("-")
        if segments[marker + 1] == "merge_requests":
            mr_iid = segments[marker + 2]
            if mr_iid:
                return ParsedPRUrl(
                    pr_url=url,
                    pr_source="gitlab",
                    pr_id=mr_iid,
                    notify={},
                )
    except (ValueError, IndexError):
        pass

    raise ValueError("Unsupported PR URL")


def notify_config_for_project(parsed: ParsedPRUrl, project=None) -> dict:
    """Resolve a parsed PR URL into a comment target."""
    if parsed.notify:
        return parsed.notify
    if parsed.pr_source == "gitlab" and project is not None:
        project_id = getattr(project, "gitlab_project_id", None)
        if project_id:
            return {
                "gitlab_mr": {
                    "project_id": int(project_id),
                    "mr_iid": parsed.pr_id,
                }
            }
    return {}
