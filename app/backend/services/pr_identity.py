"""PR webhook identity normalization helpers."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

MAX_IDENTITY_TEXT = 200
MAX_URL_TEXT = 500
MAX_LINK_DEPTH = 50


def _text(value: Any, *, limit: int = MAX_IDENTITY_TEXT) -> str | None:
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:limit]


def _url_text(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return None
    text = str(value).strip()
    if not text:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        return None
    text = text[:MAX_URL_TEXT]
    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return text


def _first_link(value: Any) -> str | None:
    pending: list[Any] = [value]
    seen: set[int] = set()
    steps = 0
    while pending and steps < MAX_LINK_DEPTH:
        steps += 1
        current = pending.pop()
        if isinstance(current, str):
            return _url_text(current)
        if isinstance(current, list):
            marker = id(current)
            if marker in seen:
                continue
            seen.add(marker)
            if current:
                pending.append(current[0])
            continue
        if isinstance(current, dict):
            marker = id(current)
            if marker in seen:
                continue
            seen.add(marker)
            href_value = current.get("href")
            href = _url_text(href_value)
            if href:
                return href
            if href_value is not None and _text(href_value, limit=MAX_URL_TEXT):
                return None
            if current.get("self") is not None:
                pending.append(current.get("self"))
            links = current.get("links")
            if isinstance(links, dict):
                pending.append(links.get("self"))
    return None


def _empty_user() -> dict[str, str | None]:
    return {
        "username": None,
        "display_name": None,
        "email": None,
        "web_url": None,
    }


def _bitbucket_user(user: Any) -> dict[str, str | None]:
    if not isinstance(user, dict):
        return _empty_user()
    username = _text(user.get("name"))
    display_name = _text(user.get("displayName")) or username
    return {
        "username": username,
        "display_name": display_name,
        "email": _text(user.get("emailAddress")),
        "web_url": _first_link(user.get("links")),
    }


def _github_user(user: Any) -> dict[str, str | None]:
    if not isinstance(user, dict):
        return _empty_user()
    username = _text(user.get("login"))
    display_name = _text(user.get("name")) or username
    return {
        "username": username,
        "display_name": display_name,
        "email": _text(user.get("email")),
        "web_url": _first_link(user.get("html_url")),
    }


def _gitlab_user(user: Any) -> dict[str, str | None]:
    if not isinstance(user, dict):
        return _empty_user()
    username = _text(user.get("username"))
    display_name = _text(user.get("name")) or username
    return {
        "username": username,
        "display_name": display_name,
        "email": _text(user.get("email")),
        "web_url": _first_link(user.get("web_url")),
    }


def _repository(
    project_key: Any,
    repo_slug: Any,
    full_name: Any = None,
) -> dict[str, str | None]:
    project_key_text = _text(project_key)
    repo_slug_text = _text(repo_slug)
    full_name_text = _text(full_name)
    if not full_name_text and project_key_text and repo_slug_text:
        full_name_text = _text(f"{project_key_text}/{repo_slug_text}")
    return {
        "project_key": project_key_text,
        "repo_slug": repo_slug_text,
        "full_name": full_name_text,
    }


def normalize_bitbucket_pr_identity(body: Any) -> dict[str, Any]:
    body_dict = body if isinstance(body, dict) else {}
    pull_request = body_dict.get("pullRequest")
    if not isinstance(pull_request, dict):
        pull_request = {}
    from_ref = pull_request.get("fromRef")
    if not isinstance(from_ref, dict):
        from_ref = {}
    to_ref = pull_request.get("toRef")
    if not isinstance(to_ref, dict):
        to_ref = {}
    repository = from_ref.get("repository")
    if not isinstance(repository, dict):
        repository = (
            to_ref.get("repository")
            if isinstance(to_ref.get("repository"), dict)
            else {}
        )
    project = repository.get("project")
    if not isinstance(project, dict):
        project = {}
    event_key = _text(body_dict.get("eventKey") or body_dict.get("event_key"))
    action_map = {
        "pr:opened": "opened",
        "pr:from_ref_updated": "update",
    }
    author = pull_request.get("author")
    if not isinstance(author, dict):
        author = {}
    return {
        "provider": "bitbucket",
        "event_key": event_key,
        "action": action_map.get(event_key, event_key),
        "pr_id": _text(pull_request.get("id")),
        "pr_url": _first_link(pull_request.get("links")),
        "source_branch": _text(from_ref.get("displayId") or from_ref.get("id")),
        "target_branch": _text(to_ref.get("displayId") or to_ref.get("id")),
        "commit_sha": _text(from_ref.get("latestCommit")),
        "repository": _repository(project.get("key"), repository.get("slug")),
        "actor": _bitbucket_user(body_dict.get("actor")),
        "author": _bitbucket_user(author.get("user")),
    }


def normalize_github_pr_identity(body: Any) -> dict[str, Any]:
    body_dict = body if isinstance(body, dict) else {}
    pull_request = body_dict.get("pull_request")
    if not isinstance(pull_request, dict):
        pull_request = {}
    head = pull_request.get("head")
    if not isinstance(head, dict):
        head = {}
    base = pull_request.get("base")
    if not isinstance(base, dict):
        base = {}
    repository = body_dict.get("repository")
    if not isinstance(repository, dict):
        repository = {}
    owner = repository.get("owner")
    if not isinstance(owner, dict):
        owner = {}
    return {
        "provider": "github",
        "event_key": "pull_request",
        "action": _text(body_dict.get("action")),
        "pr_id": _text(pull_request.get("number")),
        "pr_url": _first_link(pull_request.get("html_url")),
        "source_branch": _text(head.get("ref")),
        "target_branch": _text(base.get("ref")),
        "commit_sha": _text(head.get("sha")),
        "repository": _repository(
            owner.get("login") or owner.get("name"),
            repository.get("name"),
            repository.get("full_name"),
        ),
        "actor": _github_user(body_dict.get("sender")),
        "author": _github_user(pull_request.get("user")),
    }


def normalize_gitlab_pr_identity(body: Any) -> dict[str, Any]:
    body_dict = body if isinstance(body, dict) else {}
    object_attributes = body_dict.get("object_attributes")
    if not isinstance(object_attributes, dict):
        object_attributes = {}
    project = body_dict.get("project")
    if not isinstance(project, dict):
        project = {}
    full_name = _text(project.get("path_with_namespace"))
    namespace = _text(project.get("namespace"))
    repo_slug = _text(project.get("path"))
    if full_name and "/" in full_name:
        namespace, repo_slug = full_name.rsplit("/", 1)
    action = _text(object_attributes.get("action"))
    author = object_attributes.get("author")
    if not isinstance(author, dict) and action in {"open", "reopen"}:
        author = body_dict.get("user")
    last_commit = object_attributes.get("last_commit")
    if not isinstance(last_commit, dict):
        last_commit = {}
    return {
        "provider": "gitlab",
        "event_key": "merge_request",
        "action": action,
        "pr_id": _text(object_attributes.get("iid")),
        "pr_url": _first_link(object_attributes.get("url")),
        "source_branch": _text(object_attributes.get("source_branch")),
        "target_branch": _text(object_attributes.get("target_branch")),
        "commit_sha": _text(last_commit.get("id")),
        "repository": _repository(namespace, repo_slug, full_name),
        "actor": _gitlab_user(body_dict.get("user")),
        "author": _gitlab_user(author),
    }


def pr_identity_from_scan_config(scan_config: Any) -> dict[str, Any] | None:
    config = scan_config
    if isinstance(scan_config, str):
        try:
            config = json.loads(scan_config)
        except json.JSONDecodeError:
            return None
    if not isinstance(config, dict):
        return None
    pr_identity = config.get("pr_identity")
    if isinstance(pr_identity, dict):
        return pr_identity
    notify = config.get("notify")
    if isinstance(notify, dict) and isinstance(notify.get("pr_identity"), dict):
        return notify["pr_identity"]
    return None
