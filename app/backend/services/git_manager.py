"""Git clone and credential management."""

from contextlib import contextmanager
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from typing import Optional

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows host tests
    fcntl = None

from backend.core.config import config, get_setting
from backend.services.workspace_source import preserve_graph_dir

logger = logging.getLogger(__name__)

_WORKSPACE_THREAD_LOCKS: dict[str, threading.Lock] = {}
_WORKSPACE_THREAD_LOCKS_GUARD = threading.Lock()


@contextmanager
def workspace_git_lock(target_dir: str):
    """Serialize mutating git operations on a shared workspace across threads & processes.

    Lock file lives beside ``target_dir`` (not inside it) so re-clone directory swaps
    never unlink or invalidate the active lock.
    """
    abs_target = os.path.abspath(target_dir)
    parent_dir = os.path.dirname(abs_target) or "."
    os.makedirs(parent_dir, exist_ok=True)
    lock_path = os.path.join(parent_dir, f".{os.path.basename(abs_target)}.git.lock")

    with _WORKSPACE_THREAD_LOCKS_GUARD:
        thread_lock = _WORKSPACE_THREAD_LOCKS.setdefault(lock_path, threading.Lock())

    with thread_lock:
        lock_file = None
        try:
            if fcntl is not None:
                lock_file = open(lock_path, "a+", encoding="utf-8")
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            if lock_file is not None:
                try:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    lock_file.close()
                except OSError:
                    pass


def _is_git_head_clean_at(repo_dir: str, target_ref: str) -> bool:
    """Return True if HEAD already equals ``target_ref`` and tracked files are clean."""
    try:
        head = _run_git(repo_dir, ["rev-parse", "HEAD"], timeout=15, error_msg="rev-parse HEAD").stdout.strip()
        want = _run_git(
            repo_dir, ["rev-parse", "--verify", f"{target_ref}^{{commit}}"], timeout=15, error_msg="rev-parse ref"
        ).stdout.strip()
        if not head or head != want:
            return False
        status = _run_git(
            repo_dir, ["status", "--porcelain", "--untracked-files=no"], timeout=15, error_msg="status"
        ).stdout.strip()
        return status == ""
    except Exception:
        return False


def _redact_git_credentials(text: str, auth_url: str = "", safe_url: str = "") -> str:
    redacted = text or ""
    if auth_url and safe_url:
        redacted = redacted.replace(auth_url, safe_url)
    return re.sub(r"(https?://)[^/@\s]+:[^/@\s]+@", r"\1***:***@", redacted)


def clone_repo(
    repo_url: str,
    branch: str | None = None,
    target_dir: str | None = None,
    full_history: bool = False,
    fetch_branches: list[str] | None = None,
    project_name: str | None = None,
    platform: str = "",
) -> str:
    """Clone a git repository.

    Args:
        repo_url: Repository URL
        branch: Branch to checkout
        target_dir: Target directory (auto-generated if None)
        full_history: If True, clone full history (needed for diff/commit comparison)
        fetch_branches: Additional branches to fetch (for cross-branch diff)
        project_name: Project name — if provided, clone to persistent workspace

    Returns:
        Path to cloned directory
    """
    managed_workspace = False
    if not target_dir:
        if project_name:
            target_dir = get_persistent_workspace(project_name)
            managed_workspace = True
        else:
            target_dir = tempfile.mkdtemp(prefix="scan-")
            managed_workspace = True
    else:
        managed_workspace = _is_managed_workspace(target_dir)

    # Serialize concurrent clone/fetch/reset on shared managed workspaces (e.g. simultaneous SAST + SCA)
    with workspace_git_lock(target_dir):
        # If persistent workspace already exists, do git fetch + checkout instead of re-clone
        if os.path.isdir(os.path.join(target_dir, ".git")):
            logger.info(f"Reusing existing workspace: {target_dir}")
            try:
                # If full_history needed but repo was shallow-cloned, unshallow it
                if full_history:
                    shallow_file = os.path.join(target_dir, ".git", "shallow")
                    if os.path.exists(shallow_file):
                        logger.info("Unshallowing repo for full history access...")
                        _run_git(target_dir, ["fetch", "--unshallow"], timeout=300, error_msg="fetch --unshallow")

                _run_git(target_dir, ["fetch", "--all", "--prune"], timeout=120, error_msg="fetch all")
                if branch:
                    if _is_git_head_clean_at(target_dir, f"origin/{branch}"):
                        logger.info(f"Workspace already clean at origin/{branch}; skipping reset")
                    else:
                        # Reset to latest remote branch
                        _run_git(target_dir, ["checkout", branch], timeout=30, error_msg=f"checkout {branch}")
                        _run_git(target_dir, ["reset", "--hard", f"origin/{branch}"], timeout=30, error_msg=f"reset to origin/{branch}")
                if fetch_branches:
                    for fb in fetch_branches:
                        try:
                            _run_git(target_dir, ["fetch", "origin", f"{fb}:{fb}"],
                                     timeout=120, error_msg=f"fetch branch {fb}")
                        except Exception:
                            pass  # Branch may already exist
                # Update timestamp for retention tracking
                _touch_workspace(target_dir)
                return target_dir
            except Exception as e:
                logger.warning(f"Failed to reuse workspace, re-cloning: {e}")
                # Only remove .git dir so non-git content (e.g., uploaded source) is preserved.
                # Full rmtree would destroy user-uploaded code if git fetch fails.
                git_dir = os.path.join(target_dir, ".git")
                if os.path.isdir(git_dir):
                    shutil.rmtree(git_dir, ignore_errors=True)

        replace_non_git_workspace = (
            managed_workspace
            and os.path.isdir(target_dir)
            and not os.path.isdir(os.path.join(target_dir, ".git"))
            and bool(os.listdir(target_dir))
        )

        clone_destination = target_dir
        if replace_non_git_workspace:
            os.makedirs(os.path.dirname(target_dir), exist_ok=True)
            clone_destination = tempfile.mkdtemp(
                prefix=".clone-",
                dir=os.path.dirname(target_dir),
            )

        auth_url = _inject_credentials(repo_url, platform=platform)

        cmd = ["git", "clone"]
        if not full_history:
            cmd.extend(["--depth", "1"])
        if branch:
            cmd.extend(["--branch", branch])
        cmd.extend([auth_url, clone_destination])

        try:
            # Mask credentials in logs
            safe_cmd = cmd.copy()
            safe_cmd[-2] = repo_url  # Show original URL without creds
            logger.info(f"Cloning: {' '.join(safe_cmd)}")

            clone_timeout = int(get_setting("git_clone_timeout", "300"))
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=clone_timeout
            )
            if result.returncode != 0:
                stderr = _redact_git_credentials(result.stderr, auth_url, repo_url)
                raise RuntimeError(f"git clone failed: {stderr}")

            if replace_non_git_workspace:
                logger.info(
                    "Replacing existing non-git workspace after successful clone: %s",
                    target_dir,
                )
                graph_context = preserve_graph_dir(target_dir)
                with graph_context:
                    shutil.rmtree(target_dir)
                    shutil.move(clone_destination, target_dir)

            logger.info(f"Cloned to: {target_dir}")

            # Fetch additional branches if needed (for cross-branch diff)
            if fetch_branches:
                for fb in fetch_branches:
                    _run_git(target_dir, ["fetch", "origin", f"{fb}:{fb}"],
                             timeout=120, error_msg=f"fetch branch {fb}")
                    logger.info(f"Fetched branch: {fb}")

            _touch_workspace(target_dir)
            return target_dir

        except subprocess.TimeoutExpired:
            if clone_destination != target_dir:
                shutil.rmtree(clone_destination, ignore_errors=True)
            cleanup_clone(target_dir)
            raise RuntimeError("git clone timed out")
        except Exception:
            if clone_destination != target_dir:
                shutil.rmtree(clone_destination, ignore_errors=True)
            cleanup_clone(target_dir)
            raise


def get_persistent_workspace(project_name: str) -> str:
    """Get persistent workspace directory for a project."""
    base = os.path.abspath(config.WORKSPACE_BASE_DIR)
    # Sanitize project name for filesystem
    safe_name = "".join(c if c.isalnum() or c in "-_." else "_" for c in project_name)
    workspace = os.path.join(base, safe_name)
    os.makedirs(workspace, exist_ok=True)
    return workspace


def _is_managed_workspace(path: str) -> bool:
    abs_path = os.path.abspath(path)
    managed_roots = [
        os.path.abspath(config.WORKSPACE_BASE_DIR),
        os.path.abspath(tempfile.gettempdir()),
    ]
    for root in managed_roots:
        try:
            if os.path.commonpath([root, abs_path]) == root:
                return True
        except ValueError:
            continue
    return False


def _touch_workspace(workspace_dir: str):
    """Update a marker file to track workspace last-used time."""
    marker = os.path.join(workspace_dir, ".scan_last_used")
    with open(marker, "w") as f:
        from datetime import datetime
        f.write(datetime.utcnow().isoformat())


def cleanup_old_workspaces():
    """Remove workspaces not used within retention period."""
    from datetime import datetime, timedelta

    base = os.path.abspath(config.WORKSPACE_BASE_DIR)
    if not os.path.isdir(base):
        return

    retention = timedelta(days=config.WORKSPACE_RETENTION_DAYS)
    now = datetime.utcnow()
    cleaned = 0

    for name in os.listdir(base):
        ws_path = os.path.join(base, name)
        if not os.path.isdir(ws_path):
            continue
        marker = os.path.join(ws_path, ".scan_last_used")
        try:
            if os.path.exists(marker):
                with open(marker) as f:
                    last_used = datetime.fromisoformat(f.read().strip())
                if now - last_used > retention:
                    shutil.rmtree(ws_path, ignore_errors=True)
                    cleaned += 1
                    logger.info(f"Cleaned expired workspace: {name}")
            else:
                # No marker — check dir mtime
                mtime = datetime.utcfromtimestamp(os.path.getmtime(ws_path))
                if now - mtime > retention:
                    shutil.rmtree(ws_path, ignore_errors=True)
                    cleaned += 1
        except Exception as e:
            logger.warning(f"Error checking workspace {name}: {e}")

    if cleaned:
        logger.info(f"Cleaned {cleaned} expired workspaces")


def checkout_commit(repo_dir: str, commit_sha: str):
    """Checkout a specific commit in the cloned repo."""
    with workspace_git_lock(repo_dir):
        if _is_git_head_clean_at(repo_dir, commit_sha):
            logger.info(f"Workspace already clean at commit {commit_sha}; skipping checkout")
            return
        _run_git(repo_dir, ["checkout", commit_sha],
                 timeout=30, error_msg=f"checkout {commit_sha}")
        logger.info(f"Checked out commit: {commit_sha}")


def _run_git(repo_dir: str, args: list[str], timeout: int = 60, error_msg: str = "git command"):
    """Run a git command in the given repo directory."""
    cmd = ["git", "-C", repo_dir] + args
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"{error_msg} failed: {result.stderr}")
    return result


def cleanup_clone(path: str):
    """Remove a cloned directory."""
    if path and os.path.exists(path) and path.startswith(tempfile.gettempdir()):
        shutil.rmtree(path, ignore_errors=True)
        logger.info(f"Cleaned up: {path}")


def _inject_credentials(url: str, platform: str = "") -> str:
    """Inject git credentials into URL based on platform.

    Args:
        url: Repository HTTPS URL
        platform: "github" / "gitlab" / "bitbucket" (default)
    """
    from urllib.parse import quote, urlparse
    hostname = urlparse(url).hostname or ""

    from backend.core.config import get_setting

    if platform == "github" or "github.com" in hostname:
        username = get_setting("github_username", "x-access-token")
        token = get_setting("github_token", "")
    elif platform == "gitlab" or "gitlab" in hostname:
        username = os.getenv("GITLAB_USERNAME", "oauth2")
        token = get_setting("gitlab_token", "")
    else:  # bitbucket (default, backward compatible)
        username = get_setting("bitbucket_username", "") or config.BITBUCKET_USERNAME
        token = get_setting("bitbucket_token", "") or config.BITBUCKET_TOKEN

    if not username or not token:
        # Try AWS Secrets Manager in production
        creds = _get_aws_credentials()
        if creds:
            username = creds["username"]
            token = creds["password"]

    if username and token and "://" in url:
        proto, rest = url.split("://", 1)
        # Remove any existing credentials
        if "@" in rest:
            rest = rest.split("@", 1)[1]
        safe_username = quote(str(username), safe="")
        safe_token = quote(str(token), safe="")
        return f"{proto}://{safe_username}:{safe_token}@{rest}"

    return url


def _get_aws_credentials() -> Optional[dict]:
    """Get git credentials from AWS Secrets Manager."""
    if not config.AWS_REGION or not config.GIT_CREDENTIALS_SECRET:
        return None

    try:
        import boto3
        client = boto3.client("secretsmanager", region_name=config.AWS_REGION)
        response = client.get_secret_value(SecretId=config.GIT_CREDENTIALS_SECRET)
        import json
        return json.loads(response["SecretString"])
    except Exception as e:
        logger.warning(f"Failed to get AWS credentials: {e}")
        return None
