import os
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

DOTENV_PATH = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(dotenv_path=DOTENV_PATH)


class Config:
    # Server
    SERVER_HOST: str = os.getenv("SERVER_HOST", "0.0.0.0")
    SERVER_PORT: int = int(os.getenv("SERVER_PORT", "5175"))

    # Database — supports both DATABASE_URL and individual POSTGRES_* vars.
    # If POSTGRES_PASSWORD contains special chars (@, #, etc.), individual vars
    # are URL-encoded automatically to avoid connection string parse errors.
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///data/scan.db")

    @classmethod
    def get_database_url(cls) -> str:
        """Return DATABASE_URL, reconstructing from POSTGRES_* vars if password
        contains URL-unsafe characters."""
        url = cls.DATABASE_URL
        if url.startswith("postgresql"):
            pg_password = os.getenv("POSTGRES_PASSWORD", "")
            if pg_password and any(c in pg_password for c in "@#%:/?"):
                from urllib.parse import quote_plus
                pg_user = os.getenv("POSTGRES_USER", "liansec")
                pg_host = os.getenv("POSTGRES_HOST", "postgres")
                pg_port = os.getenv("POSTGRES_PORT", "5432")
                pg_db = os.getenv("POSTGRES_DB", "liansec")
                url = f"postgresql://{quote_plus(pg_user)}:{quote_plus(pg_password)}@{pg_host}:{pg_port}/{pg_db}"
        return url

    # Claude Code Max (OAuth token from `claude setup-token`, valid 1 year)
    CLAUDE_CODE_OAUTH_TOKEN: str = os.getenv("CLAUDE_CODE_OAUTH_TOKEN", "")

    # Legacy environment fallbacks for the retained audit model configuration.
    ANTHROPIC_BASE_URL: str = os.getenv("ANTHROPIC_BASE_URL", "")
    ANTHROPIC_AUTH_TOKEN: str = os.getenv("ANTHROPIC_AUTH_TOKEN", "")
    ANTHROPIC_MODEL: str = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")

    # Bitbucket
    BITBUCKET_BASE_URL: str = os.getenv("BITBUCKET_BASE_URL", "")
    BITBUCKET_USERNAME: str = os.getenv("BITBUCKET_USERNAME", "")
    BITBUCKET_TOKEN: str = os.getenv("BITBUCKET_TOKEN", "")
    BITBUCKET_WEBHOOK_SECRET: str = os.getenv("BITBUCKET_WEBHOOK_SECRET", "")

    # GitLab (future)
    GITLAB_BASE_URL: str = os.getenv("GITLAB_BASE_URL", "")
    GITLAB_TOKEN: str = os.getenv("GITLAB_TOKEN", "")
    GITLAB_WEBHOOK_SECRET: str = os.getenv("GITLAB_WEBHOOK_SECRET", "")

    # GitHub
    GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "")
    GITHUB_USERNAME: str = os.getenv("GITHUB_USERNAME", "x-access-token")
    GITHUB_WEBHOOK_SECRET: str = os.getenv("GITHUB_WEBHOOK_SECRET", "")
    GITHUB_BASE_URL: str = os.getenv("GITHUB_BASE_URL", "https://api.github.com")

    # Service
    SERVICE_URL: str = os.getenv("SERVICE_URL", "")

    # Git Credentials (Production: AWS Secrets Manager)
    AWS_REGION: str = os.getenv("AWS_REGION", "")
    GIT_CREDENTIALS_SECRET: str = os.getenv("GIT_CREDENTIALS_SECRET", "")

    # Auth
    SUPER_ADMIN_USERNAME: str = os.getenv("SUPER_ADMIN_USERNAME", "admin")
    SUPER_ADMIN_PASS: str = os.getenv("SUPER_ADMIN_PASS", "")
    JWT_SECRET: str = os.getenv("JWT_SECRET", "change-me-in-production")
    JWT_EXPIRE_HOURS: int = int(os.getenv("JWT_EXPIRE_HOURS", "24"))

    # Keycloak
    KEYCLOAK_URL: str = os.getenv("KEYCLOAK_URL", "")
    KEYCLOAK_REALM: str = os.getenv("KEYCLOAK_REALM", "")
    KEYCLOAK_CLIENT_ID: str = os.getenv("KEYCLOAK_CLIENT_ID", "")
    KEYCLOAK_CLIENT_SECRET: str = os.getenv("KEYCLOAK_CLIENT_SECRET", "")

    @property
    def auth_mode(self) -> str:
        """Auth mode: simple / oidc / simple+oidc.

        Priority: DB setting > env-based heuristic.
        """
        mode = get_setting("auth_mode")
        if mode:
            return mode
        # Backward compat: old heuristic
        return "simple" if self.SUPER_ADMIN_PASS else "oidc"

    # Lark (placeholder)
    LARK_VERIFICATION_TOKEN: str = os.getenv("LARK_VERIFICATION_TOKEN", "")
    LARK_BOT_OPEN_ID: str = os.getenv("LARK_BOT_OPEN_ID", "")

    # Celery / Redis
    CELERY_BROKER_URL: str = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0")
    CELERY_RESULT_BACKEND: str = os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    # Scan
    MAX_CONCURRENT_SCANS: int = int(os.getenv("MAX_CONCURRENT_SCANS", "4"))
    SCAN_TIMEOUT_SECONDS: int = int(os.getenv("SCAN_TIMEOUT_SECONDS", "1800"))
    WORKSPACE_BASE_DIR: str = os.getenv("WORKSPACE_BASE_DIR", "data/workspaces")
    WORKSPACE_RETENTION_DAYS: int = int(os.getenv("WORKSPACE_RETENTION_DAYS", "365"))

    # Skills directory (persistent, shared between backend and worker)
    # Default: ~/.claude/skills (local dev), Docker: /app/data/skills
    SKILLS_DIR: str = os.getenv("SKILLS_DIR", os.path.expanduser("~/.claude/skills"))
    BUNDLED_SKILLS_DIR: str = os.getenv("BUNDLED_SKILLS_DIR", "/app/bundled-skills")

    # Rate Limiting
    RATE_LIMIT_PROJECT_SCANS_PER_HOUR: int = int(os.getenv("RATE_LIMIT_PROJECT_SCANS_PER_HOUR", "10"))
    RATE_LIMIT_USER_SCANS_PER_HOUR: int = int(os.getenv("RATE_LIMIT_USER_SCANS_PER_HOUR", "20"))

    # HexStrike (web vulnerability testing)

    # CORS
    CORS_ORIGINS: str = os.getenv("CORS_ORIGINS", "http://localhost:5173")

    # Tool plugins
    SEMGREP_RULES_DIR: str = os.getenv("SEMGREP_RULES_DIR", "")
    GITLEAKS_CONFIG_PATH: str = os.getenv("GITLEAKS_CONFIG_PATH", "")

    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    LOG_JSON: bool = os.getenv("LOG_JSON", "").lower() in ("1", "true", "yes")


config = Config()


def get_claude_model() -> str:
    """Return the configured Claude CLI model name from Settings."""
    return (get_setting("claude_model", "") or "").strip()


def get_claude_model_args() -> list[str]:
    """Return explicit Claude CLI model args.

    Claude Code does not reliably honor CLAUDE_MODEL in all gateway modes.
    Passing --model keeps Settings as the source of truth and avoids falling
    back to a CLI default model that customer gateways may reject.
    """
    model = get_claude_model()
    if not model:
        return []
    return ["--model", model]


def _sanitize_claude_base_url_for_diagnostics(base_url: str) -> str:
    """Return scheme://host[:port] for diagnostics, dropping secret-bearing parts."""
    if not base_url:
        return ""

    try:
        parsed = urlsplit(base_url.strip())
        if not parsed.scheme or not parsed.hostname:
            return ""

        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"

        port = parsed.port
        if port is not None:
            host = f"{host}:{port}"

        return f"{parsed.scheme}://{host}"
    except ValueError:
        return ""


def get_claude_runtime_summary() -> dict[str, str]:
    """Return non-secret Claude runtime settings for diagnostics."""
    auth_type = get_setting("claude_auth_type", "oauth")
    api_key = get_setting("claude_api_key", "") or os.getenv("ANTHROPIC_API_KEY", "")
    base_url = _sanitize_claude_base_url_for_diagnostics(
        get_setting("claude_base_url", "") or ""
    )
    model = get_claude_model()
    return {
        "auth_type": auth_type,
        "base_url": base_url,
        "model": model,
        "api_key": "set" if api_key else "unset",
    }


def get_claude_env() -> dict:
    """Build a clean environment for Claude CLI subprocesses.

    Reads AI settings from DB (claude_auth_type, claude_api_key, etc.).
    Supports oauth (Claude Max) and api_key (Anthropic/DeepSeek/any compatible).

    """
    from backend.core.ai_runtime import ensure_external_ai
    ensure_external_ai("cli")
    from backend.core.ca_bundle import ensure_ca_bundle
    ensure_ca_bundle()
    env = os.environ.copy()
    # Avoid "cannot launch inside another Claude Code session"
    env.pop("CLAUDECODE", None)
    env.pop("CLAUDE_CODE_ENTRYPOINT", None)

    auth_type = get_setting("claude_auth_type", "oauth")

    if auth_type == "oauth":
        token = get_setting("claude_oauth_token") or config.CLAUDE_CODE_OAUTH_TOKEN
        if token:
            env["CLAUDE_CODE_OAUTH_TOKEN"] = token
        # oauth mode: use official Anthropic, remove proxy vars
        env.pop("ANTHROPIC_BASE_URL", None)
    else:  # api_key — supports Anthropic/DeepSeek/any Anthropic-compatible provider
        api_key = get_setting("claude_api_key") or os.getenv("ANTHROPIC_API_KEY", "")
        if api_key:
            env["ANTHROPIC_API_KEY"] = api_key
        base_url = get_setting("claude_base_url") or ""
        if base_url:
            env["ANTHROPIC_BASE_URL"] = base_url
        else:
            env.pop("ANTHROPIC_BASE_URL", None)
        # api_key mode: remove OAuth token to prevent claude CLI from
        # prioritizing OAuth auth (which hangs when token is stale/invalid)
        env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)

    # Custom model override. Keep env vars for compatibility, but every
    # platform-owned Claude CLI invocation must also pass explicit --model.
    model = get_claude_model()
    if model:
        env["CLAUDE_MODEL"] = model
        env["ANTHROPIC_MODEL"] = model

    env.pop("ANTHROPIC_AUTH_TOKEN", None)

    # Node.js (Claude CLI) doesn't use system CA bundle automatically.
    # If a custom CA was imported by the entrypoint but NODE_EXTRA_CA_CERTS
    # was lost (e.g. su -c drops env vars), detect and inject it here.
    if not env.get("NODE_EXTRA_CA_CERTS"):
        import glob
        # /usr/local/share/ca-certificates/ only contains custom certs
        # (base image Mozilla certs live in /usr/share/ca-certificates/mozilla/)
        custom_certs = sorted(glob.glob("/usr/local/share/ca-certificates/*.crt"))
        if custom_certs:
            env["NODE_EXTRA_CA_CERTS"] = custom_certs[0]

    return env




_SETTING_CACHE_LOCK = __import__("threading").Lock()
_SETTING_CACHE: dict[str, tuple[float, object]] = {}
_SETTING_CACHE_TTL_SECONDS = 5.0
_SETTING_MISSING = object()


def invalidate_setting_cache(key: str | None = None) -> None:
    """Clear cached runtime settings (call after updating SystemSetting rows)."""
    with _SETTING_CACHE_LOCK:
        if key is None:
            _SETTING_CACHE.clear()
        else:
            _SETTING_CACHE.pop(key, None)


def get_setting(key: str, default=None):
    """Read a runtime setting with short TTL cache. Priority: DB > env var > default.

    Celery time limits are read at worker startup; other settings are read per-request.
    """
    import time as _time

    # Deployment pins take precedence over old DB seed values when restoring an
    # ARM installation into an AMD64 release. Other settings keep DB priority.
    if key in {"mobile_sca_resolver_image", "mobile_sca_resolver_egress_proxy_image", "mobile_sca_resolver_helper_image"}:
        pinned = os.getenv(key.upper())
        if pinned:
            return pinned

    now = _time.monotonic()
    with _SETTING_CACHE_LOCK:
        cached = _SETTING_CACHE.get(key)
        if cached is not None and now - cached[0] < _SETTING_CACHE_TTL_SECONDS:
            if cached[1] is not _SETTING_MISSING:
                return cached[1]
            env_key = key.upper()
            return os.getenv(env_key, default)

    db_value: object = _SETTING_MISSING
    queried_ok = False
    try:
        from backend.core.database import SessionLocal
        from backend.db.models import SystemSetting
        db = SessionLocal()
        try:
            row = db.query(SystemSetting).filter_by(key=key).first()
            if row is not None:
                db_value = row.value
            queried_ok = True
        finally:
            db.close()
    except Exception:
        pass  # DB not ready yet (startup) or model not migrated

    if queried_ok:
        with _SETTING_CACHE_LOCK:
            _SETTING_CACHE[key] = (now, db_value)
    if db_value is not _SETTING_MISSING:
        return db_value
    env_key = key.upper()
    return os.getenv(env_key, default)


def get_bool_setting(key: str, default: bool) -> bool:
    """Read a boolean setting with a safe fallback."""
    value = get_setting(key, "true" if default else "false")
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default
