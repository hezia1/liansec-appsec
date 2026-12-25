#!/bin/bash
set -e

# Skills directory is a persistent named volume shared between backend and worker.
# SKILLS_DIR env var is set in docker-compose.yml → used by backend config.
# Claude CLI also needs skills at ~/.claude/skills, so we symlink.
SKILLS_DIR="${SKILLS_DIR:-/home/scanner/.claude/skills}"
BUNDLED_SKILLS_DIR="${BUNDLED_SKILLS_DIR:-/app/bundled-skills}"

# Ensure skills dir exists
mkdir -p "$SKILLS_DIR"

# ALL bundled skills are force-updated on every deploy to ensure code changes
# to SKILL.md/templates are reflected in the persistent volume. User-created
# skills are not under /app/bundled-skills and are never touched.

sync_bundled_skills() {
    if [ -d "$BUNDLED_SKILLS_DIR" ] && [ "$(ls -A "$BUNDLED_SKILLS_DIR" 2>/dev/null)" ]; then
        echo "[entrypoint] Syncing bundled skills to persistent volume..."
        for skill_dir in "$BUNDLED_SKILLS_DIR"/*/; do
            [ -d "$skill_dir" ] || continue
            skill_name=$(basename "$skill_dir")
            target="$SKILLS_DIR/$skill_name"
            tmp_target="$SKILLS_DIR/.${skill_name}.tmp.$$"
            echo "[entrypoint]   * Force-updating bundled skill: $skill_name"
            rm -rf "$tmp_target" 2>/dev/null || true
            mkdir -p "$tmp_target"
            cp -a "$skill_dir"/. "$tmp_target"/
            rm -rf "$target" 2>/dev/null || true
            mv "$tmp_target" "$target"
        done
    fi
}

with_bundled_skills_sync_lock() {
    lock_file="$SKILLS_DIR/.bundled-skills-sync.lock"
    lock_dir="$SKILLS_DIR/.bundled-skills-sync.lockdir"
    if command -v flock >/dev/null 2>&1; then
        (
            flock -x 9
            sync_bundled_skills
        ) 9>"$lock_file"
    else
        while ! mkdir "$lock_dir" 2>/dev/null; do
            sleep 1
        done
        trap 'rmdir "$lock_dir" 2>/dev/null || true' EXIT
        sync_bundled_skills
        rmdir "$lock_dir" 2>/dev/null || true
        trap - EXIT
    fi
}

# Copy bundled skills into persistent volume. Worker and sandbox-worker share
# this volume and can start concurrently during hot patches, so sync under a
# lock and replace each bundled skill atomically.
with_bundled_skills_sync_lock

# Ensure Claude CLI can find skills at ~/.claude/skills
CLAUDE_SKILLS_DIR="$HOME/.claude/skills"
if [ "$SKILLS_DIR" != "$CLAUDE_SKILLS_DIR" ]; then
    mkdir -p "$(dirname "$CLAUDE_SKILLS_DIR")"
    rm -f "$CLAUDE_SKILLS_DIR"
    ln -sf "$SKILLS_DIR" "$CLAUDE_SKILLS_DIR"
    echo "[entrypoint] Symlinked $CLAUDE_SKILLS_DIR -> $SKILLS_DIR"
fi

if [ "${LIANSEC_WORKER_ENTRYPOINT_SYNC_ONLY:-0}" = "1" ]; then
    echo "[entrypoint] Bundled skill sync complete; exiting because LIANSEC_WORKER_ENTRYPOINT_SYNC_ONLY=1"
    exit 0
fi

echo "[entrypoint] Available skills:"
ls -1 "$SKILLS_DIR" 2>/dev/null || echo "  (none)"

# Check installed security tools
echo "[entrypoint] Security tools:"
command -v semgrep  && echo "  semgrep: $(semgrep --version 2>/dev/null || echo 'installed')"  || echo "  semgrep: not installed"
command -v gitleaks && echo "  gitleaks: $(gitleaks version 2>/dev/null || echo 'installed')"   || echo "  gitleaks: not installed"
command -v syft     && echo "  syft: installed"     || echo "  syft: not installed"
command -v grype    && echo "  grype: installed"    || echo "  grype: not installed"
command -v checkov  && echo "  checkov: installed"  || echo "  checkov: not installed"
command -v trivy    && echo "  trivy: installed"    || echo "  trivy: not installed"
command -v kubesec  && echo "  kubesec: installed"  || echo "  kubesec: not installed"
command -v tflint   && echo "  tflint: installed"   || echo "  tflint: not installed"

# Ensure grype DB is initialized (download if missing, skip if already exists)
if command -v grype &>/dev/null; then
    GRYPE_DB_DIR="${GRYPE_DB_CACHE_DIR:-$HOME/.cache/grype/db}"
    # Ensure writable (volume may be owned by root on first mount)
    if [ ! -w "$GRYPE_DB_DIR" ] 2>/dev/null; then
        echo "[entrypoint] Grype DB dir not writable, using fallback: $HOME/.cache/grype/db"
        export GRYPE_DB_CACHE_DIR="$HOME/.cache/grype/db"
        GRYPE_DB_DIR="$GRYPE_DB_CACHE_DIR"
    fi
    mkdir -p "$GRYPE_DB_DIR"
    # Clean up stale grype-db temporary download directories left by
    # previous failed/timeout downloads (each can be 600-700 MB).
    find "$GRYPE_DB_DIR" -maxdepth 1 -name 'grype-db-download*' -exec rm -rf {} + 2>/dev/null || true

    # Check for any existing DB (v5/ dir, v6/ dir, or flat vulnerability.db).
    # Grype schema versions change over time — don't pin to a specific version.
    if [ -f "$GRYPE_DB_DIR/vulnerability.db" ] || \
       ls -d "$GRYPE_DB_DIR"/*/vulnerability.db >/dev/null 2>&1; then
        echo "[entrypoint] Grype DB exists, skipping download (use POST /api/tools/grype/update-db to update)"
    else
        # Try seeding from baked-in DB first (offline-friendly)
        if ls -d /app/grype-db-seed/*/vulnerability.db >/dev/null 2>&1 || \
           [ -f /app/grype-db-seed/vulnerability.db ]; then
            echo "[entrypoint] Grype DB not found in volume, seeding from image..."
            cp -a /app/grype-db-seed/* "$GRYPE_DB_DIR/" 2>/dev/null || true
            echo "[entrypoint] Grype DB seeded from image (use POST /api/tools/grype/update-db to refresh)"
        else
            echo "[entrypoint] Grype DB not found, downloading (30s timeout)..."
            timeout 30 grype db update || echo "[entrypoint] WARNING: Grype DB update failed/timeout (SCA scans may not work)"
        fi
    fi

    GRYPE_DB_DOWNLOAD_RETENTION_DAYS="${GRYPE_DB_DOWNLOAD_RETENTION_DAYS:-1}"
    case "$GRYPE_DB_DOWNLOAD_RETENTION_DAYS" in
        ''|*[!0-9]*|0) GRYPE_DB_DOWNLOAD_RETENTION_DAYS=1 ;;
    esac
    STALE_GRYPE_DOWNLOADS=$(find "$GRYPE_DB_DIR" -maxdepth 1 -type d -name 'grype-db-download[0-9]*' -mtime +"$GRYPE_DB_DOWNLOAD_RETENTION_DAYS" 2>/dev/null | wc -l)
    if [ "$STALE_GRYPE_DOWNLOADS" -gt 0 ]; then
        echo "[entrypoint] Cleaning up $STALE_GRYPE_DOWNLOADS stale Grype DB download temp dirs..."
        find "$GRYPE_DB_DIR" -maxdepth 1 -type d -name 'grype-db-download[0-9]*' -mtime +"$GRYPE_DB_DOWNLOAD_RETENTION_DAYS" -prune -exec rm -rf {} + 2>/dev/null || true
    fi

    export GRYPE_DB_AUTO_UPDATE=false
fi

# Seed Trivy's persistent cache from the image. Scans stay offline by default;
# an explicit administrator-triggered DB update may refresh this cache later.
if command -v trivy &>/dev/null; then
    TRIVY_DB_DIR="${TRIVY_CACHE_DIR:-/app/data/trivy}"
    if ! mkdir -p "$TRIVY_DB_DIR" 2>/dev/null || [ ! -w "$TRIVY_DB_DIR" ]; then
        echo "[entrypoint] Trivy DB dir not writable, using fallback: $HOME/.cache/trivy"
        export TRIVY_CACHE_DIR="$HOME/.cache/trivy"
        TRIVY_DB_DIR="$TRIVY_CACHE_DIR"
        mkdir -p "$TRIVY_DB_DIR"
    fi
    find "$TRIVY_DB_DIR" -maxdepth 1 -type d -name 'trivy-db-download*' \
        -mtime +1 -prune -exec rm -rf {} + 2>/dev/null || true

    if [ -f "$TRIVY_DB_DIR/db/metadata.json" ]; then
        echo "[entrypoint] Trivy DB exists, skipping image seed"
    elif [ -f /app/trivy-db-seed/db/metadata.json ]; then
        echo "[entrypoint] Trivy DB not found in volume, seeding from image..."
        cp -a /app/trivy-db-seed/. "$TRIVY_DB_DIR/"
        echo "[entrypoint] Trivy DB seeded from image"
    else
        echo "[entrypoint] WARNING: Trivy DB seed is unavailable; offline vulnerability scans may be partial"
    fi
    export TRIVY_SKIP_DB_UPDATE=true
fi

# Cleanup stale SCA dependency tree venvs from crashed workers (>1 day old)
STALE_VENVS=$(find /tmp -maxdepth 1 -name '.sca-venv-*' -mtime +1 2>/dev/null | wc -l)
if [ "$STALE_VENVS" -gt 0 ]; then
    echo "[entrypoint] Cleaning up $STALE_VENVS stale SCA venvs..."
    find /tmp -maxdepth 1 -name '.sca-venv-*' -mtime +1 -exec rm -rf {} + 2>/dev/null || true
fi

echo "[entrypoint] Starting Celery worker..."
WORKER_QUEUES="${CELERY_WORKER_QUEUES:-${WORKER_QUEUES:-celery,default,scan,skill_creation,sandbox,orchestrator}}"
WORKER_ROLE="${CELERY_WORKER_ROLE:-${WORKER_ROLE:-}}"
WORKER_CONCURRENCY="${CELERY_WORKER_CONCURRENCY:-${WORKER_CONCURRENCY:-}}"
if [ -z "$WORKER_CONCURRENCY" ] && { [ "$WORKER_ROLE" = "sandbox" ] || [ "$WORKER_QUEUES" = "sandbox" ]; }; then
    WORKER_CONCURRENCY="${SANDBOX_WORKER_CONCURRENCY:-}"
fi
if [ -z "$WORKER_CONCURRENCY" ]; then
    WORKER_CONCURRENCY=$(WORKER_QUEUES="$WORKER_QUEUES" WORKER_ROLE="$WORKER_ROLE" python -c 'import os
from backend.core.config import get_setting

def _as_int(value, default):
    try:
        value = str(value or "").strip()
        return int(value) if value else default
    except Exception:
        return default

queues = {item.strip() for item in os.getenv("WORKER_QUEUES", "").split(",") if item.strip()}
role = os.getenv("WORKER_ROLE", "").strip().lower()
max_concurrent_scans = _as_int(get_setting("max_concurrent_scans", "4"), 4)
is_sandbox_worker = role == "sandbox" or queues == {"sandbox"}
if is_sandbox_worker:
    configured = _as_int(get_setting("sandbox_worker_concurrency", ""), 0)
    print(configured or max(1, ((max_concurrent_scans + 1) // 2)))
else:
    print(max_concurrent_scans)
' 2>/dev/null || true)
fi
case "$WORKER_CONCURRENCY" in
    ''|*[!0-9]*|0) WORKER_CONCURRENCY=4 ;;
esac
if [ "$WORKER_CONCURRENCY" -gt 32 ]; then
    WORKER_CONCURRENCY=32
fi
echo "[entrypoint] Celery worker concurrency: $WORKER_CONCURRENCY"
echo "[entrypoint] Celery worker queues: $WORKER_QUEUES"

exec celery -A backend.core.celery_app worker \
    --loglevel=info \
    --concurrency="$WORKER_CONCURRENCY" \
    -Q "$WORKER_QUEUES"
