#!/bin/bash
set -euo pipefail

SKILLS_DIR="${SKILLS_DIR:-/home/scanner/.claude/skills}"
BUNDLED_SKILLS_DIR="${BUNDLED_SKILLS_DIR:-/app/bundled-skills}"

mkdir -p "$SKILLS_DIR"

bundled_skills_digest() {
    python - "$BUNDLED_SKILLS_DIR" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
h = hashlib.sha256()
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    for name in sorted(filenames):
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, root)
        h.update(rel.encode("utf-8", errors="replace"))
        h.update(b"\0")
        with open(full, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        h.update(b"\0")
print(h.hexdigest())
PY
}

sync_bundled_skills() {
    if [ ! -d "$BUNDLED_SKILLS_DIR" ] || [ -z "$(ls -A "$BUNDLED_SKILLS_DIR" 2>/dev/null)" ]; then
        return 0
    fi
    local stamp_file="$SKILLS_DIR/.bundled-skills.sha256"
    local desired_digest
    desired_digest=$(bundled_skills_digest 2>/dev/null || echo "")
    if [ -n "$desired_digest" ] && [ -f "$stamp_file" ] && [ "$(cat "$stamp_file" 2>/dev/null)" = "$desired_digest" ]; then
        echo "[entrypoint] Bundled skills up to date (digest match); skipping sync."
        return 0
    fi

    echo "[entrypoint] Syncing bundled skills to persistent volume..."
    for skill_dir in "$BUNDLED_SKILLS_DIR"/*/; do
        [ -d "$skill_dir" ] || continue
        skill_name=$(basename "$skill_dir")
        target="$SKILLS_DIR/$skill_name"
        tmp_target="$SKILLS_DIR/.${skill_name}.tmp.$$"
        old_target="$SKILLS_DIR/.${skill_name}.old.$$"
        echo "[entrypoint]   * Updating bundled skill: $skill_name"
        rm -rf "$tmp_target" "$old_target" 2>/dev/null || true
        mkdir -p "$tmp_target"
        cp -a "$skill_dir"/. "$tmp_target"/
        if [ -e "$target" ]; then
            mv "$target" "$old_target" 2>/dev/null || rm -rf "$target" 2>/dev/null || true
        fi
        mv "$tmp_target" "$target"
        rm -rf "$old_target" 2>/dev/null || true
    done
    if [ -n "$desired_digest" ]; then
        printf '%s\n' "$desired_digest" > "$stamp_file"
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

with_bundled_skills_sync_lock

CLAUDE_SKILLS_DIR="$HOME/.claude/skills"
if [ "$SKILLS_DIR" != "$CLAUDE_SKILLS_DIR" ]; then
    mkdir -p "$(dirname "$CLAUDE_SKILLS_DIR")"
    rm -f "$CLAUDE_SKILLS_DIR"
    ln -sf "$SKILLS_DIR" "$CLAUDE_SKILLS_DIR"
fi

if [ "${LIANSEC_WORKER_ENTRYPOINT_SYNC_ONLY:-0}" = "1" ]; then
    echo "[entrypoint] Bundled skill sync complete; exiting."
    exit 0
fi

export SEMGREP_ENABLE_VERSION_CHECK=0
export SEMGREP_SEND_METRICS=off
echo "[entrypoint] Installed scanners:"
for tool in semgrep gitleaks syft grype checkov trivy kubesec tflint; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "  $tool: installed"
    else
        echo "  $tool: not installed"
    fi
done

# Grype DB: prefer persistent volume; never auto-download unless explicitly opted in.
if command -v grype >/dev/null 2>&1; then
    GRYPE_DB_DIR="${GRYPE_DB_CACHE_DIR:-$HOME/.cache/grype/db}"
    if ! mkdir -p "$GRYPE_DB_DIR" 2>/dev/null || [ ! -w "$GRYPE_DB_DIR" ]; then
        export GRYPE_DB_CACHE_DIR="$HOME/.cache/grype/db"
        GRYPE_DB_DIR="$GRYPE_DB_CACHE_DIR"
        mkdir -p "$GRYPE_DB_DIR"
    fi

    GRYPE_DB_DOWNLOAD_RETENTION_DAYS="${GRYPE_DB_DOWNLOAD_RETENTION_DAYS:-1}"
    case "$GRYPE_DB_DOWNLOAD_RETENTION_DAYS" in
        ''|*[!0-9]*|0) GRYPE_DB_DOWNLOAD_RETENTION_DAYS=1 ;;
    esac
    find "$GRYPE_DB_DIR" -maxdepth 1 -type d -name 'grype-db-download*' \
        -mtime +"$GRYPE_DB_DOWNLOAD_RETENTION_DAYS" -prune -exec rm -rf {} + 2>/dev/null || true

    if [ -f "$GRYPE_DB_DIR/vulnerability.db" ] || ls -d "$GRYPE_DB_DIR"/*/vulnerability.db >/dev/null 2>&1; then
        echo "[entrypoint] Grype DB ready in $GRYPE_DB_DIR"
    elif ls -d /app/grype-db-seed/*/vulnerability.db >/dev/null 2>&1 || [ -f /app/grype-db-seed/vulnerability.db ]; then
        echo "[entrypoint] Seeding Grype DB from image..."
        cp -a /app/grype-db-seed/. "$GRYPE_DB_DIR/" 2>/dev/null || true
    elif [ "${LIANSEC_AUTO_INIT_GRYPE_DB:-false}" = "true" ]; then
        echo "[entrypoint] Initializing Grype DB (LIANSEC_AUTO_INIT_GRYPE_DB=true)..."
        timeout 120 grype db update || echo "[entrypoint] WARNING: Grype DB init failed; run 'docker compose --profile init-dbs run --rm init-dbs'"
    else
        echo "[entrypoint] Grype DB not initialized yet. Run 'docker compose --profile init-dbs run --rm init-dbs' or update via Settings."
    fi
    export GRYPE_DB_AUTO_UPDATE=false
fi

# Trivy DB: stays offline by default unless seeded or explicitly initialized.
if command -v trivy >/dev/null 2>&1; then
    TRIVY_DB_DIR="${TRIVY_CACHE_DIR:-/app/data/trivy}"
    if ! mkdir -p "$TRIVY_DB_DIR" 2>/dev/null || [ ! -w "$TRIVY_DB_DIR" ]; then
        export TRIVY_CACHE_DIR="$HOME/.cache/trivy"
        TRIVY_DB_DIR="$TRIVY_CACHE_DIR"
        mkdir -p "$TRIVY_DB_DIR"
    fi
    find "$TRIVY_DB_DIR" -maxdepth 1 -type d -name 'trivy-db-download*' \
        -mtime +1 -prune -exec rm -rf {} + 2>/dev/null || true

    if [ -f "$TRIVY_DB_DIR/db/metadata.json" ]; then
        echo "[entrypoint] Trivy DB ready in $TRIVY_DB_DIR"
    elif [ -f /app/trivy-db-seed/db/metadata.json ]; then
        echo "[entrypoint] Seeding Trivy DB from image..."
        cp -a /app/trivy-db-seed/. "$TRIVY_DB_DIR/"
    else
        echo "[entrypoint] Trivy DB not initialized yet. Run 'docker compose --profile init-dbs run --rm init-dbs' when needed."
    fi
    export TRIVY_SKIP_DB_UPDATE=true
fi

# Cleanup stale SCA venvs (>1 day old)
find /tmp -maxdepth 1 -name '.sca-venv-*' -mtime +1 -exec rm -rf {} + 2>/dev/null || true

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
echo "[entrypoint] Starting Celery worker (role=${WORKER_ROLE:-default}, concurrency=$WORKER_CONCURRENCY, queues=$WORKER_QUEUES)"

exec celery -A backend.core.celery_app worker \
    --loglevel=info \
    --concurrency="$WORKER_CONCURRENCY" \
    -Q "$WORKER_QUEUES"
