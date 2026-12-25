#!/bin/bash
# PostgreSQL backup with rotation.
# Writes backups to /app/data/backups (which MUST be bind-mounted from host
# to survive `docker compose down -v` or volume rm).
#
# Usage: backup-pg.sh [backup_dir] [max_backups]
#
# Can be called from:
#   - APScheduler (backend/services/scheduler.py)
#   - Host: docker compose exec backend /app/scripts/backup-pg.sh
#   - Make:  make backup

set -e

BACKUP_DIR="${1:-/app/data/backups}"
MAX_BACKUPS="${2:-14}"

# Parse DATABASE_URL: postgresql://user:pass@host:port/db
if [ -z "$DATABASE_URL" ]; then
    echo "[backup] ERROR: DATABASE_URL not set"
    exit 1
fi

# Extract components via python (reliable URL parsing)
read PGUSER PGPASSWORD PGHOST PGPORT PGDATABASE <<EOF
$(python3 -c "
from urllib.parse import urlparse
u = urlparse('$DATABASE_URL')
print(u.username, u.password, u.hostname, u.port or 5432, u.path.lstrip('/'))
")
EOF

export PGPASSWORD

mkdir -p "$BACKUP_DIR"

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="$BACKUP_DIR/liansec_${TIMESTAMP}.sql.gz"

# pg_dump with gzip
pg_dump -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" \
    --no-owner --no-acl --clean --if-exists \
    | gzip > "$BACKUP_FILE"

SIZE=$(du -h "$BACKUP_FILE" | cut -f1)
echo "[backup] Created: $(basename "$BACKUP_FILE") ($SIZE)"

# Rotate: keep only latest N backups
BACKUP_COUNT=$(ls -1 "$BACKUP_DIR"/liansec_*.sql.gz 2>/dev/null | wc -l)
if [ "$BACKUP_COUNT" -gt "$MAX_BACKUPS" ]; then
    REMOVE_COUNT=$((BACKUP_COUNT - MAX_BACKUPS))
    ls -1t "$BACKUP_DIR"/liansec_*.sql.gz | tail -n "$REMOVE_COUNT" | while read f; do
        echo "[backup] Rotating out: $(basename "$f")"
        rm -f "$f"
    done
fi

echo "[backup] Done. Total: $(ls -1 "$BACKUP_DIR"/liansec_*.sql.gz 2>/dev/null | wc -l)/$MAX_BACKUPS"
