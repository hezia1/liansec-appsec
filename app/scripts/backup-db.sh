#!/bin/bash
# Backup SQLite database with rotation.
# Usage: backup-db.sh [backup_dir] [max_backups]
#
# Can be called from:
#   - Host cron:    docker compose exec backend /app/scripts/backup-db.sh
#   - Inside container: /app/scripts/backup-db.sh
#   - Backend scheduled task (APScheduler)

set -e

DB_PATH="${DATABASE_URL##*:///}"
DB_PATH="${DB_PATH:-/app/data/scan.db}"
BACKUP_DIR="${1:-/app/data/backups}"
MAX_BACKUPS="${2:-7}"

if [ ! -f "$DB_PATH" ]; then
    echo "[backup] Database not found: $DB_PATH"
    exit 1
fi

mkdir -p "$BACKUP_DIR"

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="$BACKUP_DIR/scan_${TIMESTAMP}.db"

# Use SQLite .backup command (safe, works even during writes)
sqlite3 "$DB_PATH" ".backup '$BACKUP_FILE'"

# Compress
gzip "$BACKUP_FILE"
echo "[backup] Created: ${BACKUP_FILE}.gz ($(du -h "${BACKUP_FILE}.gz" | cut -f1))"

# Rotate: keep only latest N backups
BACKUP_COUNT=$(ls -1 "$BACKUP_DIR"/scan_*.db.gz 2>/dev/null | wc -l)
if [ "$BACKUP_COUNT" -gt "$MAX_BACKUPS" ]; then
    REMOVE_COUNT=$((BACKUP_COUNT - MAX_BACKUPS))
    ls -1t "$BACKUP_DIR"/scan_*.db.gz | tail -n "$REMOVE_COUNT" | while read f; do
        echo "[backup] Rotating out: $(basename $f)"
        rm -f "$f"
    done
fi

echo "[backup] Done. Backups: $(ls -1 "$BACKUP_DIR"/scan_*.db.gz 2>/dev/null | wc -l)/$MAX_BACKUPS"
