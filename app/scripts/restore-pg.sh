#!/bin/bash
# PostgreSQL restore from backup file.
# Usage: restore-pg.sh <backup_file.sql.gz>

set -e

BACKUP_FILE="${1:?Usage: restore-pg.sh <backup_file.sql.gz>}"

if [ ! -f "$BACKUP_FILE" ]; then
    echo "[restore] ERROR: Backup file not found: $BACKUP_FILE"
    exit 1
fi

if [ -z "$DATABASE_URL" ]; then
    echo "[restore] ERROR: DATABASE_URL not set"
    exit 1
fi

read PGUSER PGPASSWORD PGHOST PGPORT PGDATABASE <<EOF
$(python3 -c "
from urllib.parse import urlparse
u = urlparse('$DATABASE_URL')
print(u.username, u.password, u.hostname, u.port or 5432, u.path.lstrip('/'))
")
EOF

export PGPASSWORD

echo "[restore] Restoring $BACKUP_FILE -> $PGDATABASE@$PGHOST"
echo "[restore] WARNING: this will drop and recreate existing objects"

gunzip -c "$BACKUP_FILE" | psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE"

echo "[restore] Done."
