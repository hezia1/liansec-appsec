#!/bin/bash
set -euo pipefail

# One-shot vulnerability DB initializer for portable deployments.
# Run explicitly via: docker compose --profile init-dbs run --rm init-dbs
GRYPE_DB_DIR="${GRYPE_DB_CACHE_DIR:-/app/data/grype-db}"
TRIVY_DB_DIR="${TRIVY_CACHE_DIR:-/app/data/trivy}"

mkdir -p "$GRYPE_DB_DIR" "$TRIVY_DB_DIR"
trap 'chown -R scanner:scanner "$GRYPE_DB_DIR" "$TRIVY_DB_DIR" 2>/dev/null || true; chmod -R a+rX "$GRYPE_DB_DIR" "$TRIVY_DB_DIR" 2>/dev/null || true' EXIT

echo "[init-dbs] Downloading Grype vulnerability database into $GRYPE_DB_DIR..."
GRYPE_DB_CACHE_DIR="$GRYPE_DB_DIR" grype db update
chown -R scanner:scanner "$GRYPE_DB_DIR" 2>/dev/null || true
chmod -R a+rX "$GRYPE_DB_DIR" 2>/dev/null || true

echo "[init-dbs] Downloading Trivy vulnerability database into $TRIVY_DB_DIR..."
TRIVY_SKIP_DB_UPDATE=false TRIVY_CACHE_DIR="$TRIVY_DB_DIR" trivy image --download-db-only

echo "[init-dbs] Vulnerability databases ready."
