#!/usr/bin/env bash
# Build and install the current DEX bridge withdraw adapter on chaos-dev.
#
# This installs into /data/phemex/dex-localnet/bin/bridge-withdraw-adapter,
# which is bind-mounted into runtime containers as /app/bin/bridge-withdraw-adapter.
# It does not rebuild application images.
set -euo pipefail

SSH_HOST="${SSH_HOST:-chaos-dev}"
REMOTE_ROOT="${REMOTE_ROOT:-/data/phemex/dex-localnet}"
REMOTE_TOOL_DIR="${REMOTE_TOOL_DIR:-$REMOTE_ROOT/.localnet/bridge-withdraw-adapter}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL_SRC="$SCRIPT_DIR/bridge-withdraw-adapter"

if [[ ! -d "$TOOL_SRC" ]]; then
  echo "missing tool source: $TOOL_SRC" >&2
  exit 2
fi

echo "[install] syncing bridge-withdraw-adapter source to $SSH_HOST:$REMOTE_TOOL_DIR"
ssh "$SSH_HOST" "mkdir -p '$REMOTE_TOOL_DIR' '$REMOTE_ROOT/bin'"
tar -C "$TOOL_SRC" -cf - . | ssh "$SSH_HOST" "tar -C '$REMOTE_TOOL_DIR' -xf -"

echo "[install] building linux/amd64 adapter on $SSH_HOST"
ssh "$SSH_HOST" "cd '$REMOTE_TOOL_DIR' && GOTOOLCHAIN=local go mod tidy && GOTOOLCHAIN=local go build -o '$REMOTE_ROOT/bin/bridge-withdraw-adapter' ."

echo "[install] verifying host binary"
ssh "$SSH_HOST" "'$REMOTE_ROOT/bin/bridge-withdraw-adapter' --help >/tmp/bridge-withdraw-adapter-help.txt"

echo "[install] verifying container mount when node-0 is running"
ssh "$SSH_HOST" "if docker inspect -f '{{.State.Running}}' dex-localnet-node-0-1 2>/dev/null | grep -q true; then docker exec dex-localnet-node-0-1 /app/bin/bridge-withdraw-adapter --help >/tmp/bridge-withdraw-adapter-container-help.txt; else echo '[install] node-0 is not running; skip container mount check'; fi"

echo "[install] installed: $REMOTE_ROOT/bin/bridge-withdraw-adapter"
