#!/usr/bin/env bash
# Non-destructive smoke for bridge-withdraw-adapter.
#
# Generates a signed MsgWithdraw tx JSON but does not broadcast unless
# BROADCAST=true is explicitly provided.
set -euo pipefail

SSH_HOST="${SSH_HOST:-chaos-dev}"
REMOTE_ROOT="${REMOTE_ROOT:-/data/phemex/dex-localnet}"
TOOL="${TOOL:-$REMOTE_ROOT/bin/bridge-withdraw-adapter}"
NODE_CONTAINER="${NODE_CONTAINER:-dex-localnet-node-0-1}"
CHECK_NODE_CONTAINER="${CHECK_NODE_CONTAINER:-false}"
DEX_TX_GRPC="${DEX_TX_GRPC:-127.0.0.1:9090}"
DEX_QUERY_GRPC="${DEX_QUERY_GRPC:-127.0.0.1:9190}"
CONFIRM_LOG="${CONFIRM_LOG:-/opt/dex-local/dex-nodes-runtime/node0/dexd/logs/dex.log}"
BROADCAST="${BROADCAST:-false}"
KIND="${KIND:-withdraw}"

# Localnet test key only. Do not replace with production/user keys.
TEST_KEY="${TEST_KEY:-59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d}"
TEST_ADDR="${TEST_ADDR:-0x70997970C51812dc3A010C7d01b50e0d17dc79C8}"
DEPOSIT_HASH="${DEPOSIT_HASH:-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff}"
AMOUNT="${AMOUNT:-2}"
OUT="${OUT:-/tmp/bridge-withdraw-adapter-smoke.json}"

echo "[smoke] checking host/container adapter presence"
ssh "$SSH_HOST" "test -x '$TOOL'"
if [[ "$CHECK_NODE_CONTAINER" == "true" ]]; then
  echo "[smoke] waiting for $NODE_CONTAINER to be running"
  ssh "$SSH_HOST" "for i in \$(seq 1 60); do docker inspect -f '{{.State.Running}}' '$NODE_CONTAINER' 2>/dev/null | grep -q true && exit 0; sleep 2; done; echo '$NODE_CONTAINER is not running' >&2; exit 1"
  ssh "$SSH_HOST" "docker exec '$NODE_CONTAINER' test -x /app/bin/bridge-withdraw-adapter"
fi

echo "[smoke] generating bridge tx JSON (kind=$KIND broadcast=$BROADCAST)"
ssh "$SSH_HOST" "'$TOOL' \
  --kind '$KIND' \
  --key '$TEST_KEY' \
  --destination '$TEST_ADDR' \
  --amount '$AMOUNT' \
  --deposit-hash '$DEPOSIT_HASH' \
  --grpc '$DEX_TX_GRPC' \
  --query-grpc '$DEX_QUERY_GRPC' \
  --confirm-log '$CONFIRM_LOG' \
  $(if [[ "$BROADCAST" == "true" ]]; then printf '%s' '--broadcast'; fi) \
  > '$OUT'"

echo "[smoke] result"
ssh "$SSH_HOST" "python3 - <<'PY'
import json
path = '$OUT'
data = json.load(open(path))
print('kind=' + data.get('kind', ''))
print('tx_hash=' + data.get('tx_hash', ''))
print('destination=' + data.get('destination', ''))
print('amount=' + data.get('amount', ''))
print('deposit_hash=' + data.get('deposit_hash', ''))
print('broadcast=' + str(data.get('broadcast')))
print('wait=' + str(data.get('wait')))
print('wait_error=' + str(data.get('wait_error')))
print('confirm=' + str(data.get('confirm')))
print('error=' + str(data.get('error')))
PY"

if [[ "$BROADCAST" != "true" ]]; then
  echo "[smoke] dry smoke only. Set BROADCAST=true to send the transaction."
fi
