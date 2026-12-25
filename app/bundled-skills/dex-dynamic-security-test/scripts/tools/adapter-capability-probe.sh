#!/usr/bin/env bash
# Probe current chaos-dev DEX dynamic TC adapter capability.
#
# This script is intentionally read-only. It does not submit transactions. The
# output is a JSON document that callers can use to mark TC families as
# runnable, blocked, or adapter_missing instead of showing misleading failures.
set -euo pipefail

SSH_HOST="${SSH_HOST:-chaos-dev}"
REMOTE_ROOT="${REMOTE_ROOT:-/opt/dex-local/dex-nodes-runtime}"
COMPOSE_ROOT="${COMPOSE_ROOT:-/data/phemex/dex-localnet}"
OUT="${OUT:-/tmp/dex-adapter-capability.json}"

ssh "$SSH_HOST" "REMOTE_ROOT='$REMOTE_ROOT' COMPOSE_ROOT='$COMPOSE_ROOT' OUT='$OUT' python3 - <<'PY'
import json
import os
import shutil
import socket
import subprocess
import time

remote_root = os.environ['REMOTE_ROOT']
compose_root = os.environ['COMPOSE_ROOT']
out_path = os.environ['OUT']

def run(cmd, timeout=10):
    proc = subprocess.run(
        cmd,
        shell=True,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

def tcp_open(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False

def exists(path):
    return os.path.exists(path)

def executable(path):
    return os.path.isfile(path) and os.access(path, os.X_OK)

dexd = f'{remote_root}/node0/dexd/bin/dexd'
tool_dir = f'{compose_root}/bin'
bridge_adapter = f'{tool_dir}/bridge-withdraw-adapter'
send_tool = f'{tool_dir}/send'

runtime_rc, runtime_out, runtime_err = run(
    f'{dexd} query runtime config --grpc-addr 127.0.0.1:9190 --grpc-insecure -o json',
    timeout=15,
) if executable(dexd) else (127, '', 'dexd not executable')
modules = []
if runtime_rc == 0:
    try:
        modules = [
            m.get('name')
            for m in json.loads(runtime_out).get('config', {}).get('modules', [])
        ]
    except Exception:
        modules = []

auth_rc, _, auth_err = run(
    f'{dexd} query auth params --grpc-addr 127.0.0.1:9190 --grpc-insecure -o json',
    timeout=15,
) if executable(dexd) else (127, '', 'dexd not executable')

def cap(name, status, summary, evidence=None, next_step=None):
    item = {
        'name': name,
        'status': status,
        'summary': summary,
        'evidence': evidence or {},
    }
    if next_step:
        item['next_step'] = next_step
    return item

orchestrator_ports = [{'port': p, 'open': tcp_open('127.0.0.1', p)} for p in (8082, 8083, 8084, 8085)]
custom_modules_ready = {'bridge', 'dex', 'tx', 'vericon'}.issubset(set(modules))

capabilities = [
    cap(
        'runtime_readiness_queries',
        'ready' if runtime_rc == 0 and auth_rc == 0 else 'blocked',
        'Current host runtime supports read-only dexd runtime/auth queries.'
        if runtime_rc == 0 and auth_rc == 0 else 'Read-only dexd queries are not available.',
        {'dexd': dexd, 'modules': modules, 'runtime_stderr': runtime_err[:500], 'auth_stderr': auth_err[:500]},
    ),
    cap(
        'bridge_withdraw_live',
        'ready' if executable(bridge_adapter) and custom_modules_ready else 'adapter_missing',
        'Bridge withdraw can be generated and optionally broadcast with bridge-withdraw-adapter.'
        if executable(bridge_adapter) and custom_modules_ready else 'Bridge withdraw adapter is missing or runtime modules are not queryable.',
        {
            'adapter': bridge_adapter,
            'adapter_executable': executable(bridge_adapter),
            'tx_grpc': '127.0.0.1:9090',
            'query_grpc': '127.0.0.1:9190',
            'confirm_log': f'{remote_root}/node0/dexd/logs/dex.log',
        },
        'Use smoke-bridge-withdraw-adapter.sh; require BROADCAST=true for live transaction.',
    ),
    cap(
        'orchestrator_http_checks',
        'ready' if any(p['open'] for p in orchestrator_ports) else 'blocked',
        'At least one orchestrator HTTP API is reachable.'
        if any(p['open'] for p in orchestrator_ports) else 'No orchestrator HTTP API is listening on 8082-8085.',
        {'ports': orchestrator_ports},
    ),
    cap(
        'bridge_deposit_finalize',
        'input_required' if executable(bridge_adapter) and custom_modules_ready else 'adapter_missing',
        'Bridge deposit-finalize tx can be generated with bridge-withdraw-adapter, but an effective run requires a real confirmed deposit hash.'
        if executable(bridge_adapter) and custom_modules_ready else 'Current dexd CLI does not expose tx bridge deposit-finalize; no safe adapter is installed yet.',
        {
            'adapter': bridge_adapter,
            'adapter_executable': executable(bridge_adapter),
            'required_input': 'confirmed deposit hash',
            'dexd_tx_help_has_business_command': False,
            'send_tool_executable': executable(send_tool),
        },
        'Run smoke-bridge-withdraw-adapter.sh with KIND=deposit-finalize DEPOSIT_HASH=<confirmed_hash>; keep live broadcast disabled until the hash is from the current test flow.',
    ),
    cap(
        'trading_place_order',
        'adapter_missing',
        'Runtime exposes dex module services, but no current place-order adapter or send binary is installed.',
        {
            'send_tool': send_tool,
            'send_tool_executable': executable(send_tool),
            'protoc': shutil.which('protoc'),
            'grpcurl': shutil.which('grpcurl'),
            'buf': shutil.which('buf'),
        },
        'Use dex-node/cmd/send or a typed gRPC adapter; do not rewrite old dexcli commands to dexd.',
    ),
    cap(
        'oracle_submit_vote',
        'adapter_missing',
        'Runtime exposes vericon/dex services, but no safe oracle vote adapter is installed.',
        {'send_tool_executable': executable(send_tool), 'custom_modules_ready': custom_modules_ready},
        'Build a typed adapter with explicit safety policy before enabling oracle TC execution.',
    ),
    cap(
        'vault_admin_actions',
        'adapter_missing',
        'Vault create/deposit/withdraw messages require a business adapter and explicit safety policy.',
        {'send_tool_executable': executable(send_tool), 'custom_modules_ready': custom_modules_ready},
        'Keep vault TC as adapter_missing until typed adapter and non-destructive scenario are defined.',
    ),
]

summary = {}
for item in capabilities:
    summary[item['status']] = summary.get(item['status'], 0) + 1

result = {
    'kind': 'dex_adapter_capability',
    'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'target': {
        'remote_root': remote_root,
        'compose_root': compose_root,
        'mode': 'host_runtime',
    },
    'summary': summary,
    'capabilities': capabilities,
    'source_hints': {
        'generic_sender_candidate': '/Users/winston.xu/project/afx-dex/dex-node/cmd/send/main.go',
        'known_local_build_blocker': 'afx-dex/dex-node/go.mod replaces iox2-bindings/ffi/bindings to a missing local submodule path',
    },
}
open(out_path, 'w').write(json.dumps(result, indent=2, sort_keys=True))
print(json.dumps(result, indent=2, sort_keys=True))
PY"
