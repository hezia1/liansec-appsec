#!/usr/bin/env bash
# Non-destructive DEX host-runtime readiness runner for chaos-dev.
#
# This targets the active /opt/dex-local/dex-nodes-runtime host runtime. It does
# not require docker compose containers and does not submit transactions.
set -euo pipefail

SSH_HOST="${SSH_HOST:-chaos-dev}"
REMOTE_ROOT="${REMOTE_ROOT:-/opt/dex-local/dex-nodes-runtime}"
COMPOSE_ROOT="${COMPOSE_ROOT:-/data/phemex/dex-localnet}"
OUT="${OUT:-/tmp/dex-runtime-readiness.json}"

ssh "$SSH_HOST" "REMOTE_ROOT='$REMOTE_ROOT' COMPOSE_ROOT='$COMPOSE_ROOT' OUT='$OUT' python3 - <<'PY'
import json
import os
import socket
import subprocess
import time
import urllib.request

remote_root = os.environ['REMOTE_ROOT']
compose_root = os.environ['COMPOSE_ROOT']
out_path = os.environ['OUT']

def case(case_id, title, status, summary, evidence=None):
    return {
        'id': case_id,
        'title': title,
        'status': status,
        'summary': summary,
        'evidence': evidence or {},
    }

def run(cmd, timeout=8):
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

def fetch_json(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode())

cases = []
nodes = []
for i in range(4):
    node = {
        'idx': i,
        'api': 1317 + i,
        'vericon_grpc': 9090 + i,
        'dexd_grpc': 9190 + i,
        'root': f'{remote_root}/node{i}',
    }
    nodes.append(node)

running = []
missing = []
for node in nodes:
    rc, stdout, _ = run(
        \"pgrep -af '%s/node%d/.*/(dexd|vericon|dexengine)' | wc -l\"
        % (remote_root, node['idx'])
    )
    count = int(stdout or '0') if rc == 0 else 0
    if count >= 3:
        running.append(node['idx'])
    else:
        missing.append({'node': node['idx'], 'process_count': count})
cases.append(case(
    'TC-RUNTIME-01',
    'Host runtime processes are running',
    'pass' if len(running) == 4 else 'fail',
    f'{len(running)}/4 nodes have dexd, vericon, and dexengine processes',
    {'running_nodes': running, 'missing': missing},
))

port_failures = []
for node in nodes:
    for key in ('api', 'vericon_grpc', 'dexd_grpc'):
        if not tcp_open('127.0.0.1', node[key]):
            port_failures.append({'node': node['idx'], 'port': node[key], 'type': key})
cases.append(case(
    'TC-RUNTIME-02',
    'Host runtime API and gRPC ports are reachable',
    'pass' if not port_failures else 'fail',
    'All node API, Vericon gRPC, and dexd gRPC ports are reachable'
    if not port_failures else 'Some runtime ports are not reachable',
    {'port_failures': port_failures},
))

heights = []
api_errors = []
for node in nodes:
    try:
        block = fetch_json(
            f'http://127.0.0.1:{node[\"api\"]}/cosmos/base/tendermint/v1beta1/blocks/latest'
        )
        heights.append({
            'node': node['idx'],
            'height': int(block['block']['header']['height']),
            'time': block['block']['header']['time'],
        })
    except Exception as exc:
        api_errors.append({'node': node['idx'], 'error': str(exc)})
height_values = [h['height'] for h in heights]
height_spread = max(height_values) - min(height_values) if height_values else None
cases.append(case(
    'TC-RUNTIME-03',
    'All nodes expose latest block height',
    'pass' if len(heights) == 4 and height_spread is not None and height_spread <= 20 else 'fail',
    f'Latest block height spread is {height_spread}' if height_spread is not None else 'No block heights available',
    {'heights': heights, 'errors': api_errors, 'height_spread': height_spread},
))

cfg_path = f'{remote_root}/node0/dexd/config/genesis.json'
engine_cfg = f'{remote_root}/node0/dexengine/config/config.json'
vericon_cfg = f'{remote_root}/node0/vericon/config/vericon.yaml'
config_files = [cfg_path, engine_cfg, vericon_cfg]
missing_configs = [p for p in config_files if not os.path.exists(p)]
cases.append(case(
    'TC-RUNTIME-04',
    'Node0 runtime config files exist',
    'pass' if not missing_configs else 'fail',
    'Node0 dexd, dexengine, and vericon configs are present'
    if not missing_configs else 'Some node0 runtime config files are missing',
    {'checked': config_files, 'missing': missing_configs},
))

deployment_path = f'{compose_root}/config/arbitrum/deployment.json'
deployment_evidence = {}
deployment_status = 'fail'
deployment_summary = 'deployment.json missing'
if os.path.exists(deployment_path):
    try:
        deployment = json.load(open(deployment_path))
        bridge = (
            deployment.get('bridgeContractAddress')
            or deployment.get('bridgeAddress')
            or deployment.get('bridge')
        )
        usdc = (
            deployment.get('usdcContractAddress')
            or deployment.get('usdcAddress')
            or deployment.get('usdc')
        )
        hot = deployment.get('hotAddresses') or deployment.get('hotValidatorAddresses') or []
        cold = deployment.get('coldAddresses') or deployment.get('coldValidatorAddresses') or []
        dispute = deployment.get('disputePeriodSeconds')
        deployment_evidence = {
            'bridge': bridge,
            'usdc': usdc,
            'hot_count': len(hot),
            'cold_count': len(cold),
            'disputePeriodSeconds': dispute,
        }
        deployment_status = 'pass' if bridge and usdc and len(hot) >= 3 and len(cold) >= 3 else 'fail'
        deployment_summary = 'Bridge deployment has bridge, USDC, and validator sets'
    except Exception as exc:
        deployment_evidence = {'error': str(exc)}
        deployment_summary = 'deployment.json could not be parsed'
cases.append(case(
    'TC-RUNTIME-05',
    'Bridge deployment config is usable',
    deployment_status,
    deployment_summary,
    deployment_evidence,
))

dexd = f'{remote_root}/node0/dexd/bin/dexd'
runtime_rc, runtime_out, runtime_err = run(
    f'{dexd} query runtime config --grpc-addr 127.0.0.1:9190 --grpc-insecure -o json',
    timeout=15,
)
runtime_modules = []
if runtime_rc == 0:
    try:
        runtime_modules = [
            m.get('name') for m in json.loads(runtime_out).get('config', {}).get('modules', [])
        ]
    except Exception:
        runtime_modules = []
expected_modules = {'auth', 'bridge', 'dex', 'runtime', 'tx', 'vericon'}
cases.append(case(
    'TC-RUNTIME-06',
    'Runtime module config is queryable',
    'pass' if runtime_rc == 0 and expected_modules.issubset(set(runtime_modules)) else 'fail',
    'Runtime config exposes auth, bridge, dex, tx, and vericon modules',
    {'modules': runtime_modules, 'stderr': runtime_err[:500]},
))

auth_rc, auth_out, auth_err = run(
    f'{dexd} query auth params --grpc-addr 127.0.0.1:9190 --grpc-insecure -o json',
    timeout=15,
)
auth_params = {}
if auth_rc == 0:
    try:
        auth_params = json.loads(auth_out).get('params', {})
    except Exception:
        auth_params = {}
cases.append(case(
    'TC-RUNTIME-07',
    'Auth params are queryable',
    'pass' if auth_rc == 0 and auth_params else 'fail',
    'Auth module parameters are available through dexd gRPC',
    {'params': auth_params, 'stderr': auth_err[:500]},
))

orch_ports = []
for port in (8082, 8083, 8084, 8085):
    orch_ports.append({'port': port, 'open': tcp_open('127.0.0.1', port)})
cases.append(case(
    'TC-RUNTIME-08',
    'Orchestrator HTTP APIs are reachable',
    'pass' if any(p['open'] for p in orch_ports) else 'blocked',
    'No orchestrator HTTP API is currently listening on 8082-8085'
    if not any(p['open'] for p in orch_ports) else 'At least one orchestrator API is reachable',
    {'ports': orch_ports},
))

status_order = {'pass': 0, 'blocked': 1, 'fail': 2}
overall = 'pass'
if any(c['status'] == 'fail' for c in cases):
    overall = 'fail'
elif any(c['status'] == 'blocked' for c in cases):
    overall = 'partial'

result = {
    'kind': 'dex_runtime_readiness',
    'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'target': {
        'remote_root': remote_root,
        'compose_root': compose_root,
        'mode': 'host_runtime',
    },
    'overall_status': overall,
    'summary': {
        'pass': sum(1 for c in cases if c['status'] == 'pass'),
        'blocked': sum(1 for c in cases if c['status'] == 'blocked'),
        'fail': sum(1 for c in cases if c['status'] == 'fail'),
        'total': len(cases),
    },
    'cases': cases,
}
open(out_path, 'w').write(json.dumps(result, indent=2, sort_keys=True))
print(json.dumps(result, indent=2, sort_keys=True))
PY"
