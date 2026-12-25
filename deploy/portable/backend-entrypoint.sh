#!/bin/bash
set -euo pipefail

# Import custom CA certificates from /app/certs/ (volume-mounted by operator)
if ls /app/certs/*.crt 1>/dev/null 2>&1; then
    echo "[startup] Importing custom CA certificates..."
    cp /app/certs/*.crt /usr/local/share/ca-certificates/ 2>/dev/null || true
    update-ca-certificates 2>/dev/null
    FIRST_CERT=$(ls /app/certs/*.crt 2>/dev/null | head -1)
    if [ -n "$FIRST_CERT" ]; then
        export NODE_EXTRA_CA_CERTS="/usr/local/share/ca-certificates/$(basename "$FIRST_CERT")"
    fi
    echo "[startup] CA certificates imported"
fi

# Ensure writable data directory
mkdir -p /app/data
chown scanner:scanner /app/data 2>/dev/null || true

# Drop to scanner user safely without shell interpolation of env values.
exec su -p -s /bin/bash scanner -c \
    'exec uvicorn backend.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips="${FORWARDED_ALLOW_IPS:-127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16}" --timeout-graceful-shutdown 30'
