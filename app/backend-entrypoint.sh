#!/bin/bash
set -e

# Import custom CA certificates from /app/certs/ (volume-mounted by customer)
if ls /app/certs/*.crt 1>/dev/null 2>&1; then
    echo "[startup] Importing custom CA certificates..."
    cp /app/certs/*.crt /usr/local/share/ca-certificates/ 2>/dev/null || true
    update-ca-certificates 2>/dev/null
    # Node.js only supports a single extra CA file
    FIRST_CERT=$(ls /app/certs/*.crt 2>/dev/null | head -1)
    if [ -n "$FIRST_CERT" ]; then
        export NODE_EXTRA_CA_CERTS="/usr/local/share/ca-certificates/$(basename "$FIRST_CERT")"
    fi
    echo "[startup] CA certificates imported"
fi

# Drop to scanner user and start the app
# Note: su -c does not inherit env vars — pass NODE_EXTRA_CA_CERTS explicitly
# so that Node.js (Claude CLI) trusts custom CA certs
exec su -s /bin/bash scanner -c "NODE_EXTRA_CA_CERTS='$NODE_EXTRA_CA_CERTS' exec uvicorn backend.main:app --host 0.0.0.0 --port 8000"
