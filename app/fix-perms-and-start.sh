#!/bin/bash
# Fix volume ownership (volumes may be created as root) then drop to scanner user.
chown -R scanner:scanner /app/data /home/scanner 2>/dev/null || true

# Import custom CA certificates from /app/certs/ (build-time or volume-mounted).
# This makes corporate/self-signed CAs trusted by Python, Node, curl, etc.
if ls /app/certs/*.crt 1>/dev/null 2>&1; then
    echo "[startup] Importing custom CA certificates..."
    cp /app/certs/*.crt /usr/local/share/ca-certificates/ 2>/dev/null || true
    update-ca-certificates 2>/dev/null
    # Set NODE_EXTRA_CA_CERTS to the first cert found (Node only supports one file)
    FIRST_CERT=$(ls /app/certs/*.crt 2>/dev/null | head -1)
    if [ -n "$FIRST_CERT" ]; then
        export NODE_EXTRA_CA_CERTS="/usr/local/share/ca-certificates/$(basename "$FIRST_CERT")"
    fi
    echo "[startup] CA certificates imported"
fi

# Grant scanner user access to docker socket (for on-demand HexStrike management)
if [ -S /var/run/docker.sock ]; then
    DOCKER_GID=$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock 2>/dev/null)
    if [ -n "$DOCKER_GID" ] && [ "$DOCKER_GID" != "0" ]; then
        groupadd -g "$DOCKER_GID" docker 2>/dev/null || true
        usermod -aG docker scanner 2>/dev/null || true
    else
        # Socket owned by root — make it group-readable for scanner
        chmod 666 /var/run/docker.sock 2>/dev/null || true
    fi
fi

exec su -s /bin/bash scanner -c "NODE_EXTRA_CA_CERTS='$NODE_EXTRA_CA_CERTS' exec /app/worker-entrypoint.sh"
