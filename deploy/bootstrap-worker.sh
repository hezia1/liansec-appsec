#!/bin/bash
set -e
# Prepare persistent storage, then run tools as the existing scanner account.
mkdir -p /app/data
chown scanner:scanner /app/data
if [ -S /var/run/docker.sock ]; then
  runtime_gid=$(stat -c '%g' /var/run/docker.sock)
  if ! getent group "$runtime_gid" >/dev/null; then
    groupadd -g "$runtime_gid" runtime-docker
  fi
  usermod -aG "$runtime_gid" scanner
fi
exec su -s /bin/bash scanner -c 'exec /app/worker-entrypoint.sh'
