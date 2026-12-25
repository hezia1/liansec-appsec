#!/bin/sh
set -eu
mkdir -p /app/tool-updates
chown -R scanner:scanner /app/tool-updates
exec su -s /bin/sh scanner -c 'exec python /opt/liansec-updater/tool_updates.py serve'
