#!/bin/sh
set -eu

# Run as non-root `appuser` (10001:10001) while seamlessly migrating pre-existing
# root-owned `/data` and `/auth` Docker volumes on first start.
if [ "$(id -u)" = "0" ]; then
    for d in "${DATA_DIR:-/data}" "${AUTH_DIR:-/auth}"; do
        if [ -d "$d" ] && [ "$(stat -c %u "$d" 2>/dev/null || echo 0)" = "0" ]; then
            chown -R 10001:10001 "$d"
        fi
    done
    if [ -f "${AUTH_DIR:-/auth}/users.json" ]; then
        chmod 600 "${AUTH_DIR:-/auth}/users.json" 2>/dev/null || true
    fi
    exec setpriv --reuid=10001 --regid=10001 --init-groups --inh-caps=-all --ambient-caps=-all -- "$@"
fi

exec "$@"
