#!/bin/sh
set -eu

# Align uvicorn's $FORWARDED_ALLOW_IPS with TRUSTED_PROXY_IPS when not explicitly set.
if [ -z "${FORWARDED_ALLOW_IPS:-}" ]; then
    export FORWARDED_ALLOW_IPS="${TRUSTED_PROXY_IPS:-127.0.0.1,::1}"
fi

# Run as non-root `appuser` (10001:10001) while repairing any root-owned or
# mismatched files/dirs under `/data` and `/auth` (e.g. legacy Docker volumes
# or an older `docker exec` invocation) before dropping all privileges.
if [ "$(id -u)" = "0" ]; then
    data_dir="${DATA_DIR:-/data}"
    auth_dir="${AUTH_DIR:-/auth}"
    for d in "$data_dir" "$auth_dir"; do
        mkdir -p "$d"
        find "$d" \( ! -user 10001 -o ! -group 10001 \) -exec chown -h 10001:10001 {} + 2>/dev/null || true
    done
    for secret_file in \
        "$auth_dir/users.json" \
        "$auth_dir/session_secret" \
        "$auth_dir/revoked_sessions.json" \
        "$auth_dir/llm/profiles.json" \
        "$auth_dir/enrichment/enrichment.json"; do
        if [ ! -L "$secret_file" ] && [ -f "$secret_file" ]; then
            chmod 600 "$secret_file" 2>/dev/null || true
        fi
    done
    export HOME=/tmp
    exec setpriv --reuid=10001 --regid=10001 --init-groups --inh-caps=-all --ambient-caps=-all -- "$@"
fi

exec "$@"
