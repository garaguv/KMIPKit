#!/bin/sh
# start.sh DIR: the PQCToday KMIP server (pqctoday-kmip, KMIP 3.0 only) on
# 127.0.0.1:5696, TTLV over TLS 1.3 with client certificates, with the
# certificates of ../common/certs.sh in DIR (made if not there). It keeps
# everything in memory, writes its log to DIR/server.log and its process
# number to DIR/server.pid, and waits until the port answers.
# `kill $(cat DIR/server.pid)` stops it, and with it what it stored.
#
# PQCTODAY_KMIP: the server's program (default: pqctoday-kmip on the PATH).
# It is built from github.com/pqctoday-org/pqctoday-hsm, folder kmip, with
# `cargo build --release --bin pqctoday-kmip` (README.md here).
#
# KMIPKIT_START_UNLESS=HOST:PORT: do not start it if something answers
# there (another server under test that must not run at the same time).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
certs=$1
server=${PQCTODAY_KMIP:-pqctoday-kmip}

answers() {
    timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null
}

if [ -n "${KMIPKIT_START_UNLESS:-}" ]; then
    if answers "${KMIPKIT_START_UNLESS%:*}" "${KMIPKIT_START_UNLESS##*:}"; then
        echo "$KMIPKIT_START_UNLESS answers: stop that server before this one" >&2
        exit 1
    fi
fi
if answers 127.0.0.1 5696; then
    echo "127.0.0.1:5696 already answers: stop that server first" >&2
    exit 1
fi
[ -e "$certs/ca.crt" ] || "$here/../common/certs.sh" "$certs"

nohup "$server" --store-memory --listen 127.0.0.1:5696 \
    --tls-cert "$certs/server.crt" --tls-key "$certs/server.key" \
    --tls-client-ca "$certs/ca.crt" >"$certs/server.log" 2>&1 </dev/null &
echo $! >"$certs/server.pid"

tries=0
until answers 127.0.0.1 5696; do
    tries=$((tries + 1))
    if [ "$tries" -ge 30 ]; then
        echo "the PQCToday KMIP server did not start:" >&2
        tail -20 "$certs/server.log" >&2
        exit 1
    fi
    sleep 1
done
echo "the PQCToday KMIP server answers on 127.0.0.1:5696"
