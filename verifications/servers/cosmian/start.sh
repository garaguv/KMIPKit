#!/bin/sh
# start.sh DIR: Cosmian KMS 5.31.0 in a container named cosmian-kms, with
# the certificates of ../common/certs.sh in DIR (made if not there), on
# 127.0.0.1:5696 (TTLV over TLS) and 127.0.0.1:9998 (HTTPS). It waits until
# both answer. `docker rm -f cosmian-kms` removes it, with what it stored.
#
# KMIPKIT_START_UNLESS=HOST:PORT: do not start it if something answers
# there (another server under test that must not run at the same time).
#
# KMIPKIT_COSMIAN_BIND=ADDRESS: the address its ports are published on
# (default 127.0.0.1, this machine only; 0.0.0.0 for a client on another
# machine, as the benchmark in the cloud has: crates/kmipkit-bench/cloud).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
certs=$1
bind=${KMIPKIT_COSMIAN_BIND:-127.0.0.1}
image=ghcr.io/cosmian/kms:5.31.0@sha256:10dcbb73557fb9fffda71e9abb49bc831f9635611fa6d7f17e7fbe25d2e8104a

answers() {
    timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null
}

# The port is open some seconds before the server speaks TLS: it is ready when
# it gives its certificate.
speaks_tls() {
    timeout 3 openssl s_client -connect "$1:$2" </dev/null 2>/dev/null |
        grep -q "BEGIN CERTIFICATE"
}

if [ -n "${KMIPKIT_START_UNLESS:-}" ]; then
    if answers "${KMIPKIT_START_UNLESS%:*}" "${KMIPKIT_START_UNLESS##*:}"; then
        echo "$KMIPKIT_START_UNLESS answers: stop that server before this one" >&2
        exit 1
    fi
fi
[ -e "$certs/ca.crt" ] || "$here/../common/certs.sh" "$certs"

docker run -d --name cosmian-kms \
    -p "$bind:5696:5696" -p "$bind:9998:9998" \
    -e COSMIAN_KMS_CONF=/etc/cosmian/kms.toml \
    -v "$here/kms.toml:/etc/cosmian/kms.toml:ro" \
    -v "$(cd "$certs" && pwd):/etc/cosmian/certs:ro" \
    "$image" >/dev/null

tries=0
until speaks_tls 127.0.0.1 5696 && speaks_tls 127.0.0.1 9998; do
    tries=$((tries + 1))
    if [ "$tries" -ge 60 ]; then
        echo "Cosmian KMS did not start:" >&2
        docker logs cosmian-kms 2>&1 | tail -20 >&2
        exit 1
    fi
    sleep 2
done
echo "Cosmian KMS answers on 127.0.0.1:5696 and 127.0.0.1:9998"
