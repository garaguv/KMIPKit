#!/bin/sh
# start.sh DIR: the server of PyKMIP 0.11.0 in a container, on
# 127.0.0.1:5696, TTLV over TLS 1.2 with client certificates, with the
# certificates of ../cosmian/certs.sh in DIR (made if not there). What it
# stores and its log are in the container: `docker rm -f kmipkit-pykmip`
# stops it, and with it what it stored.
#
# KMIPKIT_PYKMIP_PORT: another port than 5696.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
certs=$(cd "$1" && pwd)
port=${KMIPKIT_PYKMIP_PORT:-5696}
name=kmipkit-pykmip

answers() {
    timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$port" 2>/dev/null
}

if answers; then
    echo "127.0.0.1:$port already answers: stop that server first" >&2
    exit 1
fi
[ -e "$certs/ca.crt" ] || "$here/../cosmian/certs.sh" "$certs"

docker build -q -t kmipkit-pykmip:0.11.0 "$here" >/dev/null
# A network without masquerade: the port is published, and nothing gets out.
docker network inspect "$name" >/dev/null 2>&1 ||
    docker network create -o com.docker.network.bridge.enable_ip_masquerade=false "$name" >/dev/null
docker run -d --rm --name "$name" --network "$name" --memory 1g \
    --cap-drop ALL --security-opt no-new-privileges \
    -v "$here/server.conf:/etc/pykmip/server.conf:ro" \
    -v "$certs/ca.crt:/certs/ca.crt:ro" \
    -v "$certs/server.crt:/certs/server.crt:ro" \
    -v "$certs/server.key:/certs/server.key:ro" \
    -p "127.0.0.1:$port:5696" kmipkit-pykmip:0.11.0 >/dev/null

# The port of a container answers before the server in it does.
tries=0
until docker exec "$name" grep -q "Starting connection service" /data/server.log 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -ge 30 ]; then
        echo "the server of PyKMIP did not start:" >&2
        docker logs "$name" 2>&1 | tail -20 >&2
        exit 1
    fi
    sleep 1
done
echo "the server of PyKMIP answers on 127.0.0.1:$port"
