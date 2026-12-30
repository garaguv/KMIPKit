#!/bin/sh
# start.sh DIR: the server of PyKMIP 0.11.0 in a container, on
# 172.31.97.2:5696, TTLV over TLS 1.2 with client certificates, with the
# certificates of ../cosmian/certs.sh in DIR (made if not there). What it
# stores and its log are in the container: `docker rm -f kmipkit-pykmip`
# stops it, and with it what it stored.
#
# Its network is internal: this machine reaches the container by its address, and
# the container reaches nothing outside. Docker publishes no port of such a
# network, so that this needs Linux.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
certs=$(cd "$1" && pwd)
name=kmipkit-pykmip
address=172.31.97.2

[ -e "$certs/ca.crt" ] || "$here/../cosmian/certs.sh" "$certs"

docker build -q -t kmipkit-pykmip:0.11.0 "$here" >/dev/null
docker network inspect "$name" >/dev/null 2>&1 ||
    docker network create --internal --subnet 172.31.97.0/24 "$name" >/dev/null
if [ "$(docker network inspect -f '{{.Internal}}' "$name")" != true ]; then
    echo "the network $name has a way out: remove it (docker network rm $name)" >&2
    exit 1
fi
docker run -d --rm --name "$name" --network "$name" --ip "$address" --memory 1g \
    --cap-drop ALL --security-opt no-new-privileges \
    -v "$here/server.conf:/etc/pykmip/server.conf:ro" \
    -v "$certs/ca.crt:/certs/ca.crt:ro" \
    -v "$certs/server.crt:/certs/server.crt:ro" \
    -v "$certs/server.key:/certs/server.key:ro" \
    kmipkit-pykmip:0.11.0 >/dev/null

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
echo "the server of PyKMIP answers on $address:5696"
