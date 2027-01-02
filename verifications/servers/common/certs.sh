#!/bin/sh
# certs.sh DIR: a certificate authority, a server certificate for localhost
# and a client certificate (Common Name kmipkit), for Cosmian KMS and the
# battery. Test keys only: made fresh, never kept.
set -eu
dir=$1
mkdir -p "$dir"
cd "$dir"
if [ -e ca.crt ]; then
    echo "$dir/ca.crt is there already" >&2
    exit 1
fi
extensions=$(mktemp)
trap 'rm -f "$extensions"' EXIT

openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 30 \
    -keyout ca.key -out ca.crt -subj "/O=KMIPKit verification/CN=KMIPKit verification CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
    -subj "/O=KMIPKit verification/CN=localhost" 2>/dev/null
cat > "$extensions" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -sha256 -days 30 -out server.crt -extfile "$extensions" 2>/dev/null

openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr \
    -subj "/O=KMIPKit verification/CN=kmipkit" 2>/dev/null
cat > "$extensions" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -sha256 -days 30 -out client.crt -extfile "$extensions" 2>/dev/null

rm -f ./*.csr ca.srl
# The server in the container reads them as another user.
chmod 644 ./*.key
echo "certificates in $dir"
