#!/bin/bash
# run.sh PROXY CLIENT: AWS's sample proxy for external key stores with the module
# of this repository, and all the tests of AWS's client against it, on this
# machine alone (docs/aws-external-key-store.md).
#
# PROXY and CLIENT are clones of github.com/aws-samples/aws-kms-xks-proxy and
# github.com/aws-samples/aws-kms-xksproxy-test-client, at the commits of
# .github/workflows/pkcs11.yml. Nothing is downloaded but the crates of the
# proxy, those of proxy.lock: it has no Cargo.lock of its own.
#
# The KMS is kmipkit-test-server. With KMIP_CONFIG it is the default server of
# that file: four AES keys are made there, and destroyed at the end.
# KMIPKIT_PKCS11_MODULE names another module than that of this source.
#
# It needs what the client does: curl 7.75, jq, uuidgen, xxd; and openssl.
set -euo pipefail
[ $# = 2 ] || { sed -n '2,14s/^# \{0,1\}//p' "$0" >&2; exit 2; }
proxy=$(cd "$1/xks-axum" && pwd)
client=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
for tool in curl jq uuidgen xxd openssl; do
    command -v "$tool" >/dev/null || { echo "$tool is not installed" >&2; exit 1; }
done

built() { # built DIRECTORY ARGUMENTS...: builds there, and says where the files are
    (cd "$1" && cargo build --quiet --locked "${@:2}" >&2 &&
        cargo metadata --format-version 1 --locked --no-deps | jq -r .target_directory)
}
ours=$(built "$root" -p kmipkit-cli -p kmipkit-pkcs11 -p kmipkit-test-server)/debug
cp "$here/proxy.lock" "$proxy/Cargo.lock"
theirs=$(built "$proxy" --release)/release
module=${KMIPKIT_PKCS11_MODULE:-$(ls "$ours"/libkmipkit_pkcs11.{so,dylib} 2>/dev/null || true)}

work=$(mktemp -d)
keys=()
finish() {
    status=$?
    if [ "$status" != 0 ]; then
        tail -n 40 "$work"/{proxy,module}.log >&2 || true
    fi
    [ -z "${proxy_pid:-}" ] || kill "$proxy_pid" || true
    for key in "${keys[@]}"; do
        # One that was not Active cannot be revoked, and need not be.
        "$ours/kmipkit" key revoke "$key" --reason cessation --yes >/dev/null 2>&1 || true
        "$ours/kmipkit" key destroy "$key" --yes >/dev/null || status=1
    done
    exec 9>&-
    wait || true
    rm -rf "$work"
    exit "$status"
}
trap finish EXIT

# until_it COMMAND...: waits until it works, ten seconds at most.
until_it() {
    for _ in $(seq 100); do
        if "$@" >/dev/null 2>&1; then return; fi
        sleep 0.1
    done
    echo "not in ten seconds: $*" >&2
    exit 1
}

if [ -z "${KMIP_CONFIG:-}" ]; then
    mkfifo "$work/in"
    "$ours/kmipkit-test-server" "$work" <"$work/in" >"$work/out" &
    exec 9>"$work/in"
    echo suites >&9
    until_it grep "^suites " "$work/out"
    read -r _ port _ < <(grep "^suites " "$work/out")
    export KMIP_CONFIG=$work/config.yaml
    cat >"$KMIP_CONFIG" <<END
servers:
  default:
    host: localhost
    port: $port
    ca: $work/ca.pem
    cert: $work/client.pem
    key: $work/client.key
END
fi

# random LETTERS HOW-MANY
random() { openssl rand -base64 1000 | LC_ALL=C tr -dc "$1" | cut -c "1-$2"; }
name=xks-test-$(openssl rand -hex 6)
for usage in encrypt,decrypt encrypt decrypt wrap; do
    made=$("$ours/kmipkit" key create --name "$name-${usage/,/-}" --usage "$usage" --activate --json)
    keys+=("$(jq -r .id <<<"$made")")
done

SIGV4_ACCESS_KEY_ID=$(random A-Z2-7 24)
SIGV4_SECRET_ACCESS_KEY=$(random A-Za-z0-9 48)
export SIGV4_ACCESS_KEY_ID SIGV4_SECRET_ACCESS_KEY
export URI_PREFIX=kmipkit/test
port=$((20000 + RANDOM % 10000))
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout "$work/tls.key" -out "$work/tls.pem" 2>/dev/null
(umask 077 && cat >"$work/settings.toml" <<END
[server]
ip = "127.0.0.1"
port = $port
port_http_ping = $port
region = "us-east-1"
service = "kms-xks-proxy"
[server.tcp_keepalive]
[tracing]
is_stdout_writer_enabled = true
is_file_writer_enabled = false
level = "DEBUG"
[security]
is_sigv4_auth_enabled = true
is_tls_enabled = true
is_mtls_enabled = false
[tls]
tls_cert_pem = "$work/tls.pem"
tls_key_pem = "$work/tls.key"
[[external_key_stores]]
uri_path_prefix = "/$URI_PREFIX"
sigv4_access_key_id = "$SIGV4_ACCESS_KEY_ID"
sigv4_secret_access_key = "$SIGV4_SECRET_ACCESS_KEY"
xks_key_id_set = ["$name-encrypt-decrypt", "$name-encrypt", "$name-decrypt", "$name-wrap"]
[pkcs11]
session_pool_max_size = 30
session_pool_timeout_milli = 0
session_eager_close = false
user_pin = "none"
PKCS11_HSM_MODULE = "$module"
context_read_timeout_milli = 10
[limits]
max_plaintext_in_base64 = 8192
max_aad_in_base64 = 16384
[hsm_capabilities]
can_generate_iv = false
is_zero_iv_required = false
END
)
XKS_PROXY_SETTINGS_TOML=$work/settings.toml KMIPKIT_LOG=info KMIPKIT_LOG_FILE=$work/module.log \
    "$theirs/xks-proxy" >"$work/proxy.log" 2>&1 &
proxy_pid=$!
until_it curl --silent --fail --cacert "$work/tls.pem" "https://localhost:$port/ping"

export XKS_PROXY_HOST=localhost:$port SECURE="--cacert $work/tls.pem" ANSI_ESCAPE=0
export KEY_ID=$name-encrypt-decrypt ENCRYPT_ONLY_KEY_ID=$name-encrypt
export DECRYPT_ONLY_KEY_ID=$name-decrypt IMPOTENT_KEY_ID=$name-wrap
# Through cat: it opens /dev/stderr again and again, which would empty a file. It ends
# with 0 whatever happens: its last line says it.
(cd "$client" && ./test-xks-proxy -a) 2>&1 | cat >"$work/client.log" || true
tail -n 1 "$work/client.log"
if ! tail -n 1 "$work/client.log" | grep -aq "All [0-9]* tests PASSED"; then
    grep -a "^=> Test .*FAILED" "$work/client.log" >&2 || tail -n 40 "$work/client.log" >&2
    exit 1
fi
