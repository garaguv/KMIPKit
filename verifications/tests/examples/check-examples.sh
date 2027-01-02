#!/usr/bin/env bash
# The examples of every language against kmipkit-test-server, told to be of KMIP
# 3.0 and to name every object by a Reference, which it wants back: an example
# that kept the text of an identifier, and not the identifier, could neither use
# what it made nor remove it. The server also asks AES-GCM for its IV Length (KMIP
# 2.1, 4.16). Each has to end well, and to leave nothing. Run every night by
# .github/workflows/interop.yml.
#
#   verifications/tests/examples/check-examples.sh TEST_SERVER [LANGUAGE...]
#
# From the root of the repository, after building what cosmian/examples.sh and
# cosmian/agility-examples.sh say, which run them, and kmipkit-test-server. With
# languages, only the examples of the core of those.
set -u
test_server=$1
shift
root=$(cd "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d)
coproc SERVER { exec "$test_server" "$work"; }
trap 'kill "$SERVER_PID" 2>/dev/null; rm -rf "$work"' EXIT
read -r answer <&"${SERVER[0]}" || { echo "the test server does not start" >&2 && exit 1; }
# The names of the files that start.sh of cosmian/ gives.
for name in ca client server; do cp "$work/$name.pem" "$work/$name.crt"; done
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 | openssl pkey -pubout -out "$work/cloud.pem"
export KMIP_PROFILE='' WRAPPING_KEY="$work/cloud.pem"

ask() {
    echo "$1" >&"${SERVER[1]}"
    read -r answer <&"${SERVER[0]}"
}
failed=()
# with SERVER EXAMPLES...: runs them against a new server of that kind.
with() {
    ask "$1"
    read -r _ KMIP_PORT _ <<<"$answer"
    export KMIP_PORT
    [ "$KMIP_PORT" != 0 ] || { echo "not run: this openssl has no keys for $1" && return; }
    ask "refers $KMIP_PORT"
    local before=$answer
    "${@:2}" || failed+=("$1")
    ask "refers $KMIP_PORT"
    [ "$answer" = "$before" ] || failed+=("$1: it had objects (${before#refers }), and has ${answer#refers }")
}

# Not here: request_hook, whose Object Group is not in KMIP 3.0; transfer, which names the
# objects of the two servers by a text; listener and probe, which name none.
EXAMPLES="quickstart connect key_lifecycle encrypt sign config_secret wrap_export certificate pool async_pool
batch profiles diagnostics jwt tls_key signing_key reencrypt byok envelope tape telemetry field_encryption"
EXAMPLES=${EXAMPLES//$'\n'/ } with suites "$root/verifications/tests/examples/cosmian-examples.sh" "$work" "$@"
EXAMPLES=post_quantum with post-quantum "$root/verifications/tests/examples/cosmian-examples.sh" "$work" "$@"
[ $# -gt 0 ] || with suites "$root/verifications/tests/examples/cosmian-agility-examples.sh" "$work"

if [ ${#failed[@]} -ne 0 ]; then
    printf 'failed: %s\n' "${failed[@]}" >&2
    exit 1
fi
