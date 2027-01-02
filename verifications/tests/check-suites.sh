#!/bin/sh
# check-suites.sh TEST_SERVER PROGRAM [ARGUMENTS...]: the suites that try what
# KMIPKit does with a server, against kmipkit-test-server, which does all they
# ask for: every check that runs has to pass. The suite kmip is not here, since
# the test server refuses most of it. SUITES says others. With signing among
# them, also what a public key that the library cannot read is called.
set -u
test_server=$1
shift
suites=${SUITES:-agility,data,signing,transfer,client}
work=$(mktemp -d)
mkfifo "$work/in"
"$test_server" "$work" <"$work/in" >"$work/out" &
exec 9>"$work/in"
trap 'exec 9>&-; wait; rm -rf "$work"' EXIT

# start LINE: says LINE to the test server, and reads the ports it answers.
start() {
    lines=$(wc -l <"$work/out")
    echo "$1" >&9
    tries=0
    until tail -n "+$((lines + 1))" "$work/out" | grep -q "^suites"; do
        tries=$((tries + 1))
        [ "$tries" -gt 100 ] && echo "the test server does not start" >&2 && exit 1
        sleep 0.1
    done
    read -r _ port second <<END
$(grep "^suites" "$work/out" | tail -n 1)
END
}

case $suites in *signing*)
    start "suites spoiled"
    "$@" --suite signing:tokens --host localhost --tls-port "$port" --ca "$work/ca.pem" \
        --cert "$work/client.pem" --key "$work/client.key" --output "$work" >"$work/said" 2>&1
    if ! grep -q "^\[.*: library error at .*public key" "$work/said" ||
        grep "^\[.*: transport error" "$work/said" >&2; then
        echo "a public key that cannot be read is not an error of the library:" >&2
        grep "^\[" "$work/said" >&2
        exit 1
    fi
    ;;
esac
start suites

# The options of each suite: one of a suite that is not asked for is an error.
case $suites in *agility*) set -- "$@" --issuer authority ;; esac
case $suites in *transfer*)
    set -- "$@" --to-host localhost --to-port "$second" --to-ca "$work/ca.pem" \
        --to-cert "$work/client.pem" --to-key "$work/client.key"
    ;;
esac
case $suites in *security*)
    set -- "$@" --other-cert "$work/other.pem" --other-key "$work/other.key" \
        --ended-cert "$work/ended.pem" --ended-key "$work/ended.key"
    ;;
esac
case $suites in *vendor*)
    set -- "$@" --vendor-cases "$(dirname "$0")/../vendors/kmipkit-test-server/cases"
    ;;
esac
# The programs that are beside the test server.
beside=$(dirname "$test_server")
case $suites in *tools*)
    set -- "$@" --cli "$beside/kmipkit" --probe "$beside/kmipkit-probe" \
        --pkcs11-module "$beside/libkmipkit_pkcs11.so"
    ;;
esac
"$@" --suite "$suites" --host localhost --tls-port "$port" --ca "$work/ca.pem" \
    --cert "$work/client.pem" --key "$work/client.key" --output "$work" >"$work/said" 2>&1
code=$?
grep "checks pass" "$work/said"
# What did not pass, one line for each: "[2.1 TTLV/TLS] row / variant: outcome".
wrong=$(grep "^\[" "$work/said" | grep -v ": not run: \|: not in this version: ")
if [ "$code" != 0 ] || [ -n "$wrong" ] || ! grep -q " checks pass" "$work/said"; then
    echo "the program ends with $code, and these checks do not pass:" >&2
    echo "$wrong" >&2
    [ "$code" != 0 ] && tail -n 5 "$work/said" >&2
    exit 1
fi
# A suite of which nothing ran says nothing.
if grep "^[a-z-]*: 0 of 0 checks" "$work/said" >&2; then
    grep "^\[.*: not run: " "$work/said" | head -n 5 >&2
    exit 1
fi
echo "every check of $suites that ran passes"
