#!/bin/sh
# check-options.sh PROGRAM [ARGUMENTS...]: the switches, the ports, the
# lists, the IPv6 address and the suites of a battery, which are the same in
# every language. In the environment a switch says which: 0 is not yes, and
# what is neither is an error said before anything is done.
# There is no server: nothing here connects to one but to fail.
set -u
failed=0

# try CODE WORDS COMMAND...: the command ends with CODE and says WORDS.
try() {
    code=$1 words=$2
    shift 2
    said=$("$@" 2>&1)
    got=$?
    case $said in
    *"$words"*) ;;
    *) got="$got, without \"$words\"" ;;
    esac
    if [ "$got" != "$code" ]; then
        echo "expected $code, got $got: $*" >&2
        echo "$said" | head -5 >&2
        failed=1
    fi
}

required="--host is required"
for no in 0 false NO off ""; do
    try 1 "$required" env KMIPKIT_INTEROP_HELP="$no" "$@"
done
for yes in 1 true YES on; do
    try 0 "Usage:" env KMIPKIT_INTEROP_HELP="$yes" "$@"
done
for switch in HELP INSECURE ALLOW_COMMON_NAME VERBOSE; do
    try 1 "KMIPKIT_INTEROP_$switch is \"nope\"" \
        env "KMIPKIT_INTEROP_$switch=nope" "$@" --host 127.0.0.1 --tls-port 1
done
try 1 "takes no value" "$@" --insecure=no
for port in 0 65536 -1 x; do
    try 1 "--tls-port $port: a port is a number from 1 to 65535" \
        "$@" --host 127.0.0.1 --tls-port "$port"
done
try 1 "--https-port 0: a port is a number from 1 to 65535" \
    env KMIPKIT_INTEROP_HTTPS_PORT=0 "$@" --host 127.0.0.1
try 1 "--connection always: persistent or per-request" \
    "$@" --host 127.0.0.1 --tls-port 1 --connection always
for list in transports versions; do
    try 1 "--$list ,: the list is empty" "$@" --host 127.0.0.1 --tls-port 1 "--$list" ,
done
for address in 127.0.0.1 ::ffff:127.0.0.1 localhost; do
    try 1 "--ipv6-host $address: not an IPv6 address" \
        "$@" --host 127.0.0.1 --tls-port 1 --ipv6-host "$address"
done

# The suites. Every program prints the same list, and that of Rust the four
# that only it has after it.
here=$(dirname "$0")
listed=$("$@" --list-suites; echo end)
shared=$(cat "$here/../catalog/suites.txt"; echo end)
all=$(cat "$here/../catalog/suites.txt" "$here/../catalog/suites-rust.txt"; echo end)
if [ "$listed" != "$shared" ] && [ "$listed" != "$all" ]; then
    echo "--list-suites does not print verifications/catalog/suites.txt:" >&2
    "$@" --list-suites | diff "$here/../catalog/suites.txt" - | head -10 >&2
    failed=1
fi
server="--host 127.0.0.1 --tls-port 1"
# Without quotes on purpose: $server is several words.
# shellcheck disable=SC2086
{
    try 1 "--suite ,: the list is empty" "$@" $server --suite ,
    try 1 "--suite kimp: it is one of kmip, post-quantum, agility, data, signing, transfer, client, vendor" \
        "$@" $server --suite kmip,kimp
    try 1 "--suite client:polo: the parts of client are pool, async, cancel, batches, retry, hooks, errors, calls, listener, profile" \
        "$@" $server --suite client:polo
    # What a product adds is of the one that --vendor names.
    for suite in vendor kmip,vendor vendor:cosmian; do
        try 1 "--suite vendor" "$@" $server --suite "$suite"
        try 1 "needs --vendor NAME: cosmian" "$@" $server --suite "$suite"
    done
    # Asked for in the environment, as the rest.
    try 1 "--suite kimp: it is one of" env KMIPKIT_INTEROP_SUITE=kimp "$@" $server
    # An option of a suite that is not asked for, before anything is sent.
    try 1 "--server-settings is only for --suite kmip" "$@" $server --suite data --server-settings
    for option in policy policy-signers issuer; do
        try 1 "--$option is only for --suite agility" "$@" $server "--$option" x
    done
    try 1 "--file-size is only for --suite data" "$@" $server --file-size 1
    try 1 "--pkcs11-module is only for --suite signing" "$@" $server --pkcs11-module x
    for option in cloud-key to-host to-ca to-cert to-key to-profile; do
        try 1 "--$option is only for --suite transfer" "$@" $server --suite client "--$option" x
    done
    try 1 "--to-port is only for --suite transfer" "$@" $server --to-port 5696
    try 1 "--concurrency is only for --suite client" "$@" $server --concurrency 1
    try 1 "--listen is only for --suite client" "$@" $server --listen 127.0.0.1:1
    # What an option of a suite may be.
    for size in 0 1073741825 x; do
        try 1 "--file-size $size: a number from 1 to 1073741824" \
            "$@" $server --suite data --file-size "$size"
    done
    for number in 0 257 x; do
        try 1 "--concurrency $number: a number from 1 to 256" \
            "$@" $server --suite client --concurrency "$number"
    done
    for address in x 127.0.0.1 127.0.0.1:0 localhost:1; do
        try 1 "--listen $address: an IP address and a port" \
            "$@" $server --suite client --listen "$address"
    done
    try 1 "--to-port 0: a port is a number from 1 to 65535" \
        "$@" $server --suite transfer --to-host 127.0.0.1 --to-port 0
    for option in to-port to-ca to-cert to-key to-profile; do
        try 1 "--$option needs --to-host" "$@" $server --suite transfer "--$option" 1
    done
    try 1 "--to-cert needs --to-key" "$@" $server --suite transfer --to-host 127.0.0.1 --to-cert x
    try 1 "--to-key needs --to-cert" "$@" $server --suite transfer --to-host 127.0.0.1 --to-key x
    try 1 "--policy-signers needs --policy" "$@" $server --suite agility --policy-signers x
}
[ "$failed" = 0 ] && echo "the options are read as they must be"
exit "$failed"
