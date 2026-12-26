#!/bin/sh
# check-settings.sh TEST_SERVER PROGRAM [ARGUMENTS...]: that --server-settings
# leaves the constraints and the defaults of a server as they were, when it had
# some, when it had none and when each change fails halfway; and that without
# the option they are not touched. The server is kmipkit-test-server, which
# says what it has.
set -u
test_server=$1
shift
work=$(mktemp -d)
failed=0
mkfifo "$work/in"
"$test_server" "$work" <"$work/in" >"$work/out" &
exec 9>"$work/in"
trap 'exec 9>&-; wait; rm -rf "$work"' EXIT

# ask LINE: sends it to the test server, and gives the last word or words of
# its answer.
ask() {
    lines=$(wc -l <"$work/out")
    echo "$1" >&9
    tries=0
    until [ "$(wc -l <"$work/out")" -gt "$lines" ]; do
        tries=$((tries + 1))
        [ "$tries" -gt 100 ] && echo "the test server does not answer" >&2 && exit 1
        sleep 0.1
    done
    tail -n 1 "$work/out" | cut -d ' ' -f 2-
}

tries=0
until grep -q "^ready" "$work/out"; do
    tries=$((tries + 1))
    [ "$tries" -gt 100 ] && echo "the test server does not start" >&2 && exit 1
    sleep 0.1
done

# run PORT [OPTION]: the checks of the settings, and nothing else.
run() {
    port=$1
    shift
    "$program" "$@" --host localhost --tls-port "$port" --ca "$work/ca.pem" \
        --cert "$work/client.pem" --key "$work/client.key" --versions 2.1 \
        --output "$work" --verbose --only "Set " >"$work/said" 2>&1
}
program=$1
shift

for what in some none fails; do
    port=$(ask "settings $what")
    run "$port" "$@" --server-settings
    now=$(ask "settings-of $port")
    # Each of the four checks changes them, and puts them back.
    if [ "${now#* }" != kept ] || [ "${now% *}" -lt 8 ] || grep -q "left on the server" "$work/said"; then
        echo "with the settings \"$what\", --server-settings left them: $now" >&2
        grep "Set \|left" "$work/said" >&2
        failed=1
    fi
done
port=$(ask "settings some")
run "$port" "$@"
now=$(ask "settings-of $port")
if [ "$now" != "0 kept" ] || ! grep -q "needs --server-settings" "$work/said"; then
    echo "without --server-settings: $now" >&2
    failed=1
fi
[ "$failed" = 0 ] && echo "the settings of the server are left as they were"
exit "$failed"
