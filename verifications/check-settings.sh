#!/bin/sh
# check-settings.sh TEST_SERVER PROGRAM [ARGUMENTS...]: what the program does
# with the constraints and the defaults of a server. That it looks at them
# before the first check, and warns on the screen and in the report; that it
# looks again at the end; that --server-settings leaves them as they were, also
# when each change fails halfway; and that without it they are not touched. The
# server is kmipkit-test-server, which says what it has.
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

# look WHAT CODE: a run of a few checks against a server with the settings
# WHAT, which ends with CODE. What it says is in "said" and "report".
look() {
    what=$1
    port=$(ask "settings $what")
    shift
    code=$1
    shift
    rm -f "$work"/*-results.md
    "$program" "$@" --host localhost --tls-port "$port" --ca "$work/ca.pem" \
        --cert "$work/client.pem" --key "$work/client.key" --versions 2.1 \
        --output "$work" --suite kmip:connection >"$work/said" 2>&1
    got=$?
    if [ "$got" != "$code" ]; then
        echo "with the settings \"$what\" the program ends with $got, not $code" >&2
        failed=1
    fi
    mv "$work"/*-results.md "$work/report"
}
# has FILE WORDS, hasnt FILE WORDS: whether that file has those words.
has() {
    grep -qF -- "$2" "$work/$1" && return
    echo "with the settings \"$what\", the $1 does not say: $2" >&2
    failed=1
}
hasnt() {
    grep -qF -- "$2" "$work/$1" || return
    echo "with the settings \"$what\", the $1 says: $2" >&2
    failed=1
}

theirs="(see the WARNING: a failure may be of the server's settings)"
types="Symmetric Key"
look none 0 "$@"
for file in said report; do
    has $file "The server says that it has no constraints of its own: it was asked before the checks."
    has $file "The server says that it has no defaults of its own: it was asked before the checks."
    hasnt $file WARNING
done
look constraints 0 "$@"
for file in said report; do
    has $file "The server has constraints of its own: $types. They apply to what this program asks too: the server may refuse a request or fill it in, so a failure may be theirs."
    has $file "The server says that it has no defaults of its own"
    has $file "$theirs"
done
has said "WARNING: The server has constraints"
has report "> [!WARNING]"
look defaults 0 "$@"
for file in said report; do
    has $file "The server has defaults of its own: $types (Cryptographic Length 192, Contact Information, whose value is not shown). They"
    has $file "The server says that it has no constraints of its own"
    # The value of an attribute that may say something of somebody.
    hasnt $file hunter2
done
look refuses 0 "$@"
for file in said report; do
    has $file "Nobody knows whether the server has constraints of its own: they could not be read ("
    has $file "Nobody knows whether the server has defaults of its own: they could not be read ("
    has $file "are not for you"
done
look drifts 1 "$@"
for file in said report; do
    has $file "The constraints of the server are not those of before the run. Before: $types. Now: none. If nobody else changed them, put them back by hand."
    hasnt $file "The defaults of the server are not"
done
has said "WARNING: The constraints of the server are not"
# Where there is no way to ask: the first server of the program.
port=$(sed -n 's/^ready \([0-9]*\) .*/\1/p' "$work/out")
run "$port" "$@"
has said "The server has no way to say its constraints: it was asked before the checks. If it has any, a failure may be theirs."
hasnt said WARNING

[ "$failed" = 0 ] && echo "the settings of the server are looked at, and left as they were"
exit "$failed"
