#!/bin/sh
# verify.sh TEST-SERVER PROGRAM [OPTIONS...]: runs PROGRAM, one of
# verifications/, against a new test server (its line `suites`), and fails if a
# check ends in anything but a pass or a clean refusal of what this server does
# not have: an error of the library, a wrong result, an answer that never came.
#
#   crates/kmipkit-test-server/verify.sh target/debug/kmipkit-test-server \
#       target/debug/kmipkit-verify --suite kmip:algorithms
#
# The report stays in $OUTPUT, if it is said.
set -eu
server=$1 program=$2
shift 2
work=$(mktemp -d)
output=${OUTPUT:-$work}
mkfifo "$work/in"
"$server" "$work" <"$work/in" >"$work/out" &
exec 9>"$work/in" # the server ends when this does
trap 'exec 9>&-; wait; rm -rf "$work"' EXIT
echo suites >&9
until grep -q '^suites ' "$work/out"; do
    kill -0 $! || exit 1
    sleep 0.1
done
read -r _ port second <<END
$(grep '^suites ' "$work/out")
END
case " $* " in # the options of the suite transfer, which only it takes
*transfer* | *" all "*)
    set -- --to-host localhost --to-port "$second" --to-ca "$work/ca.pem" \
        --to-cert "$work/client.pem" --to-key "$work/client.key" "$@"
    ;;
esac
"$program" --host localhost --tls-port "$port" \
    --ca "$work/ca.pem" --cert "$work/client.pem" --key "$work/client.key" \
    --transports ttlv-tls --name test-server --output "$output" "$@"
# The columns: Configuration, Pass, Pass flexible, Refuses, Library error, Wrong
# result, Transport error, and what was not run. A row for each version.
awk -F'|' '/^\| Configuration \| Pass \|/ { found = 1; next }
    found && !/^\|/ { exit }
    found { bad += $6 + $7 + $8; passed += $3 }
    END {
        if (!passed) print "no check passed"
        else if (bad) print bad " checks failed: see the report"
        exit !passed || bad > 0
    }' "$output/test-server-results.md"
