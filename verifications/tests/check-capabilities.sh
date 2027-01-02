#!/bin/sh
# Exercise Markdown selection and the report against the repository test server.
set -eu
server=$1
verify=$2
work=$(mktemp -d)
mkfifo "$work/in"
"$server" "$work" <"$work/in" >"$work/out" &
pid=$!
exec 9>"$work/in"
trap 'exec 9>&-; wait "$pid"; rm -rf "$work"' EXIT
echo suites >&9
tries=0
until grep -q '^suites ' "$work/out"; do
    tries=$((tries + 1))
    [ "$tries" -lt 100 ] || exit 1
    sleep 0.1
done
read -r _ port _ <<END
$(grep '^suites ' "$work/out")
END
cat > "$work/claims.md" <<'END'
# Test declaration

## Transports

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| ttlv-tls | - | X | - |

## Operations by KMIP version

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Activate | - | X | - |
| Archive | - | X | - |
| Create | - | ? | - |
| Ping | N/A | - | - |
END
"$verify" --validate "$work/claims.md" | grep '2 declared, 1 to discover'
run() {
    "$verify" --capabilities "$work/claims.md" --host localhost --tls-port "$port" \
        --ca "$work/ca.pem" --cert "$work/client.pem" --key "$work/client.key" \
        --verbose --output "$work" "$@" >"$work/said"
}
run
report="$work/kmip-server-results.md"
grep -Fq '[Declared: Failed](#evidence-' "$report"
grep -Fq '[Discovered: Pass](#evidence-' "$report"
grep -Fq 'Server refused Archive: Operation Not Supported' "$report"
grep -Fq 'Request prepared for transport' "$report"
grep -Fq 'Response received' "$report"
grep -Fq 'Standard cleanup' "$report"
grep -Fq 'UniqueIdentifier: OBJECT_' "$report"
if grep -Fq 'UniqueIdentifier: fake-' "$report" || grep -Fq 'Ping / ' "$work/said"; then
    echo "the report disclosed an identifier or ran an unselected check" >&2
    exit 1
fi
run --test 'operations / Archive / a key' --versions 2.1 --transports ttlv-tls
grep -Fq 'Archive / a key' "$work/said"
if grep -Eq '(Activate|Create) / ' "$work/said"; then
    echo "the reproduction ran more than its selected check" >&2
    exit 1
fi
echo 'the declaration selects and reports the expected checks'
