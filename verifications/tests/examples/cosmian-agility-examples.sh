#!/usr/bin/env bash
# The examples of crypto-agility of every language (a policy, its rollout,
# signed, with an asynchronous client; a store of a folder, of the KMS; a
# central server, by program; the mark; a check of what the KMS can do, a
# rotation, a migration; the certificates that expire; a CBOM) against the KMS that verifications/servers/cosmian/start.sh started:
# that each package makes its keys there as the policy says, refuses what it
# forbids, and follows a new version, against a real server and not only the
# fake one of the tests. The interoperability check of the packages, run every night by .github/workflows/interop.yml.
#
#   verifications/tests/examples/cosmian-agility-examples.sh <the certificates' folder>
#
# From the root of the repository, after building: cargo build -p
# kmipkit-ffi -p kmipkit-agility-ffi; mvn install of bindings/java and
# bindings/java-agility; dotnet build of
# bindings/csharp-agility/examples; cmake of bindings/cpp-agility into
# bindings/cpp-agility/build; make -C bindings/go-agility; the venv of
# bindings/python-agility with both packages (its README); npm ci and npm run
# build of bindings/node (with its addon) and bindings/node-agility. The central
# server's certificate is the KMS's, for localhost, signed by the same
# authority as the client's.
set -u
certs=$1
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root"
export KMIP_HOST=localhost KMIP_PORT="${KMIP_PORT:-5696}"
export KMIP_CA="$certs/ca.crt" KMIP_CERT="$certs/client.crt" KMIP_KEY="$certs/client.key"
export CENTRAL_CERT="$certs/server.crt" CENTRAL_KEY="$certs/server.key"
target="${CARGO_TARGET_DIR:-$root/target}"
export KMIPKIT_LIBRARY="$target/debug/libkmipkit_c.so"
export KMIPKIT_AGILITY_LIBRARY="$target/debug/libkmipkit_agility_c.so"
export PKG_CONFIG_PATH="$root/bindings/go/.pkgconfig"
unset KMIP_PROFILE KMIP_TRACE
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A folder of a central server: the sample policy, given to every client.
central() {
    local folder="$work/central-$1"
    mkdir -p "$folder"
    cp docs/agility/samples/payments.yaml "$folder/"
    printf 'format: 1\nclients:\n  - cn: "*"\n    policies: [payments]\n' > "$folder/clients.yaml"
    echo "$folder"
}

# The keys that sign the policies of the signed example.
signing=("$work/signing.pem" "$work/trusted.pem")
openssl genpkey -algorithm ed25519 -out "${signing[0]}"
openssl pkey -in "${signing[0]}" -pubout -out "${signing[1]}"

failed=()
run() {
    local name=$1
    shift
    echo "== $name"
    if ! "$@"; then
        failed+=("$name")
    fi
}

# Rust.
cargo build -q -p kmipkit-agility --examples --all-features --locked || failed+=("rust: build")
for example in policy policy_rollout policy_store policy_central policy_check policy_rotate policy_migrate \
    policy_async policy_deprecate policy_from_kmip policy_signed policy_tag policy_targeting certificate_expiry kms_cbom; do
    run "rust: $example" "$target"/debug/examples/"$example"
done

# C.
make -s -C crates/kmipkit-agility-ffi/examples KMIPKIT_LIB="$target/debug" || failed+=("c: build")
run "c: policy" crates/kmipkit-agility-ffi/examples/policy
run "c: policy_rollout" crates/kmipkit-agility-ffi/examples/policy_rollout
run "c: store" crates/kmipkit-agility-ffi/examples/store
run "c: central" crates/kmipkit-agility-ffi/examples/central "$(central c)"
run "c: policy_check" crates/kmipkit-agility-ffi/examples/policy_check "$(central c-check)"
run "c: policy_rotate" crates/kmipkit-agility-ffi/examples/policy_rotate
run "c: policy_migrate" crates/kmipkit-agility-ffi/examples/policy_migrate
for example in async from_kmip tag; do
    run "c: policy_$example" "crates/kmipkit-agility-ffi/examples/policy_$example"
done
for example in deprecate targeting; do
    run "c: policy_$example" "crates/kmipkit-agility-ffi/examples/policy_$example" "$work/c-$example"
done
run "c: certificate_expiry" crates/kmipkit-agility-ffi/examples/certificate_expiry
run "c: kms_cbom" crates/kmipkit-agility-ffi/examples/kms_cbom
run "c: policy_signed" crates/kmipkit-agility-ffi/examples/policy_signed "${signing[@]}"

# Java.
classes="$work/java"
version() { sed -n 's:^  <version>\(.*\)</version>$:\1:p' "$1/pom.xml"; }
path="bindings/java/target/kmipkit-$(version bindings/java).jar"
path+=":bindings/java-agility/target/kmipkit-agility-$(version bindings/java-agility).jar"
java=(java --enable-native-access=ALL-UNNAMED -Dkmipkit.library.path="$KMIPKIT_LIBRARY"
    -Dkmipkit.agility.library.path="$KMIPKIT_AGILITY_LIBRARY" -cp "$path:$classes")
javac -proc:none -cp "$path" -d "$classes" bindings/java-agility/examples/*.java || failed+=("java: build")
run "java: PolicyExample" "${java[@]}" PolicyExample
run "java: StoreExample" "${java[@]}" StoreExample
run "java: CentralExample" "${java[@]}" CentralExample "$(central java)"
run "java: PolicyCheckExample" "${java[@]}" PolicyCheckExample "$(central java-check)"
run "java: PolicyRolloutExample" "${java[@]}" PolicyRolloutExample
run "java: PolicyRotateExample" "${java[@]}" PolicyRotateExample
run "java: PolicyMigrateExample" "${java[@]}" PolicyMigrateExample
for example in Async Deprecate FromKmip Tag Targeting; do
    run "java: Policy${example}Example" "${java[@]}" "Policy${example}Example"
done
run "java: CertificateExpiryExample" "${java[@]}" CertificateExpiryExample
run "java: KmsCbomExample" "${java[@]}" KmsCbomExample
run "java: PolicySignedExample" "${java[@]}" PolicySignedExample "${signing[@]}"

# C#.
csharp=(dotnet bindings/csharp-agility/examples/bin/Debug/net10.0/KmipKit.Agility.Examples.dll)
run "csharp: PolicyExample" "${csharp[@]}" PolicyExample
run "csharp: StoreExample" "${csharp[@]}" StoreExample
run "csharp: CentralExample" "${csharp[@]}" CentralExample "$(central csharp)"
run "csharp: PolicyCheckExample" "${csharp[@]}" PolicyCheckExample "$(central csharp-check)"
run "csharp: PolicyRolloutExample" "${csharp[@]}" PolicyRolloutExample
run "csharp: PolicyRotateExample" "${csharp[@]}" PolicyRotateExample
run "csharp: PolicyMigrateExample" "${csharp[@]}" PolicyMigrateExample
for example in Async Deprecate FromKmip Tag Targeting; do
    run "csharp: Policy${example}Example" "${csharp[@]}" "Policy${example}Example"
done
run "csharp: CertificateExpiryExample" "${csharp[@]}" CertificateExpiryExample
run "csharp: KmsCbomExample" "${csharp[@]}" KmsCbomExample
run "csharp: PolicySignedExample" "${csharp[@]}" PolicySignedExample "${signing[@]}"

# C++.
cpp=bindings/cpp-agility/build/examples
run "c++: policy" "$cpp/agility_example_policy"
run "c++: store" "$cpp/agility_example_store"
run "c++: central" "$cpp/agility_example_central" "$(central cpp)"
run "c++: policy_check" "$cpp/agility_example_policy_check" "$(central cpp-check)"
run "c++: policy_rollout" "$cpp/agility_example_policy_rollout"
run "c++: policy_rotate" "$cpp/agility_example_policy_rotate"
run "c++: policy_migrate" "$cpp/agility_example_policy_migrate"
for example in async deprecate from_kmip tag targeting; do
    run "c++: policy_$example" "$cpp/agility_example_policy_$example"
done
run "c++: certificate_expiry" "$cpp/agility_example_certificate_expiry"
run "c++: kms_cbom" "$cpp/agility_example_kms_cbom"
run "c++: policy_signed" "$cpp/agility_example_policy_signed" "${signing[@]}"

# Python.
python=bindings/python-agility/.venv/bin/python
run "python: policy.py" "$python" bindings/python-agility/examples/policy.py
run "python: store.py" "$python" bindings/python-agility/examples/store.py
run "python: central.py" "$python" bindings/python-agility/examples/central.py
run "python: policy_check.py" "$python" bindings/python-agility/examples/policy_check.py
run "python: policy_rollout.py" "$python" bindings/python-agility/examples/policy_rollout.py
run "python: policy_rotate.py" "$python" bindings/python-agility/examples/policy_rotate.py
run "python: policy_migrate.py" "$python" bindings/python-agility/examples/policy_migrate.py
for example in async deprecate from_kmip tag targeting; do
    run "python: policy_$example.py" "$python" "bindings/python-agility/examples/policy_$example.py"
done
run "python: certificate_expiry.py" "$python" bindings/python-agility/examples/certificate_expiry.py
run "python: kms_cbom.py" "$python" bindings/python-agility/examples/kms_cbom.py
run "python: policy_signed.py" "$python" bindings/python-agility/examples/policy_signed.py "${signing[@]}"

# Go.
(cd bindings/go-agility && go build -o "$work/go/" ./examples/...) || failed+=("go: build")
run "go: policy" "$work/go/policy"
run "go: policy_rollout" "$work/go/policy_rollout"
run "go: store" "$work/go/store"
run "go: central" "$work/go/central" "$(central go)"
run "go: policy_check" "$work/go/policy_check" "$(central go-check)"
run "go: policy_rotate" "$work/go/policy_rotate"
run "go: policy_migrate" "$work/go/policy_migrate"
for example in async deprecate from_kmip tag targeting; do
    run "go: policy_$example" "$work/go/policy_$example"
done
run "go: certificate_expiry" "$work/go/certificate_expiry"
run "go: kms_cbom" "$work/go/kms_cbom"
run "go: policy_signed" "$work/go/policy_signed" "${signing[@]}"

# Node.js.
node=bindings/node-agility/examples
for example in policy store central policy-check policy-rollout policy-rotate policy-migrate \
    policy-async policy-deprecate policy-from-kmip policy-tag policy-targeting certificate-expiry kms-cbom; do
    run "node: $example.ts" node "$node/$example.ts"
done
run "node: policy-signed.ts" node "$node/policy-signed.ts" "${signing[@]}"

# The envelope (docs/envelope.md) of each language: the core's, with a key of
# this server. The examples open what they sealed, and fail with another context.
envelope() {
    local said
    said=$("$@") || { echo "$said"; return 1; }
    echo "$said"
    grep -qi "another context: integrity" <<< "$said"
}
cargo build -q -p kmipkit --example envelope --locked || failed+=("rust: envelope, build")
run "rust: envelope" envelope "$target"/debug/examples/envelope
make -s -C crates/kmipkit-ffi/examples KMIPKIT_LIB="$target/debug" || failed+=("c: envelope, build")
run "c: envelope" envelope crates/kmipkit-ffi/examples/envelope
run "java: EnvelopeExample" envelope java --enable-native-access=ALL-UNNAMED \
    -Dkmipkit.library.path="$KMIPKIT_LIBRARY" -cp "$path" bindings/java/examples/EnvelopeExample.java
dotnet build -v q bindings/csharp/examples > "$work/csharp.txt" || { cat "$work/csharp.txt"; failed+=("csharp: envelope, build"); }
run "csharp: EnvelopeExample" envelope dotnet run --no-build --project bindings/csharp/examples -- EnvelopeExample
{ cmake -S bindings/cpp -B "$work/cpp" -DCMAKE_BUILD_TYPE=Release -DKMIPKIT_CPP_BUILD_TESTS=OFF \
    && cmake --build "$work/cpp" --parallel 2 --target example_envelope; } > "$work/cpp.txt" \
    || { cat "$work/cpp.txt"; failed+=("c++: envelope, build"); }
run "c++: envelope" envelope "$(find "$work/cpp" -name example_envelope -type f | head -n 1)"
run "python: envelope.py" envelope "$python" bindings/python/examples/envelope.py
(cd bindings/go && go build -o "$work/go/envelope" ./examples/envelope) || failed+=("go: envelope, build")
run "go: envelope" envelope "$work/go/envelope"
run "node: envelope.ts" envelope node bindings/node/examples/envelope.ts

if [[ ${#failed[@]} -ne 0 ]]; then
    printf 'failed: %s\n' "${failed[@]}" >&2
    exit 1
fi
echo "every example of crypto-agility, and the envelope of every language, ran against the server"
