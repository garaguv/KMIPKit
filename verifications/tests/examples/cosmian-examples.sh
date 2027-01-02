#!/usr/bin/env bash
# The examples of the core package of every language against the KMS that
# verifications/servers/cosmian/start.sh started: each has to end well there, as the
# page of the examples says. Those of crypto-agility, and the envelope, are in
# agility-examples.sh. Run every night by .github/workflows/interop.yml.
#
#   verifications/tests/examples/cosmian-examples.sh <the certificates' folder> [LANGUAGE...]
#
# From the root of the repository, after building: cargo build -p kmipkit-ffi;
# mvn install of bindings/java; bindings/python-agility's venv (its README),
# with the package `cryptography` in it for signing_key
# (verifications/runners/python/requirements.txt); npm ci and npm run build of
# bindings/node, with its addon.
#
# Not here: post_quantum (KMIP 3.0), listener and transfer (a second server),
# byok (the public key of a cloud), the probe, whose own job is the
# verification, and reencrypt: this server encrypts the name of an earlier
# output instead of the output (D27 of docs/interop/cosmian-kms-5.31.0.md).
set -u
certs=$1
shift
[[ $# -gt 0 ]] || set -- rust c java csharp cpp python go node
root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root" || exit 1
export KMIP_HOST=localhost KMIP_PORT="${KMIP_PORT:-5696}"
export KMIP_CA="$certs/ca.crt" KMIP_CERT="$certs/client.crt" KMIP_KEY="$certs/client.key"
export KMIP_PROFILE="${KMIP_PROFILE-Cosmian KMS 5.30.0}"
[[ -n "$KMIP_PROFILE" ]] || unset KMIP_PROFILE # empty: standard KMIP
target="${CARGO_TARGET_DIR:-$root/target}"
export KMIPKIT_LIBRARY="$target/debug/libkmipkit_c.so"
export PKG_CONFIG_PATH="$root/bindings/go/.pkgconfig"
unset KMIP_TRACE
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

names=(quickstart connect key_lifecycle encrypt sign config_secret wrap_export certificate pool async_pool
    batch profiles diagnostics request_hook jwt tls_key signing_key)
# EXAMPLES names others, for another server (../../tests/examples/check-examples.sh).
[[ -z "${EXAMPLES:-}" ]] || read -ra names <<<"$EXAMPLES"
failed=()
ran=0
# example LANGUAGE NAME COMMAND...: what it prints is shown if it fails.
example() {
    local name="$1: $2"
    shift 2
    ran=$((ran + 1))
    if ! timeout 60 "$@" >"$work/said" 2>&1; then
        echo "== $name"
        cat "$work/said"
        failed+=("$name")
    fi
}

for language in "$@"; do
    case $language in
    rust)
        cargo build -q -p kmipkit --examples --features tokio --locked || failed+=("rust: build")
        ;;
    c) make -s -C crates/kmipkit-ffi/examples KMIPKIT_LIB="$target/debug" || failed+=("c: build") ;;
    csharp) dotnet build -v q bindings/csharp/examples || failed+=("csharp: build") ;;
    cpp)
        { cmake -S bindings/cpp -B "$target/examples-cpp" -DCMAKE_BUILD_TYPE=Release -DKMIPKIT_CPP_BUILD_TESTS=OFF \
            && cmake --build "$target/examples-cpp" --parallel 2; } >"$work/built" || { cat "$work/built"; failed+=("cpp: build"); }
        ;;
    go)
        mkdir -p "$work/go"
        (cd bindings/go && go build -o "$work/go/" ./examples/...) || failed+=("go: build")
        ;;
    java | python | node) ;;
    *) echo "no such language: $language" >&2 && exit 1 ;;
    esac
    before=$ran
    for name in "${names[@]}"; do
        # KeyLifecycle, and in some KeyLifecycleExample.
        camel=$(sed -E 's/(^|_)(.)/\U\2/g' <<<"$name")
        case $language in
        rust) file=crates/kmipkit/examples/$name.rs command=("$target/debug/examples/$name") ;;
        c) file=crates/kmipkit-ffi/examples/$name.c command=("${file%.c}") ;;
        java)
            file=bindings/java/examples/$camel.java
            [[ -f "$file" ]] || file=bindings/java/examples/${camel}Example.java
            jar=$(ls bindings/java/target/kmipkit-*[0-9].jar)
            command=(java --enable-native-access=ALL-UNNAMED -Dkmipkit.library.path="$KMIPKIT_LIBRARY"
                -cp "$jar" "$file")
            ;;
        csharp)
            file=bindings/csharp/examples/$camel.cs
            [[ -f "$file" ]] || file=bindings/csharp/examples/${camel}Example.cs
            command=(dotnet run --no-build --project bindings/csharp/examples -- "$(basename "$file" .cs)")
            ;;
        cpp) file=bindings/cpp/examples/$name.cpp command=("$(find "$target/examples-cpp" -name "example_$name" -type f)") ;;
        python)
            file=bindings/python/examples/$name.py
            case $name in
            jwt) file=bindings/python/examples/jwt_tokens.py ;;
            byok) file=bindings/python/examples/byok_wrap.py ;;
            transfer) file=bindings/python/examples/transfer_keys.py ;;
            tape) file=bindings/python/examples/tape_key.py ;;
            esac
            command=("${PYTHON:-bindings/python-agility/.venv/bin/python}" "$file")
            ;;
        go) file=bindings/go/examples/$name command=("$work/go/$name") ;;
        node) file=bindings/node/examples/${name//_/-}.ts command=(node "$file") ;;
        esac
        # Those that need a library of others, which nothing here installs.
        case "$language $name" in
        "c tls_key" | "java tls_key" | "java jwt" | "python jwt" | "go jwt") continue ;;
        "rust telemetry" | "java telemetry" | "python telemetry" | "python field_encryption") continue ;;
        esac
        # Not every language has every example, and C++ builds that of the TLS
        # server only with the library it needs.
        [[ -n "${command[0]}" ]] || continue
        [[ -e "$file" ]] && example "$language" "$name" "${command[@]}"
    done
    echo "$language: $((ran - before)) examples"
done

if [[ ${#failed[@]} -ne 0 ]]; then
    printf 'failed: %s\n' "${failed[@]}" >&2
    exit 1
fi
echo "every example ran against the server"
