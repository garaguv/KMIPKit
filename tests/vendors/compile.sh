#!/usr/bin/env bash
# What the eight languages make from the files of vendors/, and from vendors/example.yaml, which
# has every block, every type and every key, compiles in each of them. It writes the code of
# the example in this clone and takes it away at the end, so it asks for a clean one.
#
# It compiles what is generated, with the warnings of each language as errors, and no test: what the
# code does is looked at in the tests of each language, with the products that are here.
set -euo pipefail
cd "$(dirname "$0")/../.."

# It is all put back as it was at the end: nothing that is not in a commit can be here.
if [ -n "$(git status --porcelain)" ]; then
  echo "there are changes in this clone that are not in a commit" >&2
  exit 1
fi
out="$(mktemp -d)"
example=vendors/acme
back() {
  rm -rf "$out"
  git checkout --quiet HEAD -- bindings crates docs ides vendors
  git clean --quiet -fd -- bindings crates docs ides "$example"
}
trap back EXIT

mkdir "$example"
cp vendors/example.yaml "$example/vendor.yaml"
echo "== Generating"
cargo xtask generate
# Every language has a name for each thing, and the rest of the rules hold.
cargo xtask check

echo "== Rust"
# The tables are as they must be, and the file of each is what was made from it.
cargo test --locked -p kmipkit --features profile-files --lib -- vendors::generated the_file_of_a_vendor
RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps -p kmipkit --features profile-files

echo "== C"
# A macro is not looked at until it is used.
{
  echo '#include "kmipkit.h"'
  echo '#include "kmipkit_constants.h"'
  echo 'int main(void) {'
  sed -n 's/^#define \(KMIP_[A-Z0-9_]*\) \(0x[0-9A-F]*u\|".*"\)$/    (void)(\1);/p' \
    crates/kmipkit-ffi/include/kmipkit_constants.h
  echo '    return 0;'
  echo '}'
} > "$out/constants.c"
grep -q KMIP_ACME_TAG_RACK_POSITION "$out/constants.c"
cc -std=c11 -Wall -Wextra -Werror -fsyntax-only -I crates/kmipkit-ffi/include "$out/constants.c"

echo "== C++"
echo '#include "kmipkit/generated/constants.hpp"
static_assert(kmipkit::vendors::acme::Attribute::RackRoom.attribute_name == "rack-room");' > "$out/constants.cpp"
c++ -std=c++20 -Wall -Wextra -Werror -fsyntax-only \
  -I bindings/cpp/include -I crates/kmipkit-ffi/include "$out/constants.cpp"

echo "== Java"
# With Maven, for what the telemetry of the binding is compiled with; the warnings are errors in its pom.
mvn -B -ntp -q -f bindings/java/pom.xml compile

echo "== C#"
dotnet build --nologo -v quiet -o "$out/csharp" bindings/csharp/src/KmipKit/KmipKit.csproj

echo "== Python"
PYTHONPATH=bindings/python/src python3 -W error -c '
from kmipkit import vendors
assert vendors.Acme.Tag.RACK_POSITION == 0x54A001
assert vendors.Acme.Attribute.RACK_ROOM == ("acme", "rack-room")'

echo "== Go"
unformatted="$(gofmt -l bindings/go)"
if [ -n "$unformatted" ]; then
  echo "not formatted with gofmt: $unformatted" >&2
  exit 1
fi
# The types of the package it names, which cgo makes from the header; nothing is linked.
printf 'Name: kmipkit\nDescription: The header\nVersion: 0\nCflags: -I%s\n' \
  "$PWD/crates/kmipkit-ffi/include" > "$out/kmipkit.pc"
packages=()
for vendor in vendors/*/; do packages+=("./$(basename "$vendor")"); done
PKG_CONFIG_PATH="$out" CGO_LDFLAGS="-Wl,--unresolved-symbols=ignore-all" \
  go -C bindings/go vet "${packages[@]}"

echo "== Node.js"
(cd bindings/node && npm ci --ignore-scripts --no-audit --no-fund && npm run build && npx --no-install tsc --noEmit)

echo "The eight languages compile the example and every file of vendors/."
