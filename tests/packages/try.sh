#!/usr/bin/env bash
# The jars, the NuGet or the npm packages of a release, in an empty project, with no
# C library on the system nor named: a program that prints the version of
# the library and of its OpenSSL and reads a policy with crypto-agility.
#
#   tests/packages/try.sh java <directory with the two jars> <work directory>
#   tests/packages/try.sh csharp <directory with the two .nupkg> <work directory>
#   tests/packages/try.sh node <directory with the two .tgz> <work directory>
#
# On Linux it runs twice: as it comes, which has to use the system's OpenSSL 3
# (the machine needs one), and with KMIPKIT_OPENSSL=bundled. The
# release workflow runs it on each platform (job try-packages).
set -euo pipefail
language="$1" packages="$(cd "$2" && pwd)" work="$3"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
# A path as the programs of the system read it (Windows: C:\...).
native() { if command -v cygpath > /dev/null; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
# Nothing of the machine's: neither a library named nor a path to one.
unset KMIPKIT_LIBRARY KMIPKIT_AGILITY_LIBRARY KMIPKIT_OPENSSL LD_LIBRARY_PATH DYLD_LIBRARY_PATH

case "$language" in
  java)
    separator=':'
    case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) separator=';' ;; esac
    jars=""
    while read -r jar; do jars+="$(native "$jar")$separator"; done < <(find "$packages" -maxdepth 1 -name 'kmipkit*.jar' \
      ! -name '*-sources.jar' ! -name '*-javadoc.jar' | sort)
    classes="$(native "$work/classes")"
    javac -cp "$jars" -d "$classes" "$(native "$here/Main.java")"
    run() { java --enable-native-access=ALL-UNNAMED -cp "$jars$classes" Main; }
    ;;
  csharp)
    # Only the packages here: nothing else is fetched, and the machine's
    # cache of packages is neither read nor written.
    NUGET_PACKAGES="$(native "$work/packages")"
    export NUGET_PACKAGES
    cat > "$work/nuget.config" <<XML
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="here" value="$(native "$packages")" />
  </packageSources>
</configuration>
XML
    version_of() { find "$packages" -maxdepth 1 -name "$1.[0-9]*.nupkg" | sed "s/.*\/$1\.\(.*\)\.nupkg/\1/"; }
    cat > "$work/Try.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="KmipKit" Version="$(version_of KmipKit)" />
    <PackageReference Include="KmipKit.Agility" Version="$(version_of KmipKit.Agility)" />
  </ItemGroup>
</Project>
XML
    cp "$here/Program.cs" "$work/"
    dotnet build "$(native "$work/Try.csproj")" -c Release -o "$(native "$work/bin")" --nologo -v quiet
    run() { dotnet "$(native "$work/bin/Try.dll")"; }
    ;;
  node)
    # Only the packages here: npm fetches nothing.
    files=()
    while read -r file; do files+=("$(native "$file")"); done < <(find "$packages" -maxdepth 1 -name 'kmipkit*.tgz' | sort)
    echo '{ "private": true }' > "$work/package.json"
    cp "$here/try.cjs" "$here/try.mjs" "$work/"
    (cd "$work" && npm install --offline --ignore-scripts --no-audit --no-fund "${files[@]}")
    # As an ES module, and from CommonJS.
    run() { (cd "$work" && node try.mjs && node try.cjs); }
    ;;
  *) echo "try.sh: java, csharp or node, not $language" >&2; exit 2 ;;
esac

# The OpenSSL inside: the one that Cargo.lock has.
inside="$(sed -n '/^name = "openssl-src"$/{n;s/^version = ".*+\(.*\)"$/\1/p;}' "$here/../../Cargo.lock")"
[ -n "$inside" ] || { echo "try.sh: no openssl-src in Cargo.lock" >&2; exit 1; }
# Whether a program said that it has the OpenSSL of a pattern; without one, that inside.
has() {
  grep -qE "^kmipkit_c [0-9.]+, OpenSSL ${2:-${inside//./\\.}} " <<< "$1" ||
    { echo "try.sh: not the OpenSSL expected (${2:-$inside})" >&2; exit 1; }
}

output="$(run)"
printf '%s\n' "$output"
if [ "$(uname -s)" = Linux ]; then has "$output" '3\.[0-9.]+'; else has "$output"; fi
grep -q 'read the policy smoke' <<< "$output"
if [ "$(uname -s)" = Linux ]; then
  bundled="$(KMIPKIT_OPENSSL=bundled run)"
  printf 'KMIPKIT_OPENSSL=bundled:\n%s\n' "$bundled"
  has "$bundled"
  grep -q 'read the policy smoke' <<< "$bundled"
fi
