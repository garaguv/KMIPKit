# Installing and running

Part of the [C# guide](../csharp.md). What the binding needs, how to add it to
a .NET project, how it locates `kmipkit_c`, and how to build or ship it.

From 1.1.0 on, the NuGet package carries the C library it runs on, for
every platform of a release: add the package and run.

```bash
dotnet add package KmipKit
dotnet run
```

`Kmip.LibraryVersion` and `Kmip.OpenSslVersion` say which library and which
OpenSSL the program runs with. What is inside the package, and how to use a
library of your own instead, is [below](#the-library-inside-the-package).

The binding is two parts: the managed assembly (`KmipKit.dll`, .NET 8, no
other NuGet dependency) and the library itself, in Rust, behind its C ABI
(`libkmipkit_c.so` on Linux, `libkmipkit_c.dylib` on macOS, `kmipkit_c.dll`
on Windows), one build per system and processor. The assembly needs a
`kmipkit_c` of the binary interface it was generated for (`Abi.AbiVersion`,
checked against `Kmip.AbiVersion`; [the library and the
package](#the-library-and-the-package)). Up to 1.0.0 the package had no
library: it came from the archive of a C release or a build
([a library of your own](#a-library-of-your-own)). They are released apart,
each with its own version.

## Requirements

Where the program runs:

| | Version | For |
|---|---|---|
| .NET runtime | .NET 8 (LTS) or later | Targets `net8.0` and uses source-generated `[LibraryImport]` P/Invoke and `NativeLibrary.SetDllImportResolver`. |
| OpenSSL | 3.0 or later, or none | From 1.1.0 on, nothing to install: on Linux the package's library uses the system's OpenSSL 3 (`libssl.so.3`) if it has one, and else carries its own; on macOS and Windows it carries its own ([which, and why](#the-library-inside-the-package)). A library of your own built from source, or from a Linux archive of a C release, needs the system's ([OpenSSL in the prebuilt libraries](../releases.md#openssl-in-the-prebuilt-libraries)). |

To build the NuGet package and the native library from source, also:

| | Version | For |
|---|---|---|
| .NET SDK | 8.0 or later | Building, testing and packing `bindings/csharp`. |
| Rust | 1.94 or later | Building the native library ([platforms.md](../platforms.md#what-every-language-needs)). |
| OpenSSL's headers | 3.0 or later | Building the native library. |
| A C compiler | | The Rust build of OpenSSL's bindings needs one. The C# binding itself has no C code. |

TLS is done by OpenSSL inside the native library, not by .NET's `SslStream`,
`HttpClient`, or `X509Store` ([Connecting](connecting.md#openssl-not-nets-tls)).

## In a .NET project

The NuGet package ID is **`KmipKit`**, published to NuGet by the release
workflow with the release `csharp-vX.Y.Z` ([releases](../releases.md#nuget)). The latest is 1.6.1.

```bash
dotnet add package KmipKit
```

Or in your `.csproj`:

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="KmipKit" Version="1.6.1" />
  </ItemGroup>
</Project>
```

From 1.1.0 on the package's library goes to the build output by itself
(`runtimes/<rid>/native/`, or next to the program for a build for one
runtime identifier). With 1.0.0, or [a library of your own](#a-library-of-your-own),
the program is given `kmipkit_c` from a C release archive or a build.

To use an unreleased commit from a local clone, pack it into a local directory
and reference that folder as a NuGet source (that package has no C library
inside: the release puts it in with `-p:KmipKitNative=<directory>`, and the
program is given the one cargo builds):

```bash
dotnet pack bindings/csharp/src/KmipKit/KmipKit.csproj -c Release -o ./local-packages
dotnet add package KmipKit --source ./local-packages
```

## From a release's files

[The release of KMIPKit](../releases.md#one-release-for-every-package) has the NuGet package and the native library, each with its own
version ([what a release contains](../releases.md#what-a-release-contains)); up to 1.3.0 each had a
release of its own, `csharp-vX.Y.Z` and `c-vA.B.C`.
Check what you download against its checksums and its attestations
first ([checking a download](../releases.md#checking-a-download)).

**The native library.** From 1.1.0 on the package has it, and this is
needed only for [a library of your own](#a-library-of-your-own) (and for
1.0.0). It is the one in the same release, or a newer
one of its ABI. For
`KmipKit` 1.6.1 it is `c-v1.6.1`. Unpack `kmipkit_c-A.B.C-<platform>.tar.gz` (`.zip` on
Windows) for `linux-x86_64`, `linux-aarch64`, `macos-arm64`, `macos-x86_64` or
`windows-x86_64`:

| Platform | The file, in the unpacked archive | |
|---|---|---|
| Linux | `lib/libkmipkit_c.so` | Links to the system's OpenSSL 3. |
| macOS | `lib/libkmipkit_c.dylib` | OpenSSL inside. |
| Windows | `bin/kmipkit_c.dll` | OpenSSL inside. |

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/vX.Y.Z/kmipkit_c-A.B.C-linux-x86_64.tar.gz
tar -xzf kmipkit_c-A.B.C-linux-x86_64.tar.gz
export KMIPKIT_LIBRARY=$PWD/kmipkit_c-A.B.C-linux-x86_64/lib/libkmipkit_c.so
dotnet run
```

The headers, the static library and `kmipkit.pc` of the archive are for C
programs: C# needs none of them.

**The `.nupkg`, without NuGet.org.** The release carries
`KmipKit.X.Y.Z.nupkg`, which you can install from a local folder or push to an
internal NuGet feed.

## Building from source

For another platform, a library that links to the system's OpenSSL everywhere,
or an unreleased commit:

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build -p kmipkit-ffi --release          # target/release/libkmipkit_c.so (.dylib, kmipkit_c.dll)
dotnet build bindings/csharp/KmipKit.sln -c Release
dotnet pack bindings/csharp/src/KmipKit/KmipKit.csproj -c Release -o bindings/csharp/nupkg
```

`--release` is the build to deploy: about a tenth of the size of the debug
build that `cargo build -p kmipkit-ffi` leaves in `target/debug/`, which is
over 100 MB on Linux. Both behave the same. `AsyncPool` and `Probe` are in it by
default (the features `async` and `probe`). It links to the system's OpenSSL;
`--features vendored-openssl` builds OpenSSL from source inside it, which needs
Perl (and NASM on Windows).

To run the full test suite against `kmipkit-test-server`:

```bash
cargo build -p kmipkit-ffi -p kmipkit-test-server
dotnet test bindings/csharp/KmipKit.sln
```

**F# and VB.NET** call the same assembly: there are no C#-only source
generators or reflection hooks required of the caller. Nullable reference types
are annotated throughout (`#nullable enable`), and `KmipKit.xml` provides full
IntelliSense documentation. Neither F# nor VB.NET is tested by CI.

## Finding the native library

The native library is loaded once per process, on the first call that needs it
(or explicitly with `Kmip.LoadLibrary(path)`). `Library` installs a
`NativeLibrary.SetDllImportResolver` callback for the `KmipKit` assembly and
searches in this order:

| | Where | Meant for |
|---|---|---|
| 1 | The path given to `Kmip.LoadLibrary(path)` | Code that locates the native binary itself before any KMIP call. |
| 2 | The file named by the environment variable `KMIPKIT_LIBRARY` | Deployments, containers, and scripts: `KMIPKIT_LIBRARY=/opt/app/lib/libkmipkit_c.so`. |
| 3 | `<AppContext.BaseDirectory>/<file>` | A native library placed right next to the executable or `KmipKit.dll`. |
| 4 | `<AppContext.BaseDirectory>/runtimes/<rid>/native/<file>` | Standard .NET RID layout (`linux-x64`, `linux-arm64`, `osx-arm64`, `osx-x64`, `win-x64`). |
| 5 | From 1.1.0 on, the package's own (`kmipkit_c-system`, `kmipkit_c-bundled`), where the build put it | Everything else: [the library inside the package](#the-library-inside-the-package). |
| 6 | One installed on the system. Linux: `libkmipkit_c.so.2`, then `libkmipkit_c.so`, where the system's loader looks (`LD_LIBRARY_PATH`, the directories of `ldconfig`); the number is the ABI. macOS: `libkmipkit_c.2.dylib`, then `libkmipkit_c.dylib`, in `/usr/local/lib`. Windows: `kmipkit_c.dll` next to the program or in `System32` | A package built without the libraries, or a platform it has none for. |

Rows 1 and 2 name the **file**, not its directory. When `Kmip.LoadLibrary(path)`
or `KMIPKIT_LIBRARY` is set, only that file is tried: if it cannot be loaded,
loading fails at once with `DllNotFoundException` rather than silently falling
back to another copy. A library found in rows 3 and 4 wins over the
package's; if it is of another ABI than the package's, the package's is used
instead. One installed on the system is the last, from 1.6.0 on: `KMIPKIT_LIBRARY`
names it if it is the one to use. Neither the working directory nor, on Windows, `PATH` is searched, not even
for a name without a directory in rows 1 and 2: write `./libkmipkit_c.so`.

A program with more rights than who started it (setuid, setgid, or a file with
capabilities) does not read `KMIPKIT_LIBRARY`, `KMIPKIT_AGILITY_LIBRARY` nor
`KMIPKIT_OPENSSL`: who started it wrote its environment. It calls
`Kmip.LoadLibrary(path)`. On macOS, from 2.0.0 on, row 6 is for such a program only if
`/usr/local/lib` is root's and nobody else may write in it.

Calling `Kmip.LoadLibrary(path)` after the library is
already loaded throws `InvalidOperationException` (calling `Kmip.LoadLibrary()`
with `null` is a no-op once loaded).

The file's own dependencies are resolved by the operating system's loader:
OpenSSL 3 must be on the loader's search path unless the library carries OpenSSL
inside (the package's on macOS and Windows, its second one on Linux, and the
macOS and Windows release archives do). For a build from source on
Windows, put OpenSSL's `bin` directory in `PATH`
(`C:\Program Files\OpenSSL\bin` in CI).

When the library cannot be found or loaded, every call that touches native code
throws `DllNotFoundException`, listing every candidate path tried
([troubleshooting](troubleshooting.md#dllnotfoundexception-the-library-is-not-found)).

### The library inside the package

From 1.1.0 on, the package has the C library of the same release of the
repository for `linux-x64`, `linux-arm64`, `osx-arm64`, `osx-x64` and
`win-x64`, in `runtimes/<rid>/native/`, with OpenSSL's licence
(`LICENSE-OpenSSL.txt`). Two on Linux, one elsewhere:

| Platform | `kmipkit_c-system`: linked to the system's OpenSSL 3 | `kmipkit_c-bundled`: OpenSSL built in |
|---|---|---|
| Linux | Tried first: the distribution's updates of OpenSSL, and its configuration, apply; [with a FIPS provider](../fips.md). | Used when the first does not load (no `libssl.so.3`). |
| macOS, Windows | None: the system has no OpenSSL to link to. | Used. |

`KMIPKIT_OPENSSL=system` or `bundled` takes only that one; `system` on
macOS or Windows is an error, as is any other value
([configuration](../configuration.md#the-library-inside-the-packages)).
`Kmip.OpenSslVersion` says which OpenSSL is in use. A fix of OpenSSL
reaches the `bundled` library only with a new release of the package
([releases](../releases.md#openssl-in-the-prebuilt-libraries)). The names
differ from `kmipkit_c` so that a library of your own, with that name, is
never mistaken for the package's.

The package `KmipKit.Agility` does the same for its library, and takes the
OpenSSL the core's took ([agility](agility.md)).

### A library of your own

A library built from source, one with a newer OpenSSL, or one for a
platform the package does not cover: name it with `KMIPKIT_LIBRARY` or
`Kmip.LoadLibrary(path)`, or put it next to the program (rows 1 to 4
above). From the archive of a C
release, as 1.0.0 needed: [from a release's files](#from-a-releases-files).

### The library and the package

The assembly is generated for one binary interface of the C library, its ABI
(`Abi.AbiVersion`, `2` today). When the library is loaded, `KmipKit` calls
`kmip_abi_version()` and refuses a library of another ABI, or without that
function. One that the program or `KMIPKIT_LIBRARY` names, and the
package's own, are refused with `InvalidOperationException` naming the file
and both ABI numbers
([troubleshooting](troubleshooting.md#the-library-has-another-abi)). One
found in rows 3, 4 and 6 is passed over; if no other is found, the
`DllNotFoundException` says why it was.
`Kmip.AbiVersion` gives the loaded library's ABI and `Kmip.LibraryVersion` its
version string. `Kmip.LibraryPath`, from 1.3.0 on, is the file it was loaded from,
or only its name when the system's loader or .NET's found it, since they do not say
where.

`Kmip.HasAsync` and `Kmip.HasProbe` report whether the loaded `kmipkit_c`
exports the optional `async` and `probe` features. Calling `AsyncPool.Open` or
`Probe.Run` against a library built without the corresponding feature throws
`NotSupportedException`.

A package and a library work together when they have the same ABI and the
library is the release the package was generated against, or a newer one
([releases](../releases.md#the-abi-of-the-c-library)).

## NativeAOT compatibility

`KmipKit.csproj` sets `<IsAotCompatible>true</IsAotCompatible>` and uses
source-generated `[LibraryImport("kmipkit_c")]` P/Invoke declarations and
`[UnmanagedCallersOnly]` function pointers for all native callbacks. There is no
runtime marshalling reflection, no `Marshal.GetFunctionPointerForDelegate`, and
no dynamic code generation. The analyzers of trimming and of NativeAOT that
`IsAotCompatible` turns on run in every build of `KmipKit`, where a warning
is an error: that is what checks it. No job of CI publishes a program with
`<PublishAot>true</PublishAot>`.
The native library is still loaded dynamically via `NativeLibrary`: from
1.1.0 on, `dotnet publish -r <rid>` puts the package's next to the
executable, where it is found; a library of your own goes there too, or in
`runtimes/<rid>/native/`.

## What to ship

| | |
|---|---|
| `KmipKit.dll` | Included automatically by `dotnet publish` from the NuGet package. |
| The native library | From 1.1.0 on, included by `dotnet publish` from the package too: nothing else to ship. A library of your own: one build per OS and architecture the program runs on, of matching ABI (`Abi.AbiVersion`), next to the app, in `runtimes/<rid>/native/`, or pointed to by `KMIPKIT_LIBRARY` or `Kmip.LoadLibrary(path)`. |
| OpenSSL 3 | Only for a library of your own built from source or from a Linux release archive: installed on the machine or container image. The package's carries its own where the system has none. |

On Linux the native library also links to the glibc it was built against: build
on a system no newer than the oldest target system. The Linux release archives
require glibc 2.34 or newer (RHEL 9, Debian 12, Ubuntu 22.04 and newer). Alpine
(musl) is not tested.

## Where it is tested

On every change, and every week, `.github/workflows/csharp.yml` builds
`kmipkit_c` and `kmipkit-test-server`, runs `cargo xtask csharp --check`, runs
`dotnet build`, `dotnet test`, and `dotnet pack` on three platforms with .NET 8:

| | .NET 8 (`8.0.x`) |
|---|:---:|
| Linux x86-64 (`ubuntu-latest`) | yes |
| macOS arm64 (`macos-latest`) | yes |
| Windows x86-64 (`windows-latest`) | yes |

Of .NET 9 and later, one thing is tested: on Linux, the
[encrypted columns](field-encryption.md) of `KmipKit.AspNetCore` with .NET 10 and
EF Core 10. The systems no job covers (Linux arm64, musl, 32-bit systems) are in
[platforms.md](../platforms.md#what-is-not-tested).
