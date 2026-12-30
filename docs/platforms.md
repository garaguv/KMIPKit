# Platforms and requirements

What KMIPKit needs to be built and used, and where it is tested. "Tested"
here means that a job of the continuous integration builds and runs it on
every change ([testing.md](testing.md#continuous-integration)); the
workflow files in [`.github/workflows/`](../.github/workflows) are the
evidence.

## What every language needs

What builds the library from source. A program that takes a prebuilt
library does not need it: the C archives of a release and the packages of
Python, Java, C# and Node.js carry `kmipkit_c` already built
([prebuilt libraries](#prebuilt-libraries-of-a-release)).
The Rust crate from crates.io, a binding on a platform without a prebuilt
library, and any commit that is not released are built from source
([releases](releases.md)):

| | Needed | Why |
|---|---|---|
| Rust toolchain | 1.94 or later (the stable channel) | The library is Rust. The oldest version is checked on every change (`msrv` in `ci.yml`). |
| OpenSSL | 3.0 or later, with its headers and, on Linux and macOS, `pkg-config` | TLS. Built from source, the library links to the system's OpenSSL. The feature `vendored-openssl` of `kmipkit-ffi` builds OpenSSL into it instead, which needs `perl` rather than OpenSSL's headers ([C building](c/building.md)); the macOS and Windows archives of a release, and every Python wheel, are built that way ([which OpenSSL each file has](releases.md#openssl-in-the-prebuilt-libraries)). |
| A C compiler | `cc`, `clang` or MSVC | The build of the `openssl-sys` crate needs one. |

On Debian and Ubuntu those are the packages `build-essential`, `pkg-config`
and `libssl-dev`, plus Rust from <https://rustup.rs>. On macOS, OpenSSL is
Homebrew's. On Windows the build is told where OpenSSL is with
`OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR`, as the workflows do.

## What each language adds

| Language | Version | Also needed | Guide |
|---|---|---|---|
| Rust | 1.94 or later | Nothing. The asynchronous client is the feature `tokio`. | [rust.md](rust.md) |
| C | C11; the header is also checked as C++11 and C++17 | `make` or CMake for the examples | [c-abi.md](c-abi.md) |
| Java | 22 or later | Maven to build. No JNI: the Foreign Function & Memory API. | [java.md](java.md) |
| C# (.NET) | .NET 8 (LTS) or later | .NET 8 SDK to build. Source-generated `[LibraryImport]` P/Invoke; NativeAOT compatible. | [csharp.md](csharp.md) |
| C++ | C++20 | CMake 3.21+ (`find_package(kmipkit-cpp)` or `pkg-config`). Zero third-party runtime dependencies. | [cpp.md](cpp.md) |
| Python | 3.10 or later | Nothing: `ctypes`. | [python.md](python.md) |
| Go | 1.24 or later | cgo, so a C compiler; on Windows, a MinGW-w64 GCC. | [go.md](go.md) |
| Node.js | 22.13 or later | Nothing to use it from npm. To build it: a C compiler; npm brings the headers and the tools, by its lock file. | [node.md](node.md) |

C, Java, C#, C++, Python, Go and Node.js load the native library `kmipkit_c`
(`libkmipkit_c.so`, `libkmipkit_c.dylib`, `kmipkit_c.dll`), built with
`cargo build -p kmipkit-ffi`. No binding has a dependency outside its
language's standard library
([supply chain](evaluating/supply-chain.md#what-each-binding-adds)).

## OpenSSL: installed apart, or inside

TLS is done with OpenSSL ([decision 0008](decisions/0008-tls-with-openssl.md)).
Whether a program's machine needs it installed depends on the language and
the system:

| Language | Linux | macOS | Windows |
|---|---|---|---|
| Python, wheel from PyPI | Inside | Inside | Inside |
| Java and C#, the package from Maven Central or NuGet, from 1.1.0 on | The system's OpenSSL 3 if installed, else inside (the package has both libraries) | Inside | Inside |
| Node.js, the package, from its first release on | The same as Java and C# | Inside | Inside |
| Java, C#, C++, Go, C, with a release archive of the C library (as the command `kmipkit-library` of Go and the option `KMIPKIT_CPP_FETCH_C` of C++ fetch) | Installed: OpenSSL 3 (every supported distribution has it) | Inside | Inside |
| The programs `kmipkit` and `kmipkit-probe`, from their release archives | Installed: OpenSSL 3 | Inside | Inside |
| The Terraform provider, the PKCS#11 module, and the image for Kubernetes (Linux only) | Inside | Inside | Inside |
| The PKCS#11 module, the archives `-system-openssl`, from 1.5.0 on | Installed: OpenSSL 3 | | |
| Rust (the crate, compiled into the program) | Installed, with its headers, to build | Installed, with its headers, to build | Installed, with its headers, to build |
| Any language, the library built from source | Installed, unless built with `vendored-openssl` | The same | The same |

Why:

- **Linux: the system's.** Every distribution has OpenSSL 3 and keeps it
  up to date: a fix of a vulnerability reaches every program at once,
  without a new release of KMIPKit, and the system's configuration of OpenSSL
  is used, its FIPS provider among it ([what that covers](fips.md)). A library with its own OpenSSL would lose both.
- **macOS and Windows: inside.** Neither system has an OpenSSL a library
  can link to (each has TLS of its own), and a library that needed one
  installed by hand would not load on a machine without it. The cost: a
  fix of OpenSSL needs a new release of everything that carries it (the C
  library, the Python and npm packages, from 1.1.0 on the jars and the NuGet
  packages, the programs, the Terraform provider and the PKCS#11 module), and
  no FIPS provider comes inside ([which can load one](fips.md#what-each-package-can-use)).
- **The PKCS#11 module, from 1.5.0 on: two archives for Linux.** The usual one has OpenSSL inside,
  because the OpenSSL of the program may be the one that calls it. The other links the system's, for a system that has to use its
  FIPS provider ([which to take](pkcs11.md#with-the-openssl-of-the-system)).
- **Java and C#, from 1.1.0 on, and Node.js: both on Linux.** The package carries the
  library linked to the system's OpenSSL, tried first, and one with OpenSSL
  inside, for a system without OpenSSL 3 (a minimal container image).
  `KMIPKIT_OPENSSL=system|bundled` forces one
  ([configuration](configuration.md#the-library-inside-the-packages)).
- **Python: always inside.** A wheel must carry what it needs (the
  `manylinux` rules do not let it link the system's `libssl`), as every
  wheel that uses OpenSSL does.
- **Rust: the program's choice.** The crate is compiled into each program,
  and, as is usual in Rust, links the system's OpenSSL. To carry OpenSSL
  inside the program instead, add to its `Cargo.toml`
  `openssl = { version = "0.10", features = ["vendored"] }`: Cargo then
  builds OpenSSL from source for every crate of the program, KMIPKit
  included (it needs Perl and `make`, and takes a few minutes).

Which OpenSSL each file of a release carries, and how a fix of OpenSSL is
released, is in [releases](releases.md#openssl-in-the-prebuilt-libraries).

## Prebuilt libraries of a release

The release workflow builds the C library, and the Python wheels, the
jars and the NuGet packages (from 1.1.0 on) and the npm packages (from 1.3.0
on) that carry it, for Linux x86-64 and arm64 (glibc 2.34 or newer, OpenSSL 3: RHEL
9, Debian 12, Ubuntu 22.04 and newer), macOS arm64 and x86-64 (11 or
newer) and Windows x86-64. [releases.md](releases.md#what-a-release-contains)
has the table and which OpenSSL each uses. Every release publishes them
(the latest, 1.6.1): the archives `kmipkit_c-1.6.1-<platform>.tar.gz`
(`.zip` on Windows) on the GitHub release
[`v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1),
and the packages on their registries
([which](releases.md#registries)). The programs
[`kmipkit-probe`](probe.md) and [`kmipkit`](cli.md) and the
[PKCS#11 module](pkcs11.md) have archives for the same five platforms on
their own releases (the module two for each Linux, from 1.5.0 on); the [Terraform provider](terraform.md) and the
[image for Kubernetes](kubernetes.md) say theirs. A program finds out which OpenSSL it runs with by
asking the library (`kmip_openssl_version()` and its counterpart in each
language, from 1.1.0 on).

## Where it is tested

The systems are GitHub's hosted runners `ubuntu-latest`, `macos-latest` and
`windows-latest`: at the time of writing, Linux on x86-64, macOS on arm64
and Windows on x86-64.

| What | Linux | macOS | Windows | Workflow |
|---|:---:|:---:|:---:|---|
| The tests of the Rust workspace (`cargo test --workspace`), with the asynchronous client: the default feature of `kmipkit-ffi`, `async`, turns on the feature `tokio` of `kmipkit` for every crate of the workspace | yes | yes | yes | `ci.yml` |
| The tests of the Rust library without the asynchronous client (`cargo test -p kmipkit`) | yes | yes | yes | `ci.yml` |
| Clippy, warnings as errors: the workspace, the library without the asynchronous client, the C library without its asynchronous pool and the probe | yes | | | `ci.yml` |
| Build with the oldest Rust supported (1.94): the workspace, and the library without the asynchronous client | yes | | | `ci.yml` |
| The C library and its examples built as a C program would | make, CMake | make, CMake | CMake | `ci.yml` |
| The C test program, with the address and undefined-behaviour sanitizers | yes | yes | | `ci.yml` (part of the Rust tests; Unix only) |
| The stack each call uses, in the build a release has ([the measures](evaluating/stack.md)) | yes | yes | yes | `ci.yml` |
| The C library without its asynchronous pool and the probe: its tests, the C program included, and a program built against it | yes | | | `ci.yml` |
| The C library installed with `make install` and found with pkg-config | yes | yes | | `ci.yml` |
| Java 22 and Java 25 | yes | yes | yes | `java.yml` |
| C# (.NET 8) | yes | yes | yes | `csharp.yml` |
| C++20 (`bindings/cpp`, CMake + CTest + install) | yes | yes | yes | `cpp.yml` |
| Python 3.10 and Python 3.15 | yes | yes | yes | `python.yml` |
| Go 1.24 and the current stable Go | yes, also with the race detector | yes | yes, with MinGW-w64 | `go.yml` |
| Node.js 22 and 26, and 24 on Linux | yes | yes | yes | `node.yml` |
| The [PKCS#11 module](pkcs11.md) as it is released, through its functions, when it or the library changes | yes, on arm64 too | yes | yes | `pkcs11.yml` |
| The [Terraform provider](terraform.md) as it is released, with Terraform, when it or the library changes | yes, on arm64 too | yes | yes | `terraform.yml` |
| The [image for Kubernetes](kubernetes.md), in a cluster, when it or the library changes | yes | | | `kubernetes.yml` |
| The tests of the Rust and C libraries, of crypto-agility, of the PKCS#11 module, the command line and the probe, with the OpenSSL that the [packages carry](releases.md#openssl-in-the-prebuilt-libraries), every day and when it changes | yes | yes | yes | `openssl.yml` |
| The fuzzers | yes | | | `fuzz.yml` |

But for `openssl.yml`, each runner brings its own OpenSSL, so three versions are covered without
choosing them: 3.0 on Linux, a 3.x on Windows and, on macOS, the newest
Homebrew has (4.1.1 in December 2026). The workflows run every week too, so that a new Rust, OpenSSL,
JDK, .NET SDK, C++ compiler, Python, Go or Node.js that breaks something is seen without a commit.

## What is not tested

Listed here so that nobody has to find out the hard way:

- **Other processors and systems.** The tests of the library and of the
  bindings do not run on Linux arm64, on
  32-bit systems, on musl (Alpine), on the BSDs, on Android or on iOS.
  For Rust, C and Python, nothing in the code is known to prevent them;
  nothing proves them either. (On Linux arm64, the PKCS#11 module and the
  Terraform provider are tried as the table above says, and the release
  workflow runs a small C program with the C library and tries the jars, the
  NuGet packages and the npm packages. On macOS x86-64 it builds the C library
  and runs the C program only where the runner has Rosetta. The Terraform
  provider and the image for Kubernetes are linked to musl.)
- **32-bit systems.** What is known: the Java binding refuses to load on
  a 32-bit JVM (it checks that `size_t` has 8 bytes;
  [Java install](java/install.md)). The Go binding is documented for
  64-bit systems only ([go.md](go.md)), though no build constraint refuses
  another. The addon of Node.js does not compile for one: it checks the sizes
  of a 64-bit system. The C# and C++ bindings are for 64-bit systems only too, and do not
  check it. Rust, C and Python have no such check either, and none of
  these has been built or run on a 32-bit system. On one, build the program
  against the header of the same release as the `kmipkit_c` it runs with,
  and update both together: where `int64_t` is aligned to 8 bytes (ARM,
  Windows), `kmip_options` grew inside the padding at its end in 1.4.0, so
  a program and a library of different releases do not agree on it.
- **Other TLS libraries.** LibreSSL, BoringSSL and AWS-LC are not tested.
  Neither is OpenSSL 1.1.1 or older.
- **OpenSSL's FIPS provider** is tested on Linux x86-64 only, with the Rust, C and PKCS#11
  crates and the archive of the PKCS#11 module that links the system's OpenSSL ([how](fips.md#how-it-is-tested)). That of
  a distribution (RHEL's, Ubuntu Pro's) is not.
- **OpenSSL built into the library.** The tests of the library and of the
  bindings link the system's OpenSSL. With the feature `vendored-openssl`,
  the PKCS#11 module, the Terraform provider and the image for Kubernetes are
  built and tried against the server of the tests (the table above). The C
  library and the packages that carry it are built with it only by the release
  workflow, which connects to no server: it checks that the result loads
  ([releases](releases.md#what-a-release-contains)). That is a small C program
  built against each archive and run (on Windows, the DLL loaded and asked its
  ABI); the Linux x86-64 wheel installed and imported; the jars, the NuGet
  packages and the npm packages in an empty project, on Linux (x86-64 and
  arm64, also with `KMIPKIT_OPENSSL=bundled`), macOS arm64 and Windows, with a
  program that says the version of OpenSSL and reads a policy; and
  `kmipkit-probe` and `kmipkit`, which do something that needs no server.
- **Real KMIP servers, on each change.** The jobs run against the server of
  the tests. Of the [five servers tested](interop/README.md), Eviden KMS (formerly Cosmian
  KMS), in the eight languages, and the PQCToday KMIP server, in Rust, are tried every night, on
  Linux; the others, by hand.
- **The published packages themselves.** The tests run on the source of
  each commit. What a release publishes is tried only as the item above says,
  before it is published, and the crates and the jars that reach a registry are
  the files of the release
  ([releases](releases.md#registries),
  [governance](evaluating/governance.md#releases-and-versions)).
