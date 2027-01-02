# Supply chain and dependencies

What comes into your build when you depend on KMIPKit, why each piece is
there, and how to check it yourself. Every number on this page comes from a
command you can run in a clone; the numbers are those of `Cargo.lock` at
the time of writing. `cargo xtask check`, in CI, fails when a tree shown
below, a version this page names or its count of the packages of
`Cargo.lock` no longer agrees with `Cargo.lock`.

## Summary

| Question | Answer |
|---|---|
| How many crates does the Rust library bring? | 21 on Linux: 9 chosen, 12 that those bring. 16 end in your program; 5 only run in the compiler. The same on macOS; on Windows, 20: without `nix`. With the asynchronous client, 6 more; with profile files, 4 more. |
| And the native library every other language loads? | Those 27 and the 4 of [profile files](#with-profile-files): 31 on Linux and macOS, and nothing else. |
| What does each binding add? | Nothing beyond its language's standard library. |
| What native code? | Built from source, and in the Linux archives of a release: the system's OpenSSL (`libssl`, `libcrypto`), linked dynamically. The macOS and Windows archives, the Python wheels, the Terraform provider, the PKCS#11 module (but not its archives `-system-openssl`, from 1.5.0 on) and the image for Kubernetes carry OpenSSL built in; the jars and NuGet packages (from 1.1.0 on) and the npm packages carry both kinds on Linux and the second elsewhere ([why](../releases.md#openssl-in-the-prebuilt-libraries)). |
| Where do dependencies come from? | crates.io only. A git or other registry source fails the build of the policy. |
| Are versions pinned? | `Cargo.lock` is committed and CI builds with `--locked`. The Python package's build backend and test tools are pinned with their SHA-256, and the release workflow builds with a Rust of a fixed version ([below](#the-policy-and-who-enforces-it)). |
| Who watches for vulnerabilities in them? | `cargo-deny`, on every change and every day, against the RustSec advisory database. Dependabot proposes updates every week ([below](#automated-updates)). Whether the OpenSSL inside the packages has support and is the newest of its line, from 1.5.1 on, [`openssl.yml`](../../.github/workflows/openssl.yml), every day. |
| Are there prebuilt binaries? | Yes, from 0.1.0 on: the C library for five platforms, the packages of the other languages that carry it, and the programs. Each release has checksums, a build provenance attestation of each file and an SBOM (the two editor plugins, after 1.2.0) ([releases](../releases.md#what-a-release-contains)). Or you build from source ([below](#building-from-source-and-checking-what-you-built)). |

## The dependency tree

```bash
cargo tree -p kmipkit -e normal --locked
```

```text
kmipkit v1.6.1
├── foreign-types v0.3.2
│   └── foreign-types-shared v0.1.1
├── log v0.4.35
├── nix v0.32.0
│   ├── bitflags v2.13.2
│   ├── cfg-if v1.0.5
│   └── libc v0.2.192
├── openssl v0.10.83
│   ├── bitflags v2.13.2
│   ├── cfg-if v1.0.5
│   ├── foreign-types v0.3.2 (*)
│   ├── libc v0.2.192
│   ├── openssl-macros v0.1.2 (proc-macro)
│   │   ├── proc-macro2 v1.0.107
│   │   │   └── unicode-ident v1.0.27
│   │   ├── quote v1.0.47
│   │   │   └── proc-macro2 v1.0.107 (*)
│   │   └── syn v3.0.10
│   │       ├── proc-macro2 v1.0.107 (*)
│   │       ├── quote v1.0.47 (*)
│   │       └── unicode-ident v1.0.27
│   └── openssl-sys v0.9.119
│       └── libc v0.2.192
├── openssl-sys v0.9.119 (*)
├── roxmltree v0.21.3
│   └── memchr v2.8.4
├── serde_core v1.0.230
├── serde_json v1.0.157
│   ├── itoa v1.0.19
│   ├── memchr v2.8.4
│   ├── serde_core v1.0.230
│   └── zmij v1.0.23
└── zeroize v1.9.2
```

### The nine that were chosen

| Crate | What KMIPKit uses it for | Why this one | What it pulls in |
|---|---|---|---|
| [`log`](https://crates.io/crates/log) | The library's own logs ([diagnostics](../diagnostics.md#the-librarys-logs)): the lines it writes, which a program sends where it wants with the logger of its choice. KMIPKit never installs a logger; the C library installs its own, which the other languages reach ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)). | The facade of the Rust project, which most Rust logging libraries read (`env_logger`, `tracing` with `tracing-log`...). A line that is off costs a comparison and nothing is formatted. MIT OR Apache-2.0, no `unsafe` beyond its global logger, and no dependency of its own. | Nothing. |
| [`nix`](https://crates.io/crates/nix), on Linux and macOS (from 1.6.0 on) | Opening and renaming a file in a folder that is open, without waiting for a pipe or following a link, and knowing whose process it is: sealed files and the journal of a transfer ([files](../envelope.md#files)). Only its parts `fs` and `user`. | The standard library has no function for it, and with `nix` the library needs no `unsafe` of its own. The programs of the project had it already. | Nothing that `openssl` does not bring: `bitflags`, `cfg-if` and `libc`. |
| [`openssl`](https://crates.io/crates/openssl) | TLS; reading certificates, keys and PKCS#12 archives; comparing secrets in constant time; and what is computed in the program: envelope encryption, blind indexes, hashes, the verification of signatures ([the whole list](licensing.md#cryptography-for-an-export-or-compliance-review)). | The KMIP profiles require TLS 1.2 cipher suites that rustls does not implement ([decision 0008](../decisions/0008-tls-with-openssl.md)). It is the Rust interface to OpenSSL: the system's, or one built into the library ([native code](#native-code)). | `openssl-sys` (the C declarations), `bitflags`, `cfg-if`, `foreign-types`, `foreign-types-shared`, `libc`; and `openssl-macros`, a procedural macro, with `proc-macro2`, `quote`, `syn` and `unicode-ident`. |
| [`openssl-sys`](https://crates.io/crates/openssl-sys) and [`foreign-types`](https://crates.io/crates/foreign-types) (named from 1.5.0 on) | The two functions of OpenSSL that the crate `openssl` does not offer and [suite 2](../envelope.md#the-two-suites) of the envelope needs, and the one that adds a revocation list from memory, in one file ([security](security.md#unsafe-and-the-boundary-with-other-languages)). | `openssl` is made on both and already brought them: no crate is added. | Nothing more than `openssl`. |
| [`roxmltree`](https://crates.io/crates/roxmltree) | Reading the XML encoding. | Read-only, small, and it refuses DTDs and never fetches external entities. XML is written by KMIPKit's own code. | `memchr` |
| [`serde_core`](https://crates.io/crates/serde_core) | The traits through which `serde_json` hands over what it reads, one value at a time: the items of a message are made as their JSON is read, with no tree in between. | It is what `serde_json` is written with, so it brings nothing new. | Nothing. |
| [`serde_json`](https://crates.io/crates/serde_json) | Reading the JSON encoding. | The JSON parser most Rust programs already have. JSON is written by KMIPKit's own code. | `itoa`, `memchr`, `serde_core`, `zmij` |
| [`zeroize`](https://crates.io/crates/zeroize) | Overwriting keys, passwords and plaintext in memory before it is freed ([secrets.md](../secrets.md)). | Small, and what RustCrypto and rustls use ([decision 0011](../decisions/0011-erase-secrets-with-zeroize.md)). | Nothing. |

There is no HTTP library: the HTTPS transport is a few hundred lines of
KMIPKit's own, because KMIP needs one `POST`
([decision 0010](../decisions/0010-https-and-text-encodings-in-the-transport.md)).
There is no logging library, serialization framework or error-handling
crate in this tree: `log` is the interface a logging library implements,
not one. The feature `profile-files`, which the native library of the
other languages turns on, brings one: `thiserror`, which the YAML parser
uses for its own error type ([below](#with-profile-files)).

### What ends in your program, and what only runs when compiling

Of the 21, five exist only while the compiler runs (`openssl-macros` and
the four crates it is written with). They generate code and are not part of
the binary. Leaving them out:

```bash
cargo tree -p kmipkit -e normal,no-proc-macro --locked --prefix none
```

lists the 16 that are linked: `bitflags`, `cfg-if`, `foreign-types`,
`foreign-types-shared`, `itoa`, `libc`, `log`, `memchr`, `nix`, `openssl`, `openssl-sys`,
`roxmltree`, `serde_core`, `serde_json`, `zeroize`, `zmij`.

Building also runs the build script of `openssl-sys`, which finds the
system's OpenSSL. It uses five more crates that are never linked: `cc`,
`find-msvc-tools`, `pkg-config`, `shlex` and `vcpkg`. That of `nix`, which asks
what the system is, uses one more, `cfg_aliases`
(`cargo tree -p kmipkit -e normal,build --locked` shows them).

### With the asynchronous client

The feature `tokio` is off by default. Turned on, it adds `tokio` (with
only its `net`, `time`, `io-util` and `sync` parts) and `tokio-openssl`,
which bring `bytes`, `mio`, `pin-project-lite` and `socket2`: 27 crates on
Linux. On Windows `tokio` also brings Microsoft's `windows-sys` and `windows-link`.

```bash
cargo tree -p kmipkit -e normal --locked --features tokio
```

### With profile files

The feature `profile-files` is off by default. Turned on, it lets a
program load server profiles from YAML files at run time
([format](../profiles/format.md),
[decision 0031](../decisions/0031-discovering-and-loading-server-profiles.md)),
and the tables of a vendor ([format](../../vendors/README.md)),
and adds the YAML parser and what it brings: 4 crates, besides those that the macro of `openssl` has already.

```bash
cargo tree -p saphyr-parser -e normal --locked
```

```text
saphyr-parser v0.4.1
├── arraydeque v0.5.1
└── thiserror v2.0.21
    └── thiserror-impl v2.0.21 (proc-macro)
        ├── proc-macro2 v1.0.107
        │   └── unicode-ident v1.0.27
        ├── quote v1.0.47
        │   └── proc-macro2 v1.0.107 (*)
        └── syn v3.0.10
            ├── proc-macro2 v1.0.107 (*)
            ├── quote v1.0.47 (*)
            └── unicode-ident v1.0.27
```

| Crate | What KMIPKit uses it for | Why this one | What it pulls in |
|---|---|---|---|
| [`saphyr-parser`](https://crates.io/crates/saphyr-parser) | Reading a profile file as a stream of YAML events, on which KMIPKit's loader refuses anchors, aliases, tags, keys given twice and deep nesting before it reads a value. | Pure Rust, YAML 1.2, maintained, and with an event API that lets the loader be strict; `serde_yaml` is archived and `serde_yml` has an advisory. It has no `unsafe` code and asks for Rust 1.85. | `arraydeque` (a ring buffer of fixed size, its look-ahead; it has `unsafe` code, in that buffer over memory not yet written), and `thiserror` with its procedural macro `thiserror-impl`. |

Of the 4, one only runs in the compiler (`thiserror-impl`);
`arraydeque`, `saphyr-parser` and `thiserror` are linked. The built-in
profiles are generated into the library from the same files by
`cargo xtask codegen`, with the same module, and need none of them.

### With OpenTelemetry

The feature `opentelemetry` is off by default. Turned on, it adds the
OpenTelemetry API for Rust, for the metrics and spans of
[`kmipkit::telemetry`](../telemetry.md), and what it brings: 6 crates, of
which `thiserror` and its macro are those of profile files.

```bash
cargo tree -p kmipkit -e normal --locked --features opentelemetry
```

| Crate | What KMIPKit uses it for | Why this one | What it pulls in |
|---|---|---|---|
| [`opentelemetry`](https://crates.io/crates/opentelemetry) | Making a measure and a span of each call, through the providers the program installed. | The project's own API for Rust, the one every OpenTelemetry exporter for Rust works with; only its `metrics` and `trace` parts. The program chooses the SDK and the exporter. | `futures-core`, `futures-sink`, `pin-project-lite`, and `thiserror` with `thiserror-impl`. |

### The native library of the other languages

`kmipkit-ffi` (the library `kmipkit_c`) depends on `kmipkit` with the
asynchronous client and profile files, and on `tokio` and `zeroize`, which
are already there, and on `log`, which is too: 31 crates on Linux and macOS,
the 27 of the asynchronous client and the 4 of profile files. It also depends
on `kmipkit-probe`, the [profile probe](../probe.md), which is of this
repository and brings none. The handling of
signals is only in the probe's program. The tree of Linux, which is also
that of macOS (`--target` gives it on any system):

```bash
cargo tree -p kmipkit-ffi -e normal --locked --target x86_64-unknown-linux-gnu
```

```text
kmipkit-ffi v1.6.1
├── kmipkit v1.6.1
│   ├── foreign-types v0.3.2
│   │   └── foreign-types-shared v0.1.1
│   ├── log v0.4.35
│   ├── nix v0.32.0
│   │   ├── bitflags v2.13.2
│   │   ├── cfg-if v1.0.5
│   │   └── libc v0.2.192
│   ├── openssl v0.10.83
│   │   ├── bitflags v2.13.2
│   │   ├── cfg-if v1.0.5
│   │   ├── foreign-types v0.3.2 (*)
│   │   ├── libc v0.2.192
│   │   ├── openssl-macros v0.1.2 (proc-macro)
│   │   │   ├── proc-macro2 v1.0.107
│   │   │   │   └── unicode-ident v1.0.27
│   │   │   ├── quote v1.0.47
│   │   │   │   └── proc-macro2 v1.0.107 (*)
│   │   │   └── syn v3.0.10
│   │   │       ├── proc-macro2 v1.0.107 (*)
│   │   │       ├── quote v1.0.47 (*)
│   │   │       └── unicode-ident v1.0.27
│   │   └── openssl-sys v0.9.119
│   │       └── libc v0.2.192
│   ├── openssl-sys v0.9.119 (*)
│   ├── roxmltree v0.21.3
│   │   └── memchr v2.8.4
│   ├── saphyr-parser v0.4.1
│   │   ├── arraydeque v0.5.1
│   │   └── thiserror v2.0.21
│   │       └── thiserror-impl v2.0.21 (proc-macro)
│   │           ├── proc-macro2 v1.0.107 (*)
│   │           ├── quote v1.0.47 (*)
│   │           └── syn v3.0.10 (*)
│   ├── serde_core v1.0.230
│   ├── serde_json v1.0.157
│   │   ├── itoa v1.0.19
│   │   ├── memchr v2.8.4
│   │   ├── serde_core v1.0.230
│   │   └── zmij v1.0.23
│   ├── tokio v1.55.0
│   │   ├── bytes v1.12.2
│   │   ├── libc v0.2.192
│   │   ├── mio v1.2.5
│   │   │   └── libc v0.2.192
│   │   ├── pin-project-lite v0.2.19
│   │   └── socket2 v0.6.5
│   │       └── libc v0.2.192
│   ├── tokio-openssl v0.6.5
│   │   ├── openssl v0.10.83 (*)
│   │   ├── openssl-sys v0.9.119 (*)
│   │   └── tokio v1.55.0 (*)
│   └── zeroize v1.9.2
├── kmipkit-probe v1.6.1
│   ├── kmipkit v1.6.1
│   ├── log v0.4.35
│   ├── nix v0.32.0 (*)
│   ├── openssl v0.10.83 (*)
│   └── serde_json v1.0.157 (*)
├── log v0.4.35
├── tokio v1.55.0 (*)
└── zeroize v1.9.2
```

Built without its `async` feature
(`cargo build -p kmipkit-ffi --no-default-features`) it is the 21 of the
first tree and the 4 of profile files.

Built with its feature `vendored-openssl`, as the macOS and Windows
archives of a release, every Python wheel and [other
files](#native-code) are
([why](../releases.md#openssl-in-the-prebuilt-libraries)), one more crate
comes in: `openssl-src` (400.0.3+4.0.4 in `Cargo.lock`), which carries the
source of OpenSSL 4.0.4 ([why this one](../decisions/0087-the-openssl-inside-has-support.md)).
Its code runs only at build time, but what it
compiles, OpenSSL, is linked into the library: in those files OpenSSL is
part of what KMIPKit ships.

```bash
cargo tree -p kmipkit-ffi -e normal,build --locked --features vendored-openssl
```

### What is in `Cargo.lock` and not in the library

`Cargo.lock` lists 152 packages: the 12 of this workspace and 140 from
crates.io. More than the trees above, because it also holds:

- **the repository's tooling**, `crates/xtask`: `zip`, `sha2` and what they
  bring, to read the OASIS documents and generate code, and `pulldown-cmark`
  with `unicase`, to read the pages of the documentation that are
  [translated](../translating.md). Its output is
  committed, so building the library never runs it, and the library has no
  build script of its own;
- **what only the program `kmipkit-probe` uses** (`crates/kmipkit-probe`,
  with its feature `command`), and `kmipkit probe` of the command line: `signal-hook`
  and what it brings (`signal-hook-registry`, `errno`), so that Ctrl-C ends a run
  through its cleanup;
- **nothing new for the command line `kmipkit`** (`crates/kmipkit-cli`): it
  uses the crates of the probe and of crypto-agility, `signal-hook` as above, and `log` and
  `nix`, which the library already lists, the second with its feature `term` (to ask
  for a password without echo);
- **what only tests and the benchmark (`crates/kmipkit-bench`) use**:
  `tokio`'s runtime and macros, and the OpenTelemetry SDK
  (`opentelemetry_sdk`, with `futures`, `rand` and what they bring), whose
  exporters in memory the tests and the example of the telemetry read,
  and `josekit` with what it brings, which verifies the tokens of the tests
  and of the example of [signing tokens](../jwt.md), and `rustls` with *ring*, for the
  example of a [TLS server whose key is in the KMS](../platform-keys.md);
- **nothing new for the player of the OASIS test cases**
  (`crates/kmipkit-oasis-player`): it uses `roxmltree`, which the library
  already lists, to find the messages of a case;
- **the crate of crypto-agility**, `crates/kmipkit-agility`, and its C
  library, `crates/kmipkit-agility-ffi`: nothing of their own. They need
  `log`, `saphyr-parser` and, but on Windows, `libc`, which the library
  already lists (`saphyr-parser` behind the library's feature `profile-files`), and a
  program that does not use them gets neither;
- **what only the [PKCS#11 module](#what-is-in-the-pkcs11-module) and its tests
  use**: `cryptoki-sys`, `cryptoki`, `libloading` 0.8 and `secrecy`;
- **what a test of the C library of crypto-agility uses** to load and unload it:
  `libloading` 0.9;
- **what only other systems use**: `windows-sys`, `wasi`;
- **what only the build with OpenSSL inside uses**: `openssl-src`
  ([above](#the-native-library-of-the-other-languages)).

None of these but `openssl-src` is a dependency of a program that uses
KMIPKit, and that one only through a library built with OpenSSL inside.
The fuzzers are a separate project with their own `fuzz/Cargo.lock`, and so is
[what runs in Kubernetes](#what-runs-in-kubernetes).

## What each binding adds

Nothing outside the standard library of its language, at run time. This is
a rule of the project ([decision 0020](../decisions/0020-the-bindings.md)),
and each manifest shows it:

| Binding | Calls C with | Run-time dependencies | Where to look | Only to build or test |
|---|---|---|---|---|
| Java | `java.lang.foreign` (Java 22), no JNI | None | [`bindings/java/pom.xml`](../../bindings/java/pom.xml): `opentelemetry-api`, which is `<optional>` (a program that wants [telemetry](../telemetry.md) brings it), and five of scope `test` | Maven and its standard plugins; JUnit, OpenTelemetry's SDK for tests, jose4j, Nimbus JOSE + JWT and Bouncy Castle |
| C# | `[LibraryImport]` P/Invoke (.NET 10) | None | [`bindings/csharp/src/KmipKit/KmipKit.csproj`](../../bindings/csharp/src/KmipKit/KmipKit.csproj): no `<PackageReference>` | .NET 10 SDK; xUnit in [`KmipKit.Tests.csproj`](../../bindings/csharp/tests/KmipKit.Tests/KmipKit.Tests.csproj) |
| C++ | Direct C ABI (`extern "C"` inside `.cpp` units) | None | [`bindings/cpp/CMakeLists.txt`](../../bindings/cpp/CMakeLists.txt): only C++20 STL and `kmipkit_c` | CMake 3.21+ and a C++20 compiler |
| Python | `ctypes` | None | [`bindings/python/pyproject.toml`](../../bindings/python/pyproject.toml): `dependencies = []` | `hatchling` to build a wheel; `pytest`, `ruff`, `mypy`: exact versions with their SHA-256 in [`requirements-build.txt`](../../bindings/python/requirements-build.txt) and [`requirements-dev.txt`](../../bindings/python/requirements-dev.txt) |
| Go | cgo | None | [`bindings/go/go.mod`](../../bindings/go/go.mod): no `require`, and no `go.sum` | A C compiler, as all cgo needs |
| Node.js | An addon of the repository in C, through Node-API | None. `@opentelemetry/api` is an optional peer dependency; `kmipkit-agility` has `kmipkit` as its only one. | [`bindings/node/package.json`](../../bindings/node/package.json) | From the repository, a C compiler and what [`package-lock.json`](../../bindings/node/package-lock.json) pins with its SHA-512: TypeScript, ESLint, Prettier, the headers of Node-API |

For Go, `go list -m all` in `bindings/go` prints one line, the module
itself.

What every binding does need is the native library, `kmipkit_c`, at run
time. Built from source
([below](#building-from-source-and-checking-what-you-built)), it links
the system's OpenSSL. The C archives of a release for macOS and Windows,
and every Python wheel, carry OpenSSL built into it instead
([releases](../releases.md#openssl-in-the-prebuilt-libraries)). The jars and
the NuGet packages, from 1.1.0 on, and the npm packages carry `kmipkit_c` (and crypto-agility's
`kmipkit_agility_c`) themselves, built by the same jobs from the same
commit: on Linux both, the one linked to the system's OpenSSL tried first;
on macOS and Windows the one with OpenSSL inside. Their releases have the
SBOMs of both builds. Go and C++ fetch the archive of a C release, checked
against its checksums, by a command and an option of CMake that are off
until used.

## Native code

| | |
|---|---|
| OpenSSL, built from source and in the Linux archives of a release | Linked dynamically: `ldd target/debug/libkmipkit_c.so` shows `libssl.so.3` and `libcrypto.so.3` of the system. Its patches are your system's, not KMIPKit's to ship. |
| OpenSSL, in the macOS and Windows archives of a release (the C libraries, the probe, the command line), in every Python wheel, in the jars and NuGet packages (from 1.1.0 on) and the npm packages where the system has none, in the Terraform provider, in the image for Kubernetes and in the PKCS#11 module | Built into the library: the feature `vendored-openssl` of `kmipkit-ffi` turns on the `vendored` option of the `openssl` crate, which compiles the OpenSSL of `openssl-src` (4.0.4 in `Cargo.lock`). Its patches are KMIPKit's to ship, as a new release, and [every day](../releases.md#openssl-in-the-prebuilt-libraries) a workflow asks whether there is a newer one ([what is supported](../releases.md#what-is-supported)); the SBOM of those files is the `-vendored-openssl` one. Its licence text, `LICENSE-OpenSSL.txt`, is in each package that carries it (in the archives of the C libraries, the probe and the command line, from 1.5.1 on). Which one a program runs with: `kmip_openssl_version()` and its counterparts. |
| C in this repository | No C is compiled into the library. The C here is examples, tests and the verification program; the Go binding has some C glue that cgo compiles (`bindings/go/shim.c`), the npm package has a small addon in C, compiled for each platform (`bindings/node/native`), and the C++ binding is a static library of C++ that a program compiles and links (`bindings/cpp`). |
| The headers | `crates/kmipkit-ffi/include/*.h` are generated from the Rust source, and CI fails if they are not what it generates (`cargo xtask ffi --check`). |

## The policy, and who enforces it

[`deny.toml`](../../deny.toml) says what a dependency must be, and
[`dependencies.yml`](../../.github/workflows/dependencies.yml) runs
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny) with it on every
push, every pull request and every day:

| Rule | Setting |
|---|---|
| No known vulnerability, no unmaintained crate | `[advisories]`, with an empty list of exceptions |
| Only licences that keep the library Apache-2.0 | `[licenses] allow = ["Apache-2.0", "MIT", "Unicode-3.0", "Zlib"]`, and [nine exceptions](licensing.md#how-ci-keeps-the-licences-to-this-list), each for one crate, none of them in the library |
| Crates from crates.io and nowhere else | `[sources] unknown-registry = "deny"`, `unknown-git = "deny"` |
| No `*` version | `[bans] wildcards = "deny"` |
| Two versions of one crate | A warning, not an error |

It checks the workspace with every feature, and the fuzzers and what runs in
Kubernetes apart. With
cargo-deny installed, `cargo deny check` runs the same locally.

The workflows themselves follow rules too: every action is named by its
commit, not by a tag that can move; jobs have the least permissions they
need; cargo always runs with `--locked`
([security](security.md#what-ci-checks)). No workflow that checks a change
uses a secret. The release workflow has eight jobs that publish, each in a
GitHub environment of its own, and a secret is given only to a job of its
environment. All but `marketplaces`, which has no secret today, wait for the
maintainer's approval and take only `main`, `release/*` and `hotfix/*`. That
protection is a setting of each environment, not of a file
([environments and secrets](../releases.md#environments-and-secrets)):

| Environment | Secrets the job reads | Set today |
|---|---|---|
| `crates-io` | None: crates.io's trusted publishing. Only for the first publish of a new crate, `CARGO_REGISTRY_TOKEN` | [To be deleted](../releases.md#what-is-set-up) |
| `pypi` | None: PyPI's trusted publishing | |
| `npm` | None: npm's trusted publishing; 1.3.0 was published by hand | |
| `maven-central` | `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD`, `MAVEN_GPG_PRIVATE_KEY`, `MAVEN_GPG_PASSPHRASE` | Yes |
| `nuget` | None: NuGet's trusted publishing | |
| `marketplaces` | `VSCE_PAT`, `OVSX_PAT`, `JETBRAINS_MARKETPLACE_TOKEN` | No: nothing is published there |
| `terraform-registry` | `TERRAFORM_REPOSITORY_TOKEN`, `TERRAFORM_GPG_PRIVATE_KEY`, `TERRAFORM_GPG_PASSPHRASE` | No: nothing is published there |
| `ghcr` | None: the token of the job | |

What builds a release is pinned too: the Rust toolchain by its version
(`RUST_TOOLCHAIN` in `release.yml`, not "stable"); uv by its version;
cargo-cyclonedx, which writes the SBOMs of the crates, the C libraries and the
programs, by its version and `--locked`; the CycloneDX Maven plugin, which
writes those of the jars (from 1.2.0 on), by its version;
`wheel` and `auditwheel`, which tag the wheels and check the Linux ones, and
what they need, by version and SHA-256 (in `release.yml`, raised by hand); the AlmaLinux 9 image the Linux libraries are built in, by its
digest; hatchling and what it needs by version and SHA-256
(`requirements-build.txt`, checked with `--require-hashes`); and, in the
Linux container, rustup's installer, `rustup-init`, by version and
SHA-256. CI installs the Python test tools, the battery's `cryptography`
and that build backend the same way, as wheels only: from
`requirements-dev.txt`, `verifications/runners/python/requirements.txt` and
`requirements-build.txt`
([Python CI](../python/install.md#where-it-is-tested)). The packages of
Node.js are built with TypeScript 7, a native program, by the version and the SHA-512 of their
`package-lock.json`, installed with `npm ci --ignore-scripts`; nothing of npm
is in them.

Not pinned in `release.yml`: the packages `dnf` installs in the Linux
container (`gcc`, `perl`, `openssl-devel`...), whatever AlmaLinux 9 has
that day; Java, by its
major version (25) only; the .NET SDK, by its version 8.0 only; the Maven of the runner image (the plugins are
pinned in the pom); the Perl of the Windows runner, which builds the
vendored OpenSSL; and the Go of the job that asks proxy.golang.org for the
module (`stable`), which builds nothing.

The website of the documentation ([`docs.yml`](../../.github/workflows/docs.yml))
is built with mdBook by its version and `--locked`, and draws its diagrams
with Mermaid, a file downloaded by its version and checked against its
SHA-256; both are in `crates/xtask/src/site.rs`
([the website](../website/README.md#the-versions-of-its-tools)). They make
the site only: nothing of either is in a package.

Three packages beside the bindings have dependencies that these do not. The Go module
of [OpenTelemetry](../go/telemetry.md) needs those of OpenTelemetry
(`bindings/go/otel/go.mod`); the [Spring Boot starter](../java/spring-boot.md), Spring Boot
(`bindings/java-spring-boot/pom.xml`); and `KmipKit.AspNetCore`, the framework of ASP.NET
Core. A program that does not use them gets none of it.

The [Terraform provider](../terraform.md) has dependencies too: HashiCorp's `terraform-plugin-framework` and
`terraform-plugin-go`, which bring gRPC, protobuf and some twenty modules more
(`bindings/go-terraform/go.mod`, each checked against its hash in `go.sum`).
They are in its program, which its SBOM lists, and in no other package; most
of HashiCorp's are [under MPL-2.0](licensing.md#the-terraform-provider-and-the-image-for-kubernetes). The
workflow that tests it takes Terraform and OpenTofu with the actions of
HashiCorp and OpenTofu, pinned as the rest.

### What runs in Kubernetes

The [operator and the CSI provider](../kubernetes.md) speak to Kubernetes with
`kube`, `k8s-openapi` and `tonic`, which bring some two hundred crates (HTTP, gRPC,
a runtime of asynchronous tasks). They are a project apart, with its own
`crates/kmipkit-kubernetes/Cargo.lock`, so that none of them is a dependency of the
library or in any other package. [cargo-deny](#the-policy-and-who-enforces-it)
checks them as the rest. The policy has three exceptions for them: two crates with
parts under BSD-3-Clause (`encoding_rs`, `matchit`), whose text goes in the image,
and one that only builds (`ar_archive_writer`). The image starts from nothing
(`FROM scratch`), and is packed by a BuildKit named by its digest. The Secrets Store
CSI Driver it is tested with is taken by its version from the project's Helm
repository, and is in no package.

### What is in the PKCS#11 module

The [module](../pkcs11.md) has the library, OpenSSL (but for the archives `-system-openssl`, which link the
system's) and one crate more, `cryptoki-sys`:
the types and numbers of PKCS#11, generated from its headers, with `libloading` (ISC, an exception of the
policy), which the module does not use and the linker leaves out. Its tests use `cryptoki`, a client of PKCS#11 modules by the same authors
(the project Parallaxsecond). They are in the workspace's `Cargo.lock` and in no other
package. The workflow that tries it takes `pkcs11-tool`, nginx, SSH, Java and the
provider of OpenSSL from the packages of Debian, in an image named by its digest, and on
macOS and Windows the Python and the Node.js that the actions `setup-python` and `setup-node` install.
It also compiles OpenSSL's FIPS provider, from the archive of its release, named by its hash, to try the module with it. That
provider is in no package.

### Automated updates

[Dependabot](../../.github/dependabot.yml) proposes the updates, one pull
request a week per ecosystem: the Rust workspace, the fuzzers and what runs in Kubernetes (cargo),
the actions of the workflows, Maven (the Java packages, the example of the
Spring Boot starter and the battery), NuGet (the tests of `KmipKit`, of
`KmipKit.Agility` and of `KmipKit.AspNetCore`), pip (the Python binding's `requirements-*.txt` and
`pyproject.toml`, and its battery's), the Go module, that of
OpenTelemetry and the example of tokens, the Terraform provider's modules, npm (the two packages of Node.js and their battery, and the extension
for VS Code) and Gradle (the plugin for JetBrains IDEs). A new version waits seven days before it
is proposed. Each pull request runs every check of a change, and nothing
merges it automatically. Dependabot's alerts and security updates, which
come as soon as an advisory is published, are on in the repository's
settings ([branching](../branching.md#what-github-enforces)). The Rust
toolchain of the release workflow is not a dependency Dependabot sees: it
is raised by hand, and so are mdBook and Mermaid, which build the website.

## Building from source and checking what you built

A release's files are checked as
[releases.md](../releases.md#checking-a-download) says. The other way to
know what you run is to build it from the source you reviewed:

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
git rev-parse HEAD
```

Record that commit (or check out the tag of a release, such as
`c-v1.6.1`): it is the version you reviewed. Then, with the
dependencies exactly as locked:

```bash
cargo build --release --locked -p kmipkit-ffi
```

leaves `libkmipkit_c.so` (or `.dylib`, or `kmipkit_c.dll`) and
`libkmipkit_c.a` in `target/release/`. A Rust program needs no such step:
it depends on the crate (from crates.io, whose `.crate` file is the one
of the release `v1.6.1`; or as a `git` dependency, the commit in its
`Cargo.lock`; or on a clone by path), and cargo builds it with the
program.

What you can check on that tree:

| Check | Command |
|---|---|
| The tests pass on your system | `cargo test --workspace --locked` |
| The generated code is what the tables generate | `cargo xtask codegen --check` |
| The C headers are what the Rust source generates | `cargo xtask ffi --check` |
| No protocol number is typed by hand, and the other rules of the repository | `cargo xtask check` |
| The tables come from the OASIS documents | `spec/sources.csv` has the SHA-256 of each specification file they were extracted from ([codegen.md](../codegen.md)) |
| The dependency policy holds | `cargo deny check` (needs cargo-deny) |
| The licence of every crate | `cargo tree -p kmipkit-ffi -e normal --locked --prefix none --format "{p} {l}"` |

To review or mirror the dependencies offline, `cargo vendor --locked`
copies the source of every crate of `Cargo.lock` into `vendor/`.

## SLSA

[SLSA](https://slsa.dev/spec/v1.2/build-track-basics) grades how a file can be traced to what
built it. By this project's own reading of version 1.2, which nobody else has checked, **the
files of its GitHub releases reach Build L2**:

| Build L2 asks | Here |
|---|---|
| The build runs on a hosted platform | GitHub's runners, by [`release.yml`](../../.github/workflows/release.yml); nothing is built by hand |
| The platform makes the provenance and signs it | `actions/attest-build-provenance`, for each file of a release and for the image for Kubernetes |
| Whoever receives the file can check it | `gh attestation verify` ([how](../releases.md#checking-a-download)) |

GitHub [says the same](https://docs.github.com/en/actions/concepts/security/artifact-attestations) of its attestations:
Build L2, and L3 when the build is in a reusable workflow of its own, which it is not here.

What that leaves out:

- **npm.** `kmipkit` and `kmipkit-agility` 1.3.0 were
  [published by hand](../releases.md#the-first-release-of-the-nodejs-packages), so npm shows no provenance for them. The `.tgz` is the
  file of the GitHub release, whose attestation says how it was built: download it from there, or
  check the one npm gives with `gh attestation verify`.
- **The Go module**, which is source that Go takes from the tag: there is no file to attest.
- **OpenSSF's Scorecard** looks for signature files next to those of the release and does not see
  GitHub's attestations. Putting the attestation's own file in each release is the next step; it is not
  done, because it can only be tried by publishing.

## Known gaps

- **A long release history.** Every release so far is of December 2026. The
  release workflow ([`release.yml`](../../.github/workflows/release.yml))
  attaches to every release checksums, a CycloneDX SBOM (to those of
  the two editor plugins, after 1.2.0) and a build
  provenance attestation of each file, signed by GitHub
  (`gh attestation verify` checks it; [which SLSA level](#slsa) that is). No third
  party rebuilds the files.
- **Signatures of our own, except for Maven Central.** The provenance
  attestations are GitHub's. The only key of the project is the GPG
  release key ([`docs/release-signing-key.asc`](../release-signing-key.asc)),
  which signs the files published to Maven Central, as Central requires
  ([fingerprint and how to check](../releases.md#a-signature-from-maven-central));
  nothing else is signed with it. The Terraform Registry will need [a second
  one](../releases.md#the-first-release-of-the-terraform-provider), for the
  checksums of the provider; it is not made yet. Commits are
  not signed as a rule (`git log --format=%G?` shows it).
- **Reproducible-build verification**, except for the crate and the
  jars. The registry jobs build the crate and the jars again from the tagged commit and stop
  if they differ from the release's (the crate: the same archive, or the
  same files in it); `cargo package` gives the same archive after the
  sources' timestamps change, and so does the jar build
  ([checked once, by hand](../decisions/0025-publishing-to-registries.md#record-before-the-first-release)). Nobody has
  checked it for the C libraries or the wheels.
- **Independent review of the dependencies.** No `cargo vet` or `cargo
  crev` audits; the check is cargo-deny's advisories and licences.
- **An advisory check of the bindings' build tools.** cargo-deny covers
  Rust. Maven's plugins are pinned in the pom; `hatchling`, pytest, ruff
  and mypy by version and SHA-256 in the `requirements-*.txt` files; Go
  needs none. Dependabot proposes their updates, but no job checks them
  against an advisory database.

Every release has its SBOM but those of the two editor plugins (`vscode` and
`jetbrains`) up to 1.2.0; from 1.2.0 on, that of every package in every
language ([what a release contains](../releases.md#what-a-release-contains)).
The notes of a release of 2026-12-24 or later say which files are its SBOMs
and what each covers.
For a commit that is not released, generate
one from the lock file with your own tool (for example CycloneDX's cargo
plugin, the one the release workflow uses); it will list the crates of
this page.
