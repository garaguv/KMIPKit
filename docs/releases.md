# Versions and releases

What a version of KMIPKit means, what a release contains and how to check
a download, how releases are made, what is published to which registry,
and what is supported. The reasons are in
[decision 0021](decisions/0021-versions-and-releases.md), for the
registries, [decision 0025](decisions/0025-publishing-to-registries.md) and, for the
one release that has every package, [decision 0078](decisions/0078-one-release-for-every-package.md). (How the
library handles the versions *of KMIP* is another page:
[versioning.md](versioning.md).)

## Current status

| | Today |
|---|---|
| Versions | Each published package has its own. Today every one is `1.6.1`, but for the plugins of the editors, which are `1.6.0`: nothing of them changed. The first stable version was `1.0.0`. |
| Releases | Built by CI ([`release.yml`](../.github/workflows/release.yml)). Rust, C, Java, Python and Go have 0.1.0, 0.2.0, 0.3.0, 0.4.0, 1.0.0, 1.1.0, 1.2.0, 1.3.0, 1.4.0, 1.5.0, 1.5.1, 1.6.0 and 1.6.1, Rust 1.0.1, Java and Go 1.1.1; the [profile probe](probe.md) has 0.1.0, 0.2.0, 1.0.0, 1.1.0, 1.1.1, 1.5.0, 1.5.1, 1.6.0 and 1.6.1; C#, C++ and [crypto-agility](agility.md) in each language start at 1.0.0 (its crate has 1.0.1, 1.0.2, 1.1.0, 1.2.0, 1.3.0, 1.5.0, 1.5.1, 1.6.0 and 1.6.1, its C library and Go module 1.0.1, 1.1.0, 1.2.0, 1.3.0, 1.5.0, 1.5.1, 1.6.0 and 1.6.1, the others 1.1.0, 1.2.0, 1.3.0, 1.4.0, 1.5.0, 1.5.1, 1.6.0 and 1.6.1); the [command line](cli.md), the [Spring Boot starter](java/spring-boot.md), [`KmipKit.AspNetCore`](csharp/aspnetcore.md) and the plugins of the [editors](editors.md) start at 1.1.0 (the starter and `KmipKit.AspNetCore` have 1.1.1, 1.2.0, 1.3.0, 1.3.1, 1.5.0, 1.5.1, 1.6.0 and 1.6.1, the command line 1.2.0, 1.3.0, 1.4.0, 1.5.0, 1.5.1, 1.6.0 and 1.6.1, the plugins 1.2.0, 1.2.1, 1.5.0 and 1.6.0); [Node.js](node.md), its crypto-agility, the [Terraform provider](terraform.md), the [image for Kubernetes](kubernetes.md) and the [PKCS#11 module](pkcs11.md) start at 1.3.0 (the provider and the image have 1.3.1, 1.5.0, 1.5.1, 1.6.0 and 1.6.1, the others 1.4.0, 1.5.0, 1.5.1, 1.6.0 and 1.6.1). The first release of a package is started by hand; the later ones start by themselves from their release commit. |
| Registries | Published with each release: the crates [`kmipkit`](https://crates.io/crates/kmipkit), [`kmipkit-probe`](https://crates.io/crates/kmipkit-probe), `kmipkit-agility` and `kmipkit-cli` on crates.io; `io.github.kmipkit:kmipkit`, `kmipkit-agility` and `kmipkit-spring-boot-starter` on Maven Central; `KmipKit`, `KmipKit.Agility` and `KmipKit.AspNetCore` on NuGet; [`kmipkit`](https://pypi.org/project/kmipkit/) and `kmipkit-agility` on PyPI. npm has `kmipkit` and `kmipkit-agility` since 1.3.0, their first version, published [by hand](#the-first-release-of-the-nodejs-packages) on 2026-12-24. The image for Kubernetes goes to `ghcr.io`. The Terraform provider is [not in its registries yet](#the-first-release-of-the-terraform-provider): it is, as the PKCS#11 module, the files of its GitHub release. The Go modules are fetched by their tags; the C libraries and the C++ sources are the archives of their GitHub releases (of the C library, [`v1.6.1`](https://github.com/garaguv/KMIPKit/releases/tag/v1.6.1)); the plugins of the editors are the files of their GitHub releases, and the job `marketplaces` publishes them where it is set up. |
| Changelogs | One per package: a section per release, and what is not released yet under *Unreleased* and in [the files of `docs/changes`](#writing-down-a-change). |
| ABI of the C libraries | `3` from 2.0.0 on, `2` from 1.5.0 on, and `1` before (`KMIP_ABI_VERSION`); the same of crypto-agility (`KMIP_AGILITY_ABI_VERSION`), and `3` from 2.0.0 on. |
| On GitHub | Up to 1.3.0, a release for each version of each package (`java-v1.3.0`). From KMIPKit 1.4.0 on, [one for all of them](#one-release-for-every-package) (`v1.4.0`). |

## Each package has its own version

| Package | What it is | Version in | Tag | Changelog |
|---|---|---|---|---|
| `rust` | The crate `kmipkit` | [`crates/kmipkit/Cargo.toml`](../crates/kmipkit/Cargo.toml) | `rust-vX.Y.Z` | [CHANGELOG](../crates/kmipkit/CHANGELOG.md) |
| `c` | The C library `kmipkit_c`: crate `kmipkit-ffi`, its headers, prebuilt libraries | [`crates/kmipkit-ffi/Cargo.toml`](../crates/kmipkit-ffi/Cargo.toml) | `c-vX.Y.Z` | [CHANGELOG](../crates/kmipkit-ffi/CHANGELOG.md) |
| `java` | The jar `io.github.kmipkit:kmipkit` | [`bindings/java/pom.xml`](../bindings/java/pom.xml) | `java-vX.Y.Z` | [CHANGELOG](../bindings/java/CHANGELOG.md) |
| `csharp` | The NuGet package `KmipKit` | [`bindings/csharp/src/KmipKit/KmipKit.csproj`](../bindings/csharp/src/KmipKit/KmipKit.csproj) | `csharp-vX.Y.Z` | [CHANGELOG](../bindings/csharp/CHANGELOG.md) |
| `cpp` | The C++20 binding `kmipkit-cpp`: CMake source archive | [`bindings/cpp/CMakeLists.txt`](../bindings/cpp/CMakeLists.txt) and `kBindingVersion` | `cpp-vX.Y.Z` | [CHANGELOG](../bindings/cpp/CHANGELOG.md) |
| `python` | The package `kmipkit` | [`bindings/python/pyproject.toml`](../bindings/python/pyproject.toml) and `__version__` | `python-vX.Y.Z` | [CHANGELOG](../bindings/python/CHANGELOG.md) |
| `go` | The module `github.com/garaguv/KMIPKit/bindings/go` and, from 1.2.0 on, `.../bindings/go/otel` at the same version | [`bindings/go/version.go`](../bindings/go/version.go) (`ModuleVersion`) | `bindings/go/vX.Y.Z`, and `bindings/go/otel/vX.Y.Z` on the same commit | [CHANGELOG](../bindings/go/CHANGELOG.md) |
| `node` | The npm package `kmipkit` (from 1.3.0 on) | [`bindings/node/package.json`](../bindings/node/package.json) (`"version"`, and the two of its `package-lock.json`: `npm version X.Y.Z --no-git-tag-version` writes the three) | `node-vX.Y.Z` | [CHANGELOG](../bindings/node/CHANGELOG.md) |
| `probe` | The [profile probe](probe.md): the crate and the program `kmipkit-probe` | [`crates/kmipkit-probe/Cargo.toml`](../crates/kmipkit-probe/Cargo.toml) | `probe-vX.Y.Z` | [CHANGELOG](../crates/kmipkit-probe/CHANGELOG.md) |
| `rust-agility` | [Crypto-agility](agility.md): the crate `kmipkit-agility` | [`crates/kmipkit-agility/Cargo.toml`](../crates/kmipkit-agility/Cargo.toml) | `rust-agility-vX.Y.Z` | [CHANGELOG](../crates/kmipkit-agility/CHANGELOG.md) |
| `c-agility` | Its C library `kmipkit_agility_c`: crate `kmipkit-agility-ffi`, its header, prebuilt libraries | [`crates/kmipkit-agility-ffi/Cargo.toml`](../crates/kmipkit-agility-ffi/Cargo.toml) | `c-agility-vX.Y.Z` | [CHANGELOG](../crates/kmipkit-agility-ffi/CHANGELOG.md) |
| `java-agility` | The jar `io.github.kmipkit:kmipkit-agility` | [`bindings/java-agility/pom.xml`](../bindings/java-agility/pom.xml) | `java-agility-vX.Y.Z` | [CHANGELOG](../bindings/java-agility/CHANGELOG.md) |
| `csharp-agility` | The NuGet package `KmipKit.Agility` | [`bindings/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj`](../bindings/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj) | `csharp-agility-vX.Y.Z` | [CHANGELOG](../bindings/csharp-agility/CHANGELOG.md) |
| `cpp-agility` | The C++20 package `kmipkit-agility-cpp`: CMake source archive | [`bindings/cpp-agility/CMakeLists.txt`](../bindings/cpp-agility/CMakeLists.txt) | `cpp-agility-vX.Y.Z` | [CHANGELOG](../bindings/cpp-agility/CHANGELOG.md) |
| `python-agility` | The package `kmipkit-agility` | [`bindings/python-agility/pyproject.toml`](../bindings/python-agility/pyproject.toml) and `__version__` | `python-agility-vX.Y.Z` | [CHANGELOG](../bindings/python-agility/CHANGELOG.md) |
| `go-agility` | The module `github.com/garaguv/KMIPKit/bindings/go-agility` | [`bindings/go-agility/version.go`](../bindings/go-agility/version.go) (`ModuleVersion`) | `bindings/go-agility/vX.Y.Z` | [CHANGELOG](../bindings/go-agility/CHANGELOG.md) |
| `node-agility` | The npm package `kmipkit-agility` (from 1.3.0 on) | [`bindings/node-agility/package.json`](../bindings/node-agility/package.json), as `node` | `node-agility-vX.Y.Z` | [CHANGELOG](../bindings/node-agility/CHANGELOG.md) |
| `cli` | The [command line](cli.md): the crate `kmipkit-cli` and the program `kmipkit` (from 1.1.0 on) | [`crates/kmipkit-cli/Cargo.toml`](../crates/kmipkit-cli/Cargo.toml) | `cli-vX.Y.Z` | [CHANGELOG](../crates/kmipkit-cli/CHANGELOG.md) |
| `java-spring-boot` | The [Spring Boot starter](java/spring-boot.md), the jar `io.github.kmipkit:kmipkit-spring-boot-starter` (from 1.1.0 on) | [`bindings/java-spring-boot/pom.xml`](../bindings/java-spring-boot/pom.xml) | `java-spring-boot-vX.Y.Z` | [CHANGELOG](../bindings/java-spring-boot/CHANGELOG.md) |
| `csharp-aspnetcore` | The [package for ASP.NET Core](csharp/aspnetcore.md), `KmipKit.AspNetCore` (from 1.1.0 on) | [`bindings/csharp-aspnetcore/src/KmipKit.AspNetCore/KmipKit.AspNetCore.csproj`](../bindings/csharp-aspnetcore/src/KmipKit.AspNetCore/KmipKit.AspNetCore.csproj) | `csharp-aspnetcore-vX.Y.Z` | [CHANGELOG](../bindings/csharp-aspnetcore/CHANGELOG.md) |
| `vscode` | The [extension for VS Code](editors.md#vs-code), `kmipkit.kmipkit` (from 1.1.0 on) | [`ides/vscode/package.json`](../ides/vscode/package.json) (`"version"`, and the two of its `package-lock.json`: `npm version X.Y.Z --no-git-tag-version` writes the three) | `vscode-vX.Y.Z` | [CHANGELOG](../ides/vscode/CHANGELOG.md) |
| `jetbrains` | The [plugin for JetBrains IDEs](editors.md#jetbrains-ides), `io.github.kmipkit` (from 1.1.0 on) | [`ides/jetbrains/build.gradle.kts`](../ides/jetbrains/build.gradle.kts) (`version = `) | `jetbrains-vX.Y.Z` | [CHANGELOG](../ides/jetbrains/CHANGELOG.md) |
| `terraform` | The [Terraform provider](terraform.md), `kmipkit/kmip` (from 1.3.0 on) | [`bindings/go-terraform/main.go`](../bindings/go-terraform/main.go) (`version`) | `terraform-vX.Y.Z` | [CHANGELOG](../bindings/go-terraform/CHANGELOG.md) |
| `kubernetes` | The [operator and the CSI provider for Kubernetes](kubernetes.md), the image `kmipkit-kubernetes` (from 1.3.0 on) | [`crates/kmipkit-kubernetes/Cargo.toml`](../crates/kmipkit-kubernetes/Cargo.toml) (`version`), its `Cargo.lock` and the `image:` of two of its [manifests](../crates/kmipkit-kubernetes/manifests) | `kubernetes-vX.Y.Z` | [CHANGELOG](../crates/kmipkit-kubernetes/CHANGELOG.md) |
| `pkcs11` | The [PKCS#11 module](pkcs11.md), `kmipkit-pkcs11` (from 1.3.0 on) | [`crates/kmipkit-pkcs11/Cargo.toml`](../crates/kmipkit-pkcs11/Cargo.toml) (`version`) | `pkcs11-vX.Y.Z` | [CHANGELOG](../crates/kmipkit-pkcs11/CHANGELOG.md) |

The Go tag has the module's directory in front because Go requires it of a
module that is not at the root of its repository:
`go get github.com/garaguv/KMIPKit/bindings/go@v1.6.1` looks
for the tag `bindings/go/v1.6.1`. The other crates of the workspace
(xtask, the test server, the verification) are not published, keep the
workspace's version and are never tagged.

`cargo xtask release versions` prints them, with `ready` when the changelog
has the dated section of the version, `unreleased` when it has not, and `ungathered` when
it has but a change of the package still waits in `docs/changes`: the
release workflow releases nothing that is not `ready`. `cargo xtask check`
fails if the two versions of a Python package or of the C++ binding differ, if a
released package's version has no dated section in its changelog, if a file of
`docs/changes` is wrong, if what depends on a package does not
ask for the version next to it, or if a link leads to a release of one package alone
that does not exist.

### Writing down a change

A change adds **one new file** to `docs/changes`, and no line to a `CHANGELOG.md`: two
pull requests that write in the same changelog conflict, and two new files do not. The
file `docs/changes/listener-crl-file.md`:

```markdown
Fixed: java, csharp, go

- A listener reads its revocation list again for each connection
  ([certificates](../../docs/certificates.md)).
```

- **The first line** is the heading, *Added*, *Changed*, *Deprecated*, *Removed*, *Fixed* or
  *Security*, and the packages, by their name in the table above. Those that get
  the same words share a file; a package that needs others has its own.
- **The rest** is the text as the changelog will have it: `- `, and two spaces in the lines
  that follow. What breaks a program goes under *Changed*, first word *Breaking*.
- **A link** begins with `../../`, the root of the repository both from here and from every
  changelog, or is a whole address.
- **The name** is the words of the change, in lower case with `-` between them, beginning with those
  of the branch (`fix/listener-crl` has `listener-crl.md`, `listener-crl-go.md`), so that no
  other branch has it. A number alone is refused.

`cargo xtask check` says what is wrong in a file, and `cargo xtask changelog --since <rev>`
which packages changed and have none. (A line added under *Unreleased* counts too.)
Until the release, the website shows each change in the changelogs it is for.
`cargo xtask changelog gather` puts them all there, under *Unreleased*, each at the end of its
heading, and deletes the files: it is the first step of [a release](#making-a-release).

### What asks for the version of another

| Package | Asks for | Where |
|---|---|---|
| `probe`, `rust-agility` | `kmipkit`, that version or a newer compatible one | `kmipkit = { ..., version = "X.Y.Z"` in its `Cargo.toml` |
| `cli` | `kmipkit`, `kmipkit-probe` (from 1.6.0 on) and `kmipkit-agility`, those versions or newer compatible ones | `kmipkit = { ..., version = "X.Y.Z"`, and the same of the other two, in its `Cargo.toml` |
| `java-agility` | `io.github.kmipkit:kmipkit` X.Y.Z | Its `pom.xml` (and `verifications/java/pom.xml`) |
| `java-spring-boot` | `io.github.kmipkit:kmipkit` X.Y.Z, and `kmipkit-agility` X.Y.Z as an optional dependency | Its `pom.xml`. It is the version in this repository, which a local build installs first (`mvn install` of `bindings/java` and `bindings/java-agility`) |
| `csharp-aspnetcore` | `KmipKit`, that version or a newer one | Nothing to write: `dotnet pack` takes it from the project of `KmipKit`, at the release's commit |
| `csharp-agility` | `KmipKit`, exactly that version, whose internals it uses | Nothing to write: `dotnet pack` takes it from the project of `KmipKit` |
| `cpp-agility` | `kmipkit-cpp`, that version or a newer compatible one | `KMIPKIT_CPP_NEEDED` in its `CMakeLists.txt` |
| `python-agility` | `kmipkit>=X.Y.Z` | `dependencies` in its `pyproject.toml` |
| `node-agility` | `kmipkit` of the same minor version, X.Y.Z or a later patch (`~X.Y.Z`), whose module `kmipkit/internal` it uses | `peerDependencies` in its `package.json` |
| `go-agility`, and the module `.../bindings/go/otel` | `.../bindings/go vX.Y.Z` | Its `go.mod` (and `verifications/go/go.mod`). The `replace` next to it is for this repository: Go ignores it in a module that a program depends on |
| `terraform` | `.../bindings/go vX.Y.Z` | Its `go.mod`, as `go-agility`. It is built from this repository, with the Go package and the C library of its commit, and waits for the release of neither |
| `kubernetes` | No version | It is built with the `kmipkit` of its commit, by its path, and waits for no release |
| `pkcs11` | No version | As `kubernetes` |
| `go` | The `c` and the `c-agility` that its command [`kmipkit-library`](go/install.md) downloads | `cVersion` and `agilityVersion` in `bindings/go/cmd/kmipkit-library/main.go`; and `cTag` and `agilityTag`, the tag of the release of KMIPKit that has each (`v1.4.0`) |
| `cpp`, `cpp-agility` | The `c`, and the `c-agility`, that the [option of CMake](cpp/install.md) downloads | `KMIPKIT_C_RELEASE` in `bindings/cpp/CMakeLists.txt`, `KMIPKIT_AGILITY_C_RELEASE` in `bindings/cpp-agility/CMakeLists.txt`; and the tag of the release that has each, in `KMIPKIT_C_RELEASE_TAG` and `KMIPKIT_AGILITY_C_RELEASE_TAG` |
| `c-agility` | `kmipkit_c`, that version or a newer one of its ABI | Nothing to write: `make dist` puts it in `kmipkit_agility.pc`, from the `Cargo.toml` of `kmipkit-ffi` |

`cargo xtask check` holds each of them to the version in this repository, and
the release workflow does not release a package of crypto-agility, or the
probe, before that version of the package of the core has its tag, or in the same run, where the
core's goes first; nor `cli` before `probe` and `rust-agility` (which come after `rust`).
`java-spring-boot` and `csharp-aspnetcore` come after the packages of their
language in the same run, and their jobs install those first.

## What a version number says

Semantic Versioning, by **compatibility**, not by importance:

| Part | Moves when | Examples |
|---|---|---|
| MAJOR | A program that uses the package must change: a name, a signature or a behaviour it relied on. | A method removed; a default changed. |
| MINOR | Something is added and nothing breaks, but for [one exception](#where-a-minor-may-be-stricter). | A new operation, a new setting, **the support of another KMIP version**, if no program has to change for it. |
| PATCH | A fix. | A wrong field read; a crash. |

1.6.1 is the exception to the last row: with its fixes it brings two profiles of servers that set nothing
([profiles](profiles.md#profiles)). Nothing breaks, and an addition asks for a MINOR again after it.

A new KMIP version that adds a field to a message reaches every package:
the Rust crate, the C ABI and the bindings. In C and the bindings a program
that does not use the field stays as it is, and that is a MINOR. In Rust, a
program that writes a request with all its fields must add the new one to
compile, so there it is a **MAJOR** of the crate, and only of the crate.

**1.0.0 is when the interface is settled**: from it on, only a MAJOR breaks a
program, though [a MINOR may be stricter](#where-a-minor-may-be-stricter), and what is
deprecated is said one MINOR before it is removed. Before 1.0.0, while the packages were 0.x, a
MINOR could break. What the interface of
each language is, and what a MINOR may add to it, is in its stability page:
[Rust](rust/stability.md), [C](c/stability.md), [Java](java/stability.md),
[C#](csharp/stability.md), [C++](cpp/stability.md),
[Python](python/stability.md), [Go](go/stability.md),
[Node.js](node/stability.md).

### Where a MINOR may be stricter

**A MINOR may make the library stricter where that makes a program safer**, although a
program may have to change for it. Such a change does not wait for a MAJOR, so that
every program of 1.x gets it. The library may then

- put a limit on what it takes;
- refuse what it cannot trust, or what says nothing, whoever gives it: a server, a file,
  the environment or the program;
- hide what it cannot tell is not a secret;
- no longer use, or no longer vouch for, what it cannot check: a key that nobody named, a
  library that it did not bring, an object that it cannot show to be the same or to be
  gone, a status that is old;
- apply every check that the program asked for.

Each one that a program in use may have to change for is in the changelog of its package,
under *Changed*, first word *Breaking*, and in the page of the version,
`upgrading-to-<version>.md`, with what to do, as [that of 1.6.0](upgrading-to-1.6.0.md).
A limit set far above what a program does is in the changelog too, with its number and
without that word. Every limit, marked or not, is in [the settings](configuration.md)
or, if none changes it, in [what is not a
setting](configuration.md#what-is-not-a-setting), which leads to the pages that have their
own.

What a MINOR never does:

- remove or rename something public;
- change the form of a call or a type: it may only grow, as the stability page of each
  language says;
- stop reading what an earlier 1.x wrote: envelopes, sealed files and columns, the sealed
  keys of blind indexes, signed policies, the file of serials of a store, the journal of a
  central server, and the journals of a transfer that only their owner can write.

**1.5.0 is the one version that went further**: it makes the eight languages do the same,
and a program of 1.4.0 may have to change
([why](decisions/0084-one-way-in-the-eight-languages.md), [what to change](upgrading-to-1.5.0.md)).
1.6.0 ends that work in one point: how Python and Node.js
[compare two items](upgrading-to-1.6.0.md#in-one-package-only).

### The KMIP versions of a release

Which KMIP versions a release speaks is not in its number. It is here:

| Release | KMIP |
|---|---|
| Every package, every release up to 1.6.1 | 2.0, 2.1, 3.0 (as in the OASIS draft) |

## The ABI of the C library

The C library has, besides its version, the number of its **binary
interface**: `KMIP_ABI_VERSION` in `kmipkit.h` (what a program was compiled
against) and `kmip_abi_version()` (what the library that runs has).

It changes **only** when a program compiled against an older header could
misbehave with the newer library:

| Change | Breaks the ABI? |
|---|---|
| A function added; a structure, status, constant or event kind added | No |
| A field added **at the end** of a structure that starts with `size` (requests, `kmip_options`, `kmip_listener_options`, `kmip_call`, `kmip_naming`, `kmip_settings`, `kmip_retry`, `kmip_vendor`, `kmip_cryptographic_parameters`, `kmip_cosmian_certificate_attributes`, `kmip_transfer_options`, `kmip_transport`, `kmip_async_transport`, `kmip_handler`, `kmip_probe_options`) | No: the library reads no more than `size` says, and writes no more into a `kmip_settings` it fills (in a list of `kmip_vendor`, it steps by `size`). **Yes** if it falls in the padding the structure had at its end (a tenth `bool` after nine): an older program's `size` covers those bytes, and it never set them |
| A field added **at the end** of a response, `kmip_buffer` or `kmip_profile_identity` (they start with `size` too) | No: the library writes no more than `size` says |
| A field added at the end of `kmip_event`, `kmip_profile_entry`, `kmip_error_values`, `kmip_vendor_entry`, `kmip_transferred_object`, `kmip_probe_finding`, `kmip_probe_observation`, `kmip_probe_object` or `kmip_probe_lost` | No: the library allocates them, lends them and sets their `size` |
| A function removed, renamed, or with another signature | **Yes** |
| Any change to a value held inside a structure (`kmip_bytes`, `kmip_id`, `kmip_data`, the lists: no `size`) | **Yes** |
| A field inserted, removed, reordered or retyped in any structure | **Yes** |
| A number of `kmipkit.h` changed or removed | **Yes** |
| KMIP's numbers (`kmipkit_constants.h`), the `static inline` functions | Not part of it |

A program of ABI *N* runs with a library of ABI *N* that is **the release
its header came from or newer**. On a 32-bit system, which the library is
not released for, only with the library of the same release
([why](platforms.md#what-is-not-tested)). An older library of the same ABI
may not have a function the program calls (the loader says so). A field of a
request or of options that it does not know, and that the program set, it
refuses with `KMIP_STATUS_INVALID_ARGUMENT` ([more](c/stability.md#how-the-interface-grows-without-breaking)).

What holds it:

- `crates/kmipkit-ffi/abi.txt` is the interface the headers describe, as a
  list, written by `cargo xtask ffi` (CI fails if it is not current). A
  change to it is a change of the ABI, visible in review.
- `cargo xtask ffi --since <old abi.txt>` fails if the interface breaks
  the old one and `KMIP_ABI_VERSION` is the same. The release workflow
  runs it against the `abi.txt` of the last C release (for a hotfix of an
  older line, the last one not above it), and refuses a new number that
  another release of the C library already has; `cargo xtask ffi`
  warns when a change breaks the previous headers.
- The installed library is named for it: `libkmipkit_c.so.<abi>`
  (macOS `libkmipkit_c.<abi>.dylib`) is its file and its soname, so a
  program asks the system's loader for a library of its ABI.
- Every binding checks it when it loads the library:

| Binding | Knows | A library of another ABI | Turn the check off |
|---|---|---|---|
| Java | `Abi.ABI_VERSION` | `UnsatisfiedLinkError` on every use, naming the file and both numbers | `-Dkmipkit.library.checkAbi=false` |
| C# | `Abi.AbiVersion` | `InvalidOperationException` when loading `kmipkit_c`, naming the file and both numbers | None: match the `kmipkit_c` ABI to the package |
| C++ | `kmipkit::kExpectedAbiVersion` | `kmipkit::LibraryError` from `kmipkit::check_abi()` naming both numbers | None: rebuild against the library's headers |
| Python | `kmipkit._ffi.KMIP_ABI_VERSION` | `OSError` from `load_library()` (or the first use), naming the file and both numbers | `load_library(check_abi=False)` |
| Go | `kmipkit.ABI` (the header it was compiled with) | The program stops when it starts (a panic in the package's `init`), naming the file and both numbers | None: build the program against the library's headers |
| Node.js | `KMIP_ABI_VERSION` of `src/ffi.ts` | `LibraryError` (`ERR_KMIP_LIBRARY`) from `loadLibrary()` (or the first use), naming the file and both numbers | `loadLibrary(path, { checkAbi: false })` |

Each still gives the library's version for information:
`Kmip.libraryVersion()`, `Kmip.LibraryVersion`, `kmipkit::library_version()`, `kmipkit.library_version()`,
`kmipkit.LibraryVersion()`, `libraryVersion()`; its file, from 1.3.0 on (`libraryPath`, `LibraryPath`,
`library_path()`; not in C++, which links it); and the ABI it loaded: `Kmip.abiVersion()`,
`Kmip.AbiVersion`, `kmipkit::abi_version()`, `kmipkit.abi_version()`, `kmipkit.ABIVersion()`, `abiVersion()`. The settings are in
[configuration](configuration.md#loading-the-library-bindings).

To change the ABI: give `KMIP_ABI_VERSION` the next number in
`crates/kmipkit-ffi/src/item.rs`, run `cargo xtask generate`, and say so in the C changelog. Once per release is enough:
several breaking commits between two releases share one new number.

### The ABI of the C library of crypto-agility

`kmipkit_agility_c` has a number of its own, by the same rule and held the same
way: `KMIP_AGILITY_ABI_VERSION` in `kmipkit_agility.h`, and
`kmip_agility_abi_version()` in the library. `cargo xtask ffi` writes its
interface in `crates/kmipkit-agility-ffi/abi.txt`, with the types of the
core it is made of (`kmip_bytes`, `kmip_id`, `kmip_status`), and
`cargo xtask ffi --since <old abi.txt> c-agility` compares it; the release
workflow does it against the last release of `c-agility`. The library of an
archive is `libkmipkit_agility_c.so.<abi>` (macOS
`libkmipkit_agility_c.<abi>.dylib`). Each package of crypto-agility checks it,
and none has a way to turn the check off:

| Package | A library of another ABI |
|---|---|
| `java-agility` | `UnsatisfiedLinkError` on every use |
| `csharp-agility` | `InvalidOperationException` on every use |
| `cpp-agility` | `AgilityError`, with `Status::Internal`, from the first call |
| `python-agility` | `OSError` from `load_library()`, or the first use |
| `go-agility` | The program stops when it starts (a panic in the package's `init`) |
| `node-agility` | `LibraryError` (`ERR_KMIP_LIBRARY`) from `loadLibrary()`, or the first use |

To change it: give the next number to `KMIP_AGILITY_ABI_VERSION`, in
`crates/kmipkit-agility-ffi/src/lib.rs` and in the header, and to the constant
of the Java, C# and Python packages (their tests fail until then), run
`cargo xtask ffi` and `cargo xtask node`, and say so in the changelog.

## Which packages a change releases

A change releases the package it changes, and no other: a fix in the Java
binding is a PATCH of Java alone. Three cases need a second package:

- **A fix of the Rust core or of the C library that Python users need**:
  the wheels carry `kmipkit_c` inside them, so it is a release of the C
  library *and* a PATCH of the Python package, whose wheels are built
  again with it. (The Rust crate too, if the fix is in its code.)
- **The jars, the NuGet packages and the npm packages** carry the library
  too, from 1.1.0 on (npm, from its first release): the same rule as for Python.
- **A new ABI**: the bindings are generated for one ABI. A C release with
  a new ABI is followed by a release of each binding generated for it.
- **A change of the probe** reaches the users of Python through the wheels,
  those of C, Java, C#, C++ and Go through the C library, and those of `kmipkit probe`
  through the command line, which carry it: so a release of `probe` is followed by one of
  `c`, `python` and `cli` when they should have it. A release of the Rust crate raises the `kmipkit` the probe asks
  for (the check above), and the next release of `probe` takes it along.
- **Crypto-agility.** A release of a package of the core raises the version
  that its `-agility` package asks for, and the next release of that one takes
  it along. C# cannot wait: `KmipKit.Agility` asks for exactly one version of
  `KmipKit`, so a release of `csharp` is followed by one of `csharp-agility`.
  And its C library and its Python wheels have the code of the Rust crates
  `kmipkit` and `kmipkit-agility` inside: a fix of either that their users need
  is a release of `c-agility` and `python-agility` too.
- **The Terraform provider** has the Go package, the C library and OpenSSL
  inside: a fix of any of them that its users need is a PATCH of `terraform`
  too.
- **The image for Kubernetes** has the Rust crate and OpenSSL inside: the same,
  with `kubernetes`. Its `Cargo.lock` is its own, and names the OpenSSL of the
  other: raise both (`cargo xtask check` compares them, and the version of
  `kmipkit`).
- **The PKCS#11 module** has both inside too: the same, with `pkcs11`.

The C++ sources and the Go modules do not carry the library: a fix of the
library alone reaches their users through the C release.

## One release for every package

From KMIPKit 1.4.0 on, GitHub has one release for each version of the libraries:
`KMIPKit X.Y.Z`, with the tag `vX.Y.Z`. It has the files of every package, and its
number is the highest version of the libraries it was made with: the eight languages and
their packages of crypto-agility. The others are tools and integrations: the probe, the command
line, the plugins of the editors, Terraform, Kubernetes, PKCS#11, Spring Boot and
ASP.NET Core.

| What is released | What it does to the releases |
|---|---|
| A library, with a version above the number of the latest release | It makes a release with that number, and it is the latest |
| A library whose version is not above it (Go 1.4.1, when Java made KMIPKit 1.4.2) | It updates the latest |
| A tool or an integration, whatever its version | It updates the latest |
| A fix of an older line of a library (Java 1.3.2, when there is a Java 1.4.0) | It makes `KMIPKit 1.3.2`, which is not the latest; or updates it, if there is one |
| Several packages in one run | One release for all of them, by the highest version of its libraries |

To update a release is to add the new files, to change the row of the package in the
table of its language or group, and to add an entry to its *Updates*. A file that is in a
public release is never replaced nor removed: that of the version before stays beside
the new one.

The text of a release has, in this order:

1. **Install**: a line for each language.
2. **Libraries**, with a table for each language, and then **CLI**, **IDE plugins** and
   **Integrations**: every package with its version, its registry and a link to each
   file. One that was not released this time has its last version, and a link to the
   release that has it.
3. **Updates**: what was added after the release was made, the newest first, with its date and
   what changed.
4. **What changed**: a link to `docs/upgrading-to-X.Y.Z.md`, if the version has that page, and, for
   each package the release was made with, the section of its changelog.
   GitHub takes 125 000 characters: when it is too long, the longest lists
   are links to their changelogs.

Each package has its tag as before (`java-v1.4.0`, `bindings/go/v1.4.0`): Go needs it, and it
says which commit the package was built from. These tags have no release of their own. The
releases made up to 1.3.0 (`java-v1.3.0`) stay as they are, with their files.

A link to a file has the number of the release, and not that of the package:
`https://github.com/garaguv/KMIPKit/releases/download/v1.4.0/<file>`. Some files are called by their
package, because the release has those of all of them:

| File | Name in a release |
|---|---|
| The checksums | `SHA256SUMS-<package>-X.Y.Z` |
| An SBOM | `sbom-<package>-X.Y.Z-<its name>`: `sbom-java-1.4.0-kmipkit-1.4.0.cdx.json` |
| A file with no version in its name | `kmipkit-<package>-X.Y.Z-<its name>`: `kmipkit-kubernetes-1.4.0-operator.yaml` |

`<package>` is the name of the package in [the table above](#each-package-has-its-own-version).

## What a release contains

A release has the files of every package, [below](#one-release-for-every-package).
Each package has its checksums, `SHA256SUMS-<package>-X.Y.Z`, its
[SBOMs](#what-an-sbom-covers) and a [build provenance
attestation](#checking-a-download) of each file. A package without its SBOM, with
one that `cargo xtask` does not know, or with one that is not what it says of its
OpenSSL, stops the run before any tag. Built by the release
workflow from the tagged commit, after the tests of that commit passed,
with build tools of fixed versions, not the newest of the day: the Rust
toolchain named by `RUST_TOOLCHAIN` in `release.yml` (in the Linux
container, installed by a `rustup-init` of a fixed version, checked
against its SHA-256), the uv named there too, and hatchling and what it needs from
`bindings/python/requirements-build.txt`, each checked against its
SHA-256, as are `wheel` and `auditwheel`
(in `release.yml`).

Each row has the names the files are built with; those of the SBOMs and of the manifests of
Kubernetes are, in a release, [longer](#one-release-for-every-package).

| Package | Files |
|---|---|
| `rust` | `kmipkit-X.Y.Z.crate` (what `cargo package` makes, and what crates.io serves: [crates.io](#cratesio)); `kmipkit-X.Y.Z.cdx.json`, the SBOM (CycloneDX). |
| `c` | One archive per platform, `kmipkit_c-X.Y.Z-<platform>.tar.gz` (`.zip` on Windows): `include/` (the three headers), the shared and the static library, `lib/pkgconfig/kmipkit.pc` (it finds the rest from where it is: unpack anywhere), `LICENSE`, `CHANGELOG.md`, a `README.txt` and, on macOS and Windows from 1.5.1 on, `LICENSE-OpenSSL.txt`. Two SBOMs: `kmipkit_c-X.Y.Z-system-openssl.cdx.json` (Linux) and `-vendored-openssl.cdx.json` (macOS, Windows). |
| `java` | `kmipkit-X.Y.Z.jar`, `-sources.jar`, `-javadoc.jar` and the pom: the files published to [Maven Central](#maven-central), there with a GPG signature each. From 1.1.0 on the jar carries `kmipkit_c`, built from the same commit, for the five platforms below, in `native/<platform>/` (on Linux two: `-system` and `-bundled`, [below](#openssl-in-the-prebuilt-libraries)), with `native/LICENSE-OpenSSL.txt`; the release has the two SBOMs of `c`. Up to 1.0.0 it had none. |
| `csharp` | `KmipKit.X.Y.Z.nupkg`: the NuGet package published to [NuGet](#nuget), containing `KmipKit.dll`, `KmipKit.xml`, README and licence; from 1.1.0 on also `kmipkit_c` for the five platforms in `runtimes/<rid>/native/`, as the jar, with `LICENSE-OpenSSL.txt` and the two SBOMs of `c`. Up to 1.0.0 it had none. |
| `cpp` | `kmipkit-cpp-X.Y.Z.tar.gz`: the sources, the headers and the CMake files. No native library inside: it needs the C library. |
| `python` | The sdist (no native library) and a wheel per platform carrying `kmipkit_c` in `kmipkit/_lib/` (from 1.1.0 on with `LICENSE-OpenSSL.txt`), the files published to [PyPI](#pypi); the SBOM of that library. |
| `go` | The tag: Go fetches the module by its tag ([Go](#go)). From 1.2.0 on, also the SBOM of the module and that of `bindings/go/otel`, which has a tag too. |
| `node` | `kmipkit-X.Y.Z.tgz`: the npm package published to [npm](#npm), with the JavaScript, its declarations and, in `prebuilt/<platform>-<arch>/`, the addon `kmipkit.node` and `kmipkit_c` for the five platforms below (on Linux two: `-system` and `-bundled`), with `LICENSE-OpenSSL.txt`; the two SBOMs of `c`. |
| `probe` | One archive per platform with the program, `kmipkit-probe-X.Y.Z-<platform>.tar.gz` (`.zip` on Windows), its `README.md`, `CHANGELOG.md` and `LICENSE`, with `LICENSE-OpenSSL.txt` as `c`; `kmipkit-probe-X.Y.Z.crate`, what [crates.io](#cratesio) serves; two SBOMs, `-system-openssl.cdx.json` (Linux) and `-vendored-openssl.cdx.json` (macOS, Windows). |
| `rust-agility` | `kmipkit-agility-X.Y.Z.crate` and its SBOM, as `rust`. The program of the central server, `kmipkit-agility-server`, comes with the crate (`cargo install`): there is no archive of it. |
| `c-agility` | One archive per platform, `kmipkit_agility_c-X.Y.Z-<platform>`, and two SBOMs, as `c`: the header `kmipkit_agility.h`, the libraries (the shared one named for its [ABI](#the-abi-of-the-c-library-of-crypto-agility)), `kmipkit_agility.pc`. It needs the archive of `c`. |
| `java-agility`, `csharp-agility`, `cpp-agility` | As `java`, `csharp` and `cpp`: `kmipkit-agility-X.Y.Z.jar` and the rest, `KmipKit.Agility.X.Y.Z.nupkg`, `kmipkit-agility-cpp-X.Y.Z.tar.gz`. From 1.1.0 on the jar and the nupkg carry `kmipkit_agility_c` as those of the core carry `kmipkit_c`, with the SBOMs of `c-agility`; the C++ sources need both C libraries. |
| `python-agility` | The sdist and the five wheels, `kmipkit_agility-X.Y.Z...`, each with `kmipkit_agility_c` in `kmipkit_agility/_lib/`; the SBOM of that library. The `kmipkit` it brings has the other. |
| `go-agility` | The tag and the SBOM, as `go`. |
| `node-agility` | `kmipkit-agility-X.Y.Z.tgz`, as `node`, with `kmipkit_agility_c`; the addon is that of `kmipkit`. The two SBOMs of `c-agility`. |
| `java-spring-boot` | `kmipkit-spring-boot-starter-X.Y.Z.jar`, `-sources.jar`, `-javadoc.jar` and the pom, as `java`, without a C library: the jar of the core it brings has it. |
| `csharp-aspnetcore` | `KmipKit.AspNetCore.X.Y.Z.nupkg`, without a C library: the package `KmipKit` it brings has it. |
| `vscode` | `kmipkit-X.Y.Z.vsix`, tested (`node --test`) and packed with `vsce`; after 1.2.0, its SBOM, `kmipkit-X.Y.Z.cdx.json`. |
| `jetbrains` | `kmipkit-jetbrains-X.Y.Z.zip`, built and tested with its Gradle wrapper; after 1.2.0, its SBOM, `kmipkit-jetbrains-X.Y.Z.cdx.json`. |
| `terraform` | One zip per platform, `terraform-provider-kmip_X.Y.Z_<os>_<arch>.zip`, named as the Terraform Registry wants: the program, one file with `kmipkit_c` and OpenSSL inside, `LICENSE`, `LICENSE-OpenSSL.txt`, `LICENSE-third-party.txt` (after 1.3.0) and `CHANGELOG.md`; two SBOMs, `terraform-provider-kmip-X.Y.Z.cdx.json` (its Go modules) and `-kmipkit_c.cdx.json` (the library inside). |
| `kubernetes` | `kmipkit-kubernetes-X.Y.Z-image.tar`, the image for `linux/amd64` and `linux/arm64` (an OCI archive), the one [`ghcr.io`](#the-first-release-of-the-image-for-kubernetes) serves; `crds.yaml`, `operator.yaml` and `csi-provider.yaml`, which name it by its digest; `kmipkit-kubernetes-X.Y.Z.cdx.json`, its SBOM. |
| `pkcs11` | One archive per platform with the module, `kmipkit-pkcs11-X.Y.Z-<platform>.tar.gz` (`.zip` on Windows): `libkmipkit_pkcs11.so`, `libkmipkit_pkcs11.dylib` or `kmipkit_pkcs11.dll`, with OpenSSL inside, its `README.md`, `CHANGELOG.md`, `LICENSE` and `LICENSE-OpenSSL.txt`; an SBOM, `kmipkit-pkcs11-X.Y.Z.cdx.json`. From 1.5.0 on, two more for Linux, `-linux-x86_64-system-openssl.tar.gz` and `-linux-aarch64-system-openssl.tar.gz`, linked to the system's OpenSSL and so without `LICENSE-OpenSSL.txt` ([which to take](pkcs11.md#with-the-openssl-of-the-system)), and their SBOM, `kmipkit-pkcs11-X.Y.Z-system-openssl.cdx.json`. |
| `cli` | As `probe`: one archive per platform with the program `kmipkit`, `kmipkit-cli-X.Y.Z-<platform>.tar.gz` (`.zip` on Windows), its `README.md`, `CHANGELOG.md` and `LICENSE`, with `LICENSE-OpenSSL.txt` as `c`, and, from 1.3.0 on, the [policies for standards](agility/packs.md) in `policies/`; `kmipkit-cli-X.Y.Z.crate`; two SBOMs. Each program is tried before it is packed: `--help`, `policy validate` of a sample and of each of those policies, `completions bash`. |

From 1.2.0 on, every package published to a registry also has an SBOM of
its own (CycloneDX, JSON), next to the SBOMs of the C library, if it carries
it; and so has each plugin of the editors, after 1.2.0:

| Packages | SBOM | Made by |
|---|---|---|
| `java`, `java-agility`, `java-spring-boot` | `kmipkit-X.Y.Z.cdx.json`, `kmipkit-agility-X.Y.Z.cdx.json`, `kmipkit-spring-boot-starter-X.Y.Z.cdx.json`: every Maven dependency, with its version and licence | the CycloneDX Maven plugin (`makeBom`, version fixed in `release.yml`) |
| `csharp`, `csharp-agility`, `csharp-aspnetcore` | `KmipKit-X.Y.Z.cdx.json`, `KmipKit.Agility-X.Y.Z.cdx.json`, `KmipKit.AspNetCore-X.Y.Z.cdx.json` | written by the job `package-sbom` |
| `cpp`, `cpp-agility` | `kmipkit-cpp-X.Y.Z.cdx.json`, `kmipkit-agility-cpp-X.Y.Z.cdx.json` | the same |
| `python`, `python-agility` | `kmipkit-X.Y.Z.cdx.json`, `kmipkit-agility-X.Y.Z.cdx.json` | the same |
| `node`, `node-agility` | `kmipkit-X.Y.Z.cdx.json`, `kmipkit-agility-X.Y.Z.cdx.json` | the same |
| `go`, `go-agility` | `kmipkit-go-X.Y.Z.cdx.json` and `kmipkit-go-otel-X.Y.Z.cdx.json`, `kmipkit-agility-go-X.Y.Z.cdx.json` | the same |
| `vscode`, `jetbrains` | `kmipkit-X.Y.Z.cdx.json`, `kmipkit-jetbrains-X.Y.Z.cdx.json`: no component, declared as the complete list | the same |

### What an SBOM covers

| In its name | What it covers |
|---|---|
| The package (`sbom-java-1.4.0-kmipkit-1.4.0.cdx.json`) | What the package itself needs or can use; of a crate, every crate it can bring, with all its features, on any platform |
| `kmipkit_c` or `kmipkit_agility_c`, and `system-openssl` | The C library, alone or inside the package, for a Linux with OpenSSL 3: the crates it is built from. It uses the system's OpenSSL, which is not inside |
| `kmipkit_c` or `kmipkit_agility_c`, and `vendored-openssl` | The C library for macOS, for Windows, for a Linux without OpenSSL 3 and in every wheel: the crates it is built from, with OpenSSL built in |
| `kmipkit-probe` or `kmipkit-cli`, and one of those two | The program of the Linux archives, or that of the macOS and Windows ones |
| `kmipkit-kubernetes`, `kmipkit-pkcs11` | The program in the image, and the module: the crates they are built from, with OpenSSL built in |
| `terraform-provider-kmip` | The Go modules of the provider; with `kmipkit_c` at the end, the C library inside it, with OpenSSL built in |

The C++ sources and the Go modules have no C library inside, and neither have the packages of
Spring Boot and ASP.NET Core: its SBOMs are those of the package that brings it.

The SBOMs of the job `package-sbom` are written from a list in
`release.yml`: the package, the packages of this repository it needs and the
C library (`kmipkit_c` or `kmipkit_agility_c`), each with its version at the
release's commit. Of other projects, none of these packages needs one,
except `bindings/go/otel`, whose SBOM lists what its `go.mod` asks for. What
an extra of the Python package brings (`kmipkit[otel]`, `kmipkit[sqlalchemy]`),
`@opentelemetry/api`, an optional peer of the npm package, and Entity Framework Core, which the program brings to `KmipKit.AspNetCore`,
are listed as optional and without a version: the program chooses it. A
dependency added to a package must be added to that list. The .NET framework that `KmipKit.AspNetCore` builds on
(ASP.NET Core) is part of the runtime, not a package, and is not listed.

The two plugins have nothing of others inside: KMIPKit's code, its schemas and
its snippets. Their SBOMs say so, and name what each uses from outside: the
extension `redhat.vscode-yaml`, which VS Code installs with KMIPKit's, and the
platform of the JetBrains IDE. The job `editors` stops if it finds any other
code in the `.vsix` or the `.zip`.

The platforms of the C libraries, of the wheels and of the programs
`kmipkit-probe` and `kmipkit`, which the same jobs build:

| Platform | Built on | Runs on | Wheel tag |
|---|---|---|---|
| `linux-x86_64` | AlmaLinux 9 | glibc 2.34 or newer with OpenSSL 3 (RHEL 9, Debian 12, Ubuntu 22.04 and newer) | `manylinux_2_34_x86_64` |
| `linux-aarch64` | AlmaLinux 9, on an arm64 runner | the same | `manylinux_2_34_aarch64` |
| `macos-arm64` | macOS 15 | macOS 11 or newer | `macosx_11_0_arm64` |
| `macos-x86_64` | macOS 15, cross-compiled | macOS 11 or newer | `macosx_11_0_x86_64` |
| `windows-x86_64` | Windows Server 2025, MSVC | Windows 10 or newer | `win_amd64` |

The Terraform provider has platforms of its own
([`terraform-build.yml`](../.github/workflows/terraform-build.yml)), because a
provider must be one file:

| Platform | Built on | Runs on |
|---|---|---|
| `linux_amd64`, `linux_arm64` | Ubuntu 24.04 of each processor, linked to musl, whole | Any Linux, Alpine too |
| `darwin_arm64`, `darwin_amd64` | macOS 15 | macOS 13 or newer |
| `windows_amd64` | Ubuntu 24.04, with MinGW-w64 | Windows 10 or newer |

Each is checked to need no library but the system's, and all but `darwin_amd64`
run the examples of the provider with Terraform, against the fake server of the
tests, before anything is tagged.

The image for Kubernetes
([`kubernetes-build.yml`](../.github/workflows/kubernetes-build.yml)) is for
`linux/amd64` and `linux/arm64`, each built on Ubuntu 24.04 of its processor and
linked to musl, whole. The one for amd64 runs its examples in a cluster made with
kind before anything is tagged; that for arm64 only says its version.

The PKCS#11 module ([`pkcs11-build.yml`](../.github/workflows/pkcs11-build.yml)) is for
the five platforms of the C library, with the same oldest systems. Each file is checked
to need no library but the system's, and all but `macos-x86_64` are driven through their
functions. With the one for Linux on x86-64, the programs of its
[guide](pkcs11.md#programs) run before anything is tagged. The two that link the system's OpenSSL are
checked to need nothing of it that 3.0 did not have, and the one for x86-64 runs in Debian 13 with
`pkcs11-tool`, SSH and Java, without OpenSSL's FIPS provider and with it
([how](fips.md#how-it-is-tested)).

Each C build is tried before it is kept: a C program is compiled against
the archive with its `kmipkit.pc` and run (Windows: the DLL is loaded and
asked its ABI; macOS x86-64: run only where the runner has Rosetta, built
otherwise). `auditwheel` reads each Linux wheel, and the release stops
unless it finds the wheel consistent with its `manylinux_2_34` tag: no
glibc symbol newer than 2.34, no shared library that manylinux does not
allow (as `libssl`). The x86-64 wheel for Linux is then installed in a
fresh virtual environment and imported. The program `kmipkit-probe` plays a
recorded run back, without a server, and must write its profile and report.
The library of crypto-agility is tried the same way as the core's, linked with
it: the program reads a policy. Its x86-64 wheel for Linux is installed with
`kmipkit` and reads one too; released without the core, with the `kmipkit` of
PyPI, as its crate is compiled against that of crates.io: if those lack what it
uses, the release stops before any tag.

The jars and the NuGet packages, from 1.1.0 on, and the npm packages are tried too, in the dry
run as well (job `try-packages`): the core's and crypto-agility's go into an
empty project, on a machine with no C library, on `linux-x86_64`,
`linux-aarch64`, `macos-arm64` and `windows-x86_64`, and a program prints the
version of the library and of its OpenSSL and reads a policy
([`tests/packages/try.sh`](../tests/packages/try.sh)); on Linux it runs a
second time with `KMIPKIT_OPENSSL=bundled`. The npm packages are tried with
Node.js 22.13.0, the oldest they support, as ES modules and from CommonJS. No release is made unless it
passes. Each jar, nupkg and tgz must stay under 100 MiB (about 35 MB for the
core's and 28 MB for crypto-agility's, measured locally from the Linux
build; NuGet takes up to 250 MB).

### OpenSSL in the prebuilt libraries

TLS is OpenSSL's ([decision 0008](decisions/0008-tls-with-openssl.md)), and
a prebuilt library has to take it from somewhere:

| | OpenSSL | Why | What it costs |
|---|---|---|---|
| Linux archives, of `c`, `c-agility`, `probe` and `cli` | The system's, `libssl.so.3`, linked dynamically | What every library of a Linux system does: the distribution's security updates apply at once, and its configuration is used, the FIPS provider among it ([what that covers](fips.md)). | The system must have OpenSSL 3 (all those in the table above do). |
| macOS and Windows archives, of `c`, `c-agility`, `probe` and `cli` | Built into the library or the program (feature `vendored-openssl`, the OpenSSL that `Cargo.lock` pins in `openssl-src`) | Neither system has an OpenSSL a library can link. A library that depends on Homebrew's or on an installer's would not load elsewhere. | A vulnerability of OpenSSL is fixed only by a new release of `kmipkit_c`, `kmipkit_agility_c`, `kmipkit-probe` and `kmipkit-cli` (a PATCH, built with the fixed `openssl-src`). No FIPS provider comes inside. |
| Terraform provider, from 1.3.0 on, every platform | Built in | A provider is one file, and Terraform's own image has no OpenSSL. | As above, for the provider. It does not find the system's authorities by itself: `ca` says which. |
| Image for Kubernetes, from 1.3.0 on | Built in | The image has one file and no system. | As above, for the image. |
| PKCS#11 module, the archives `-system-openssl` for Linux, from 1.5.0 on | The system's, `libssl.so.3`, linked dynamically | A system that has to use its FIPS provider ([decision 0074](decisions/0074-pkcs11-module-with-the-systems-openssl.md)). | OpenSSL 3 installed, and not for a program whose OpenSSL calls the module through `pkcs11-provider`. |
| PKCS#11 module, from 1.3.0 on, the archive of every platform | Built in | The OpenSSL of the program may be the one that calls the module, which then would call itself ([decision 0055](decisions/0055-pkcs11-module.md)). | As above, for the module. Without `ca` it does not find the system's authorities. |
| Python wheels, every platform | Built in | What Python's packaging expects of a wheel (the `manylinux` rules do not allow linking `libssl`), and what other wheels that use OpenSSL do. | The same as above, for the Python packages too. |
| Jars and NuGet packages, from 1.1.0 on, and npm packages, Linux | Both: `system`, the archive's library, linked to `libssl.so.3`, tried first; `bundled`, OpenSSL built in, when the first does not load | The system's where there is one, for its updates and FIPS; a program still runs where there is none. `KMIPKIT_OPENSSL=system` or `bundled` forces one ([configuration](configuration.md#the-library-inside-the-packages)). | Two libraries per Linux platform in the package. When the `bundled` one is used, as above. |
| Jars and NuGet packages, from 1.1.0 on, and npm packages, macOS and Windows | Built in (`bundled`), the archive's library | As the archives. | As above, for these packages too. |

A library built from source (`make install`, `cargo build`) links the
system's OpenSSL unless `FEATURES="async probe vendored-openssl"` is given, on
every system ([C building](c/building.md)). The OpenSSL a program runs with
is what `kmip_openssl_version()` says (from 1.1.0 on, in every language:
`kmipkit::openssl_version()`, `Kmip.openSslVersion()`, `Kmip.OpenSslVersion`,
`kmipkit.openssl_version()`, `kmipkit.OpenSSLVersion()`, `opensslVersion()`). When OpenSSL
publishes an advisory that affects TLS clients, the maintainer releases a
PATCH, with the fixed version, of every package of the table that has it built
in: the C libraries, the probe, the command line, the Python and npm packages,
the jars and the NuGet packages, core and crypto-agility, the Terraform
provider, the image for Kubernetes and the PKCS#11 module. Each package that carries
OpenSSL has its licence text, `LICENSE-OpenSSL.txt` (Apache-2.0, as
KMIPKit).

**Which OpenSSL is inside**: the newest of a line that OpenSSL supports
([decision 0087](decisions/0087-the-openssl-inside-has-support.md)). From 1.5.1 on it is 4.0.4; 1.5.0 has 3.6.3, whose line has
no support since November 2026. `cargo xtask openssl` asks OpenSSL's page whether it still is, and
[`openssl.yml`](../.github/workflows/openssl.yml) runs it every day. When it fails:

1. `cargo update -p openssl-src` in the root and in `crates/kmipkit-kubernetes`, and `cargo xtask openssl` again. If
   the newest version of the crate is behind too, `--precise` takes another whose OpenSSL has support and is the newest of its line.
2. The tests with it: the second job of that workflow, which the pull request runs.
3. The pages that name the version: `cargo xtask check` says where the supply chain page is wrong, and
   `git grep` finds the rest. What was measured with one version goes on saying which.
4. A PATCH of every package of the table that has OpenSSL built in.

If no version of the crate has one with support, the decision says when to build OpenSSL without it.

## Checking a download

Every file of a release is listed in the checksums of its package,
`SHA256SUMS-<package>-X.Y.Z` (`SHA256SUMS` in the releases up to 1.3.0), and has an
attestation, signed by GitHub, that says which workflow run of this
repository built it:

```sh
# The checksum (on macOS: shasum -a 256 -c --ignore-missing <the same file>)
sha256sum --check --ignore-missing SHA256SUMS-c-1.4.0

# Where it was built, with the GitHub CLI
gh attestation verify kmipkit_c-1.4.0-linux-x86_64.tar.gz \
  --repo garaguv/KMIPKit
```

`gh attestation verify` succeeds only for a file built by a workflow of
this repository, and prints the workflow and the commit the *workflow* was
taken from. For a release that started by itself, that is the last commit of
`main` then, which may be a later one than the release's: what the files
were built from is the commit of the package's tag (`java-v1.4.0`), which may be
a later one than that of the release's, `v1.4.0`, for a package added in an update. The SBOMs are among
those files ([what each covers](#what-an-sbom-covers)). The SBOM of a crate, a C library or a program lists
every crate compiled into the file, with its version and licence; that of
another package, what it needs ([above](#what-a-release-contains)).

What a registry serves is the same files, but for NuGet, which signs them, and
each registry has a check of its own:

| Registry | The same file as the release | Its own check |
|---|---|---|
| crates.io | The `.crate` is the one in `SHA256SUMS-rust-X.Y.Z`: the field `cksum` of the version in crates.io's [index](https://index.crates.io/km/ip/kmipkit) is its SHA-256. | cargo checks `cksum` on every download. |
| PyPI | The sdist and the wheels are the files of the release, uploaded as they are. | An attestation of each file (PEP 740), made by this workflow; pypi.org shows it on the file's page. |
| npm | The `.tgz` is the file of the release, uploaded as it is. | npm checks `dist.integrity` (SHA-512) on every download; from the second version of each package on, a provenance attestation made by this workflow, which `npm audit signatures` checks. |
| Maven Central | The jars and the pom, built again from the tagged commit, are checked to be the release's byte for byte before they are signed. | A GPG signature (`.asc`) of each file, by the project's key ([below](#a-signature-from-maven-central)). |
| NuGet | Not byte for byte: nuget.org adds its signature inside each `.nupkg`. To compare with the checksums or the attestation, take the package of the GitHub release. | The signature of the repository: `dotnet nuget verify`. |

### A signature from Maven Central

Every file of `io.github.kmipkit:kmipkit`, `kmipkit-agility` and
`kmipkit-spring-boot-starter` on Maven Central has a signature
next to it (`kmipkit-X.Y.Z.jar.asc`), made with the project's release key:

| | |
|---|---|
| Key | RSA 4096, user ID `KMIPKit releases` (no e-mail address) |
| Fingerprint | `29C3 5306 94DB 0505 89F3  54BC B1B0 80DF FD2C 1A70` |
| Valid | From 2026-12-09 to 2031-12-08 |
| The public key | [`docs/release-signing-key.asc`](release-signing-key.asc) in this repository |

It signs the files published to Maven Central and nothing else: not the
GitHub releases (whose files have GitHub's attestations), not commits.

```sh
gpg --import docs/release-signing-key.asc           # from a clone, or the file's raw URL
gpg --fingerprint 29C3530694DB050589F354BCB1B080DFFD2C1A70
gpg --verify kmipkit-1.6.1.jar.asc kmipkit-1.6.1.jar
```

`gpg --verify` says `Good signature from "KMIPKit releases"`, with the
fingerprint above, and warns that the key is not certified by anyone you
trust: it is not, and whether to trust it is yours to decide, by comparing
the fingerprint with this page (on GitHub, over HTTPS) and with the file.

The key was also sent to the key servers, but do not count on them: use
the file. keys.openpgp.org publishes a user ID only with a verified e-mail
address, and this key has none, so it serves the key without one, which
`gpg --recv-keys` skips (`contains no user ID - skipped`); keyserver.ubuntu.com
has it whole since 2026-12-10, a day after it was sent
([what was tried then](decisions/0025-publishing-to-registries.md#record-before-the-first-release)).

## Making a release

A release is one commit to `main`, and CI does the rest. When `main` holds
changes that must not go out yet, the same commit is made at the end of a
`release/` branch (to stabilise a release) or a branch
`hotfix/<package>-X.Y.Z` (to fix a published version, cut from its tag):
[branching](branching.md) has that flow. What such a branch releases
depends on its name:

| Branch | Releases |
|---|---|
| `main` | Every package whose version has no tag yet, above its last release. |
| `release/<package>-X.Y.Z` | That package only, once at X.Y.Z. |
| `release/<any other name>` (`release/kmip-3.1`) | As `main`: every package whose version is bumped on it, each with the section of its version in its changelog. |
| `hotfix/<package>-X.Y.Z` | That package only, once at X.Y.Z; it may be below the package's last release (a fix of an older line). |

1. In that commit, first `cargo xtask changelog gather`, which moves [the changes of
   `docs/changes`](#writing-down-a-change) under *Unreleased* of every package they name,
   released now or not. Then, for each package to release: its version bumped by
   SemVer (in [its file](#each-package-has-its-own-version); for Python, `pyproject.toml`
   and `__version__` together), and the lines under *Unreleased* in its
   changelog moved under `## [X.Y.Z] - YYYY-MM-DD`, with an empty
   *Unreleased* left on top. For the crates, `cargo update --workspace`,
   in the root, in `fuzz/` and in `crates/kmipkit-kubernetes/`, writes the new
   version in each `Cargo.lock`, without which `cargo xtask`, the fuzzers and
   the image for Kubernetes do not build; what depends on the
   package asks for that version
   ([where](#what-asks-for-the-version-of-another); `cargo xtask check` names them). For a C release, the ABI number if the
   interface broke, and the release of KMIPKit that is going to have it, which Go and CMake
   look for ([where](#what-asks-for-the-version-of-another)). A link to a file
   of a release from 1.4.0 on is `releases/download/vX.Y.Z/<file>`, and
   the link of a version in a changelog `releases/tag/vX.Y.Z`, of the release that has it. For the crate and the Python package, the tag in the
   links of the page their registry shows: `rust-vX.Y.Z` in
   `crates/kmipkit/README.md`; `python-vX.Y.Z` in
   `bindings/python/README.md` and in the `[project.urls]` of
   `pyproject.toml` (crates.io and PyPI do not resolve relative links, so
   those links are absolute and name the release's tag).
2. `cargo xtask check` and the usual checks
   ([CONTRIBUTING](../CONTRIBUTING.md#local-checks)); push.
3. When CI, Java, C#, C++, Python, Go, Node and Dependencies have all succeeded on that
   commit, the release workflow tags each package whose version has no tag
   yet and has been released before, builds its files and makes or updates
   [the release of GitHub](#one-release-for-every-package). On `main` and on a `release/` branch of several
   packages, a version must be above the package's last release; on a `release/<package>-X.Y.Z` or `hotfix/` branch it may be
   below it if it is above the last release of its own MAJOR.MINOR, which a
   `hotfix/` branch must have. A run by hand asks the same. The release is
   marked as the repository's latest, but when it is of an older line. A package whose version did not change, or is already
   tagged, is left alone; a run that finds its tags made does nothing.
4. Then it publishes each package released to its registry
   ([Registries](#registries)). The jobs of crates.io, PyPI, npm, NuGet and Maven
   Central wait until the maintainer approves them (the run's page,
   *Review deployments*).

**A package without the dated section of its version is not released**, by
itself or by hand: what is under *Unreleased* is still being written. A run
by hand for that package with `publish` is an error; with `package=all` it
is left out; a dry run builds it. If it has the section and a change of it is still in
`docs/changes`, no package is released: run `cargo xtask changelog gather` and
move that change to the section. A test of `xtask` runs the workflow's own
decision with each of these cases.

**The first release of a package** is not made by itself (a package that
has never been tagged is skipped, so that nothing is released by
accident). It is made by hand, from `main` (or a `release/` branch),
after step 2. That is how 0.1.0 of the first five packages was made; a package
added later is released the same way (the probe and crypto-agility need some
steps more: [below](#the-first-release-of-the-probe)):

```sh
# A dry run: builds everything and keeps the files as artifacts of the run.
gh workflow run release.yml -f package=all -f publish=false

# The release: the same, the tags and the GitHub release, then the registry.
gh workflow run release.yml --ref main -f package=c -f publish=true
```

A dry run also gathers the files of each package, and says in its summary what a release
would do: which one it makes or updates, each step in its order, and the whole text of the release, to
be read before the real one. The files and the text are in the artifact `files` of the run. (The dry run of
one package has in its plan also the C library that is built for it, if that version is not
released.) It can be started on any branch, and checks nothing about the other
workflows; a run with `publish` must be on `main`, a `release/` or a
`hotfix/` branch, and every required workflow must have succeeded on its
commit. Its summary says, for each
package, its version, its last release and what the run did. A dry run
publishes nothing to any registry; a run with `publish` publishes what it
releases, so the package's registry is set up first
([Registries](#registries)).

### When a run is cut

`cargo xtask release plan` compares what GitHub has with what the run has, and gives the steps that
are missing; the job `publish` carries them out, one run at a time. So a run
that failed is finished with *Re-run failed jobs*, which has the same files, and nothing is done twice:

| It stopped | What there is | *Re-run failed jobs* |
|---|---|---|
| While it uploaded the files of a new release | A draft, which only the maintainer sees, and no tag | Uploads the rest |
| While it made the tags | The same draft, whole, and some tags | Makes the other tags, and then the release is public |
| While it updated a release | The tag of the package, and maybe some of its files; the text does not name them | Uploads the rest and writes the text |
| Before it wrote the text | The files and the tags | Writes the text |
| In a registry | The release, whole | Publishes what the registry does not have |

The checksums of a package are uploaded after its other files: they say that all of them are there. The
text is written whole each time, from the files that the releases have, so no entry of *Updates* is lost.
A run that starts from nothing builds other files. A draft gets them, if no tag was made; in a
public release it stops with an error rather than replace a file, and says to start again the failed jobs of the
run that was cut. A draft that has some of its tags stops every other release until its own run is finished.

### The first release of the probe

`kmipkit-probe` 0.1.0 is written against a `kmipkit` newer than the 0.2.0 of
crates.io: packaged alone against that one, it does not compile, and the
job *Profile probe* of the workflow stops there, before any tag.
It was done so on 2026-12-11:

1. In the release commit, `kmipkit` takes its next version, with its section,
   and `crates/kmipkit-probe/Cargo.toml` asks for that version; the
   changelog of the probe gets `## [0.1.0] - YYYY-MM-DD`.
2. The workflow releases the Rust crate by itself once that commit's
   workflows pass, and its job publishes `kmipkit` after the approval.
3. The maintainer starts the first release of the probe by hand, on that
   commit: `gh workflow run release.yml --ref main -f package=probe -f publish=true`.
   It makes the tag `probe-v0.1.0` and the GitHub release. The job of
   crates.io publishes nothing: it says that crates.io has no such crate yet.
4. The maintainer publishes the crate once, from a clean clone at that tag,
   with a token of crates.io of the scope `publish-new` and the pattern
   `kmipkit-probe`, made for this and revoked after:

   ```sh
   git clone --branch probe-v0.1.0 https://github.com/garaguv/KMIPKit && cd KMIPKit
   cargo publish -p kmipkit-probe --locked --dry-run     # packs it and compiles it
   sha256sum target/package/kmipkit-probe-0.1.0.crate    # the one in the release's SHA256SUMS
   cargo login                                           # asks for the token
   cargo publish -p kmipkit-probe --locked
   cargo logout
   ```

   (With another version of cargo than the workflow's `RUST_TOOLCHAIN` the
   archive may differ with the same files in it.)
5. On crates.io, trusted publishing for `kmipkit-probe`, with the same
   values as for `kmipkit` ([below](#cratesio)).

From then on `kmipkit-probe` is released as the others are.

### The first release of crypto-agility

It was done so on 2026-12-17. The seven packages of crypto-agility use what no release of the core up to
0.4.0 has: they come after its 1.0.0. What each registry needs
was set up on 2026-12-17 ([what is set up](#what-is-set-up)); check that the
environment `nuget` has its variable `NUGET_USER`, without which its job
stops. Then, in this order:

1. The release commit on `main`: every package at 1.0.0 with its dated section,
   and what depends on a package asking for 1.0.0.
2. The workflow releases by itself the packages released before: `rust`, `c`,
   `java`, `python`, `go` and `probe`. Approve `pypi` and `maven-central`, and
   wait until PyPI has `kmipkit` 1.0.0.
3. `gh workflow run release.yml --ref main -f package=crates -f publish=true`:
   approve `crates-io`, and `kmipkit` and `kmipkit-probe` go to crates.io.
4. `gh workflow run release.yml --ref main -f package=all -f publish=true`: it
   releases what has no tag yet, `csharp`, `cpp` and the seven of
   crypto-agility. It stops before any tag if steps 2 and 3 are not done: the
   crate and the wheel are tried against crates.io and PyPI. Approve `pypi`,
   `maven-central`, `nuget` and `crates-io`. The last publishes
   `kmipkit-agility` if the token of step 5 is set already; if not, it says that
   crates.io has no such crate yet.
5. The first publish of that crate, with a token. On crates.io, *Account
   Settings > API Tokens > New Token*: a short expiry, only the scope
   `publish-new`, and the crate pattern `kmipkit-agility`. Paste it as the
   secret `CARGO_REGISTRY_TOKEN` of the environment `crates-io`, start
   `gh workflow run release.yml --ref main -f package=crates -f publish=true`
   and approve `crates-io`. Then delete the secret and revoke the token.
6. On crates.io, trusted publishing for `kmipkit-agility`, with the same values
   as for `kmipkit` ([below](#cratesio)).
7. The notes of the packages of step 2 say *not released yet* of those of
   step 4: take their rows from the notes of one of these (`gh release edit`).

From then on they are released as the others are.

### The first release of the command line

`kmipkit-cli` 1.1.0 needs the `kmipkit` and `kmipkit-agility` of its commit.
Released alone, its crate is compiled against those of crates.io, so they
come first, or in the same run:

1. The release commit: `crates/kmipkit-cli/CHANGELOG.md` gets
   `## [1.1.0] - YYYY-MM-DD`, and its `Cargo.toml` asks for the versions of
   `kmipkit` and `kmipkit-agility` of that commit (`cargo xtask check` holds
   it).
2. Once `rust` and `rust-agility` at those versions are released and on
   crates.io, the maintainer starts the first release by hand:
   `gh workflow run release.yml --ref main -f package=cli -f publish=true`.
   It builds the five programs, tries them, makes the tag `cli-v1.1.0` and
   the GitHub release.
3. The first publish to crates.io, with a token, as that of
   `kmipkit-agility` ([above](#the-first-release-of-crypto-agility), step 5):
   a token of the scope `publish-new` and the pattern `kmipkit-cli` as the
   secret `CARGO_REGISTRY_TOKEN` of the environment `crates-io`, then
   `gh workflow run release.yml --ref main -f package=crates -f publish=true`;
   approve `crates-io`, then delete the secret and revoke the token.
4. On crates.io, trusted publishing for `kmipkit-cli`, with the same values
   as for `kmipkit` ([below](#cratesio)).

From then on `cli` is released as the others are.

### The first release of the plugins of the editors

`vscode` and `jetbrains` need no other package: they are released alone
(`gh workflow run release.yml --ref main -f package=vscode -f publish=true`,
and `jetbrains`), each with its changelog's `## [1.1.0] - YYYY-MM-DD`.
The GitHub release is enough to install them ([editors](editors.md)); to
have the job `marketplaces` publish them too, the maintainer creates once:

1. **The environment `marketplaces`** (*Settings > Environments*), with the
   protection of the others ([environments](#environments-and-secrets)).
   Without it the first release makes it, with no protection and no
   secret, and the job only says how to install from the files.
2. **VS Code Marketplace.** A publisher with the id `kmipkit` at
   <https://marketplace.visualstudio.com/manage> (signed in with a Microsoft
   account), and a personal access token of Azure DevOps
   (<https://dev.azure.com>, *User settings > Personal access tokens*,
   organisation *All accessible organizations*, scope *Marketplace >
   Manage*), as the secret `VSCE_PAT`. It expires: a year at most.
3. **Open VSX.** An account at <https://open-vsx.org> (through GitHub),
   its publisher agreement signed, an access token (*Settings > Access
   Tokens*) as the secret `OVSX_PAT`, and once, with it, the namespace:
   `npx ovsx create-namespace kmipkit -p <token>` (from `ides/vscode`,
   after `npm ci`). To have it shown as verified, claim the namespace
   (an issue on `EclipseFdn/open-vsx.org`).
4. **JetBrains Marketplace.** An account at <https://plugins.jetbrains.com>,
   a vendor profile `KMIPKit`, and **the first upload by hand**: *Upload
   plugin*, the `kmipkit-jetbrains-1.1.0.zip` of the GitHub release
   (JetBrains reviews a new plugin before it is listed). Then a permanent
   token (*My Tokens*) as the secret `JETBRAINS_MARKETPLACE_TOKEN`: later
   versions are uploaded by the job (plugin `io.github.kmipkit`).

Once a plugin is there, give its page as the `registry` of the package in
`crates/xtask/src/release.rs`: the releases link it from then on.

### The first release of the integrations with frameworks

The Spring Boot starter and `KmipKit.AspNetCore` 1.1.0 need the core of
their language that has the envelope, 1.1.0 of `java` and of `csharp`:

1. The release commit of `java` 1.1.0 moves the version the starter's
   `pom.xml` asks for (`cargo xtask check` holds it, and the one of
   `kmipkit-agility` with `java-agility`); `KmipKit.AspNetCore` takes that of
   `KmipKit` by itself. Each changelog gets `## [1.1.0] - YYYY-MM-DD`.
2. They are released in the same run as their core, or after it:
   `gh workflow run release.yml --ref main -f package=java-spring-boot -f publish=true`
   (and `csharp-aspnetcore`). The jobs `maven-central` and `nuget` publish
   them as the others, after their core: nothing new on Maven Central (the
   namespace `io.github.kmipkit` has it); on nuget.org the trusted
   publishing policy must cover the new package `KmipKit.AspNetCore` (its
   owner is the one of `KmipKit`).

### The first release of the Node.js packages

`node` and `node-agility` went out so with 1.3.0, on 2026-12-24. Steps 6 and 7
were done on 2026-12-27, and 1.4.0 was the first version that the workflow published. (npm also lists a version `0.0.0-stage` of each, a
placeholder it made itself at the first publish.)

1. **An account on [npmjs.com](https://www.npmjs.com)** with two-factor
   authentication and a verified e-mail address. The names `kmipkit` and
   `kmipkit-agility` were free on 2026-12-23. npm does not reserve a name:
   whoever publishes first has it.
2. **The environment `npm`** in GitHub (*Settings > Environments*), with the
   protection of the others ([environments](#environments-and-secrets)) and
   no secret. Without it a release makes it, without any protection.
   In *Settings > Rules*: the tags `node-v*` and `node-agility-v*` in the
   ruleset of the tags, and `Node passed` among the checks of the `release/`
   and `hotfix/` branches ([branching](branching.md#what-github-enforces)).
3. The release commit: each changelog gets `## [1.3.0] - YYYY-MM-DD`, and
   `kmipkit-agility` asks for that version of `kmipkit` (`cargo xtask check`
   holds it).
4. `gh workflow run release.yml --ref main -f package=node -f publish=true`,
   then the same with `package=node-agility` (or both with `all`). It tries
   the packages, makes the tags and the GitHub releases, and the job `npm`,
   once approved, says that npm has no such package yet.
5. **The first publish, by hand**, from the maintainer's machine, with the
   files of the GitHub releases, once [checked](#checking-a-download); the
   core's first:

   ```sh
   gh release download node-v1.3.0 --pattern 'kmipkit-1.3.0.tgz'
   gh release download node-agility-v1.3.0 --pattern 'kmipkit-agility-1.3.0.tgz'
   npm login
   npm publish ./kmipkit-1.3.0.tgz --access public --ignore-scripts
   npm publish ./kmipkit-agility-1.3.0.tgz --access public --ignore-scripts
   npm logout
   ```

   npm asks for the second factor. This version has no provenance on npm;
   that of its GitHub release is there.
6. **The trusted publisher of each package**, on npmjs.com, *the package >
   Settings > Trusted publishing*, *GitHub Actions*: *Organization or user*
   `garaguv`, *Repository* `KMIPKit`, *Workflow filename* `release.yml`,
   *Environment name* `npm`; and allowed to publish. npm drops one that
   publishes nothing in its first days (2, on 2026-12-23): set it up just
   before the next release.
7. In the same settings, *Publishing access*: *Require two-factor
   authentication and disallow tokens*.

From then on they are released as the others are. npm takes a run that started because
another workflow ended (`workflow_run`), as one from `main` does; crates.io refuses it.
A new version can take a few minutes to be seen.

### The first release of the Terraform provider

`terraform` needs no other package: it is built with the Go package and the C
library of its commit, and is released alone, or with the rest, once its
changelog has `## [1.3.0] - YYYY-MM-DD`:
`gh workflow run release.yml --ref main -f package=terraform -f publish=true`.
1.3.0 was released so on 2026-12-24, before the steps below, of which only the
environment is made. The GitHub release is enough to use it from a directory
([install](terraform.md#install)). For `terraform init` to find it, the
maintainer does this once, before that release or after it:

1. **The repository.** The Terraform Registry reads a public repository named
   `terraform-provider-kmip`, and its owner is the first part of the
   provider's name: create `terraform-provider-kmip`, empty and public, in the
   GitHub organisation `KMIPKit`. It is only for the registries: the job writes
   its branch `main` and its releases `vX.Y.Z`. Turn its issues off, or say in
   its description that they go here.
2. **A signing key** for this and nothing else. The registry takes RSA and DSA
   keys, not the default of GnuPG (elliptic curves):
   `gpg --quick-generate-key "KMIPKit Terraform provider" rsa4096 sign 5y`.
   Keep a copy of the private one outside GitHub: with a lost key, the next
   versions need another in the registry.
3. **A token**: a fine-grained personal access token of GitHub, for that
   repository only, with *Contents: Read and write* (the organisation must
   allow such tokens). It expires: a year at most.
4. **The environment `terraform-registry`** of this repository, protected as the
   others ([environments](#environments-and-secrets); made on 2026-12-24), with the secrets
   `TERRAFORM_REPOSITORY_TOKEN`, `TERRAFORM_GPG_PRIVATE_KEY`
   (`gpg --armor --export-secret-keys "KMIPKit Terraform provider"`) and
   `TERRAFORM_GPG_PASSPHRASE`.
5. **The release**, as above. If it was made before the secrets were there, the
   job `terraform-registry` ended well and published nothing: open it in that run
   and choose *Re-run job*.
6. **The Terraform Registry**, <https://registry.terraform.io>, signed in with
   the GitHub account that owns the organisation: *User Settings > Signing
   Keys*, the public key (`gpg --armor --export "KMIPKit Terraform provider"`)
   for the namespace `kmipkit`; then *Publish > Provider*, the organisation and
   the repository. It adds a webhook, and reads later releases by itself.
   Give its page as the `registry` of `terraform` in
   `crates/xtask/src/release.rs`: the releases link it from then on.
7. **The OpenTofu registry**, which does not copy the other: two issues in
   <https://github.com/opentofu/registry/issues/new/choose>, *Submit new
   Provider* (`KMIPKit/terraform-provider-kmip`) and *Submit new Provider
   Signing Key*.

A version published in a registry cannot be replaced: a wrong one is followed by
a PATCH.

### The first release of the image for Kubernetes

`kubernetes` needs no other package, and is released alone, or with the rest,
once its changelog has `## [1.3.0] - YYYY-MM-DD`:
`gh workflow run release.yml --ref main -f package=kubernetes -f publish=true`.
Its manifests name the image in `ghcr.io`, so the release is of use when the image
is there. The maintainer does this once; it was done on 2026-12-24, with 1.3.0:

1. **The environment `ghcr`** of this repository, before the release, protected as
   the others ([environments](#environments-and-secrets)). It has no secret: the
   job uses its own token, which may write packages.
2. **The release**, as above, and the approval of the job `ghcr`. It copies the
   image of the GitHub release to `ghcr.io/garaguv/kmipkit-kubernetes:X.Y.Z` and
   attests it.
3. **Make the package public**, after that: a new one is private. In
   <https://github.com/users/garaguv/packages/container/kmipkit-kubernetes/settings>,
   *Change visibility > Public*, which cannot be undone. In the same page, check
   that *Manage Actions access* has this repository with the role *Write*.
4. **Check it** without being signed in:
   `docker pull ghcr.io/garaguv/kmipkit-kubernetes:X.Y.Z`.

A tag that is there is never written again: the job compares it with the release
and fails if it is another.

### The first release of the PKCS#11 module

`pkcs11` needs no other package, no registry and nothing set up. Once its changelog
has `## [1.3.0] - YYYY-MM-DD`, it is released alone or with the rest:
`gh workflow run release.yml --ref main -f package=pkcs11 -f publish=true`.

## Registries

When a package is released, the release workflow publishes it to its
registry, with the files the same run built and attached to the GitHub
release. Each registry needed a setup made once by the maintainer,
described below ([what is set up](#what-is-set-up)). The reasons are in [decision 0025](decisions/0025-publishing-to-registries.md).

| Package | Registry | Name there | Job | Environment | Authentication |
|---|---|---|---|---|---|
| `rust` | crates.io | [`kmipkit`](https://crates.io/crates/kmipkit) | `crates-io` | `crates-io` | crates.io's trusted publishing: no secret ([crates.io](#cratesio)) |
| `python` | PyPI | [`kmipkit`](https://pypi.org/project/kmipkit/) | `pypi` | `pypi` | PyPI's trusted publishing: no secret ([PyPI](#pypi)) |
| `node` | npm | `kmipkit` | `npm` | `npm` | npm's trusted publishing: no secret; the first publish was by hand ([how](#the-first-release-of-the-nodejs-packages)) |
| `java` | Maven Central | `io.github.kmipkit:kmipkit` | `maven-central` | `maven-central` | A Central Portal user token and the project's GPG key, as secrets ([Maven Central](#maven-central)) |
| `csharp` | NuGet | [`KmipKit`](https://www.nuget.org/packages/KmipKit) | `nuget` | `nuget` | NuGet's trusted publishing: no secret ([NuGet](#nuget)) |
| `probe` | crates.io | [`kmipkit-probe`](https://crates.io/crates/kmipkit-probe) | `crates-io` | `crates-io` | As `rust`; the first publish was by hand ([how](#the-first-release-of-the-probe)) |
| `rust-agility` | crates.io | `kmipkit-agility` | `crates-io` | `crates-io` | As `rust`; the first publish is with a token ([how](#the-first-release-of-crypto-agility)) |
| `cli` | crates.io | `kmipkit-cli` | `crates-io` | `crates-io` | As `rust`; the first publish is with a token ([how](#the-first-release-of-the-command-line)) |
| `python-agility` | PyPI | `kmipkit-agility` | `pypi` | `pypi` | As `python` |
| `node-agility` | npm | `kmipkit-agility` | `npm` | `npm` | As `node` |
| `java-agility` | Maven Central | `io.github.kmipkit:kmipkit-agility` | `maven-central` | `maven-central` | As `java` |
| `csharp-agility` | NuGet | `KmipKit.Agility` | `nuget` | `nuget` | As `csharp` |
| `java-spring-boot` | Maven Central | `io.github.kmipkit:kmipkit-spring-boot-starter` | `maven-central` | `maven-central` | As `java` |
| `csharp-aspnetcore` | NuGet | `KmipKit.AspNetCore` | `nuget` | `nuget` | As `csharp`; the trusted publishing policy must allow the new package name |
| `vscode` | VS Code Marketplace, Open VSX | `kmipkit.kmipkit` | `marketplaces` | `marketplaces` | Tokens as secrets, `VSCE_PAT` and `OVSX_PAT`; without them, nothing is published ([how](#the-first-release-of-the-plugins-of-the-editors)) |
| `jetbrains` | JetBrains Marketplace | `io.github.kmipkit` | `marketplaces` | `marketplaces` | A token as a secret, `JETBRAINS_MARKETPLACE_TOKEN`; the first upload by hand ([how](#the-first-release-of-the-plugins-of-the-editors)) |
| `terraform` | Terraform Registry, OpenTofu registry | `kmipkit/kmip` | `terraform-registry` | `terraform-registry` | A signing key and a token of the repository the registries read, as secrets; without them, nothing is published ([how](#the-first-release-of-the-terraform-provider)) |
| `kubernetes` | GitHub container registry | `ghcr.io/garaguv/kmipkit-kubernetes` | `ghcr` | `ghcr` | The token of the job; the package is made public by hand once ([how](#the-first-release-of-the-image-for-kubernetes)) |
| `pkcs11` | none | | | | The GitHub release is the publication |
| `go`, `go-agility` | none: proxy.golang.org reads the tag | `github.com/garaguv/KMIPKit/bindings/go`, `.../bindings/go/otel`, `.../bindings/go-agility` | `go-proxy` | none | None ([Go](#go)) |
| `cpp`, `cpp-agility` | none | | | | The GitHub release is the publication |
| `c`, `c-agility` | none | | | | The GitHub release is the publication ([C](#c)) |

Each language's install page says how to install from the registry, and
from the repository for a commit that is not released. The files of a
GitHub release can be used directly as well: a wheel with `pip install
<url of the wheel>`, the jar on a class path, a C archive unpacked
anywhere (cargo takes no `.crate` file from a URL).

### How the registry jobs run

```mermaid
flowchart LR
  build["build: rust, c, java, csharp, cpp, python, node, each with its -agility, probe, cli, java-spring-boot, csharp-aspnetcore, vscode, jetbrains, terraform, kubernetes and pkcs11"] --> files["files: checksums, SBOMs and the plan"] --> publish["publish: tags, the GitHub release"]
  publish -->|rust, probe, rust-agility or cli released| crates["crates-io"]
  publish -->|python released| pypi["pypi"]
  publish -->|node released| npm["npm"]
  publish -->|java released| maven["maven-central"]
  publish -->|csharp released| nuget["nuget"]
  publish -->|go released| proxy["go-proxy"]
  publish -->|vscode or jetbrains released| marketplaces["marketplaces"]
  publish -->|terraform released| terraform["terraform-registry"]
  publish -->|kubernetes released| ghcr["ghcr"]
```

(The jobs of PyPI, npm, Maven Central, NuGet and Go run for the package named or
for its `-agility`, the core's first when both are released; those of Maven
Central and NuGet, also for `java-spring-boot` and `csharp-aspnetcore`.)

- **After the GitHub release, and only then.** The job `publish` says
  which packages a release has (output `released`), and which release (`where`); a registry job
  runs for its package only if it is there. A dry run (`publish=false`)
  makes no release, so no registry job runs.
- **With an approval.** Each job runs in a GitHub environment of its name,
  which waits for the maintainer to approve it (the run's page, *Review
  deployments*) and accepts only `main`, `release/*` and `hotfix/*`. Two do not
  wait: `marketplaces`, whose environment [has no protection
  yet](#what-is-set-up) and no secret, and `go-proxy`, which uploads nothing and
  has no environment.
- **Apart.** No registry job needs another: one that fails, or is not
  approved, stops none of the rest, and the run is marked failed.
- **From the release's commit.** When two commits with the same new version
  reach `main` close together, two runs may build it. The first one makes the
  release; the other warns, and no registry gets its files.
- **Once.** Each job first asks its registry for the version, and does
  nothing if it is there (PyPI skips the files it has). Starting a run
  again cannot publish twice.
- **Started again** with *Re-run failed jobs* on the same run: the run
  keeps its files (GitHub keeps the artifacts of a run 90 days, unless the
  repository is set to fewer), and a secret set or a publisher registered
  since is used. A new run does not do it: it finds the tags and skips the
  package.
- **Its summary** says what it published where, with the SHA-256 of each
  file.

### What the registries serve is tried

When a run of the release workflow that published something ends,
[`interop-published.yml`](../.github/workflows/interop-published.yml) takes the eight
[verification programs](../verifications/README.md#the-eight-with-the-published-packages) of the
tags, installs the packages from their registries, and runs them against Eviden KMS (formerly
Cosmian KMS). It waits up to two hours for a registry that does not show the version yet. The
crates are published by the second run ([crates.io](#cratesio)), and the end of that one starts it
again. For an older line, by hand:

```sh
gh workflow run interop-published.yml -f version=1.4.3
```

It publishes nothing, and a failure takes nothing back: the fix is a new version
([decision 0083](decisions/0083-the-verification-with-the-published-packages.md)).

### Environments and secrets

Every secret is set by the maintainer in GitHub's interface, *Settings >
Environments > (the environment) > Environment secrets > Add environment
secret*, and nowhere else: never in a file of the repository, a commit, an
issue, a log or a chat. A secret of an environment is given only to a job
of that environment, after its approval.

| Environment | Secrets |
|---|---|
| `crates-io` | None, but for the first publish of a crate: `CARGO_REGISTRY_TOKEN`, deleted after it ([crates.io](#cratesio)) |
| `pypi` | None ([PyPI](#pypi)) |
| `npm` | None ([npm](#npm)) |
| `maven-central` | `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD`, `MAVEN_GPG_PRIVATE_KEY`, `MAVEN_GPG_PASSPHRASE` ([Maven Central](#maven-central)) |
| `nuget` | None; one variable, `NUGET_USER` ([NuGet](#nuget)) |
| `marketplaces` | `VSCE_PAT`, `OVSX_PAT`, `JETBRAINS_MARKETPLACE_TOKEN`, each optional ([the plugins](#the-first-release-of-the-plugins-of-the-editors)) |
| `terraform-registry` | `TERRAFORM_REPOSITORY_TOKEN`, `TERRAFORM_GPG_PRIVATE_KEY`, `TERRAFORM_GPG_PASSPHRASE`; without the first two, nothing is published ([the provider](#the-first-release-of-the-terraform-provider)) |
| `ghcr` | None ([the image](#the-first-release-of-the-image-for-kubernetes)) |

Each must have the same protection (`marketplaces` [has none
yet](#what-is-set-up)): *Settings > Environments > (the
environment)*, *Required reviewers*: the maintainer; *Deployment branches
and tags*: *Selected branches and tags*, `main`, `release/*` and
`hotfix/*` (the branches releases are made from: [branching](branching.md)).
A release that starts by itself runs on `main` whatever branch its commit
is on (a `workflow_run` runs on the default branch); one started by hand
runs on the branch it is started on. *Prevent self-review*
stays off: with one maintainer, the one who starts a release is the one
who approves it. Each must exist before the first release that needs it:
a workflow that names an environment that does not exist makes it, without
any protection.

### What is set up

As last checked, on 2026-12-24, after the release of 1.3.0; npm, on 2026-12-27, after that of 1.4.0:

| Registry | Done | Still to do |
|---|---|---|
| crates.io | The environment `crates-io` (approval; `main`, `release/*`, `hotfix/*`); the trusted publisher of each of the four crates (`garaguv/KMIPKit`, `release.yml`, environment `crates-io`); `kmipkit` 0.1.0 to 0.4.0 published (0.1.0 to 0.3.0 with a token, deleted and revoked on 2026-12-11; 0.4.0 by trusted publishing); `kmipkit-probe` 0.1.0 (by hand) and 0.2.0 (trusted publishing). The first two trusted publishers were made again with the owner `garaguv` on 2026-12-17; that day the three went out at 1.0.0, `kmipkit-agility` with a token, deleted from GitHub after. `kmipkit-cli`: 1.1.0 published with a token ([how](#the-first-release-of-the-command-line)), the later ones by trusted publishing. crates.io has `kmipkit` and `kmipkit-cli` 1.3.0, `kmipkit-agility` 1.2.0 and `kmipkit-probe` 1.1.0. | Delete the secret `CARGO_REGISTRY_TOKEN` of the environment, which is still there since the first publish of `kmipkit-cli` (2026-12-18), and revoke its token. |
| PyPI | The trusted publisher of `kmipkit` and that of `kmipkit-agility`, a pending one until its first upload (`garaguv/KMIPKit`, `release.yml`, environment `pypi`; both of 2026-12-17); the environment `pypi` (approval; `main`, `release/*`, `hotfix/*`); `kmipkit` 0.1.0 to 1.3.0 and `kmipkit-agility` 1.0.0 to 1.3.0 published (each a sdist and five wheels). | Nothing. |
| npm | The account, and the environment `npm` (approval; `main`, `release/*`, `hotfix/*`), both of 2026-12-23; `kmipkit` and `kmipkit-agility` 1.3.0 published by hand on 2026-12-24; the trusted publisher of each and, as their publishing access, two-factor authentication with no tokens, both of 2026-12-27; 1.4.0 published by the workflow, with its provenance. | |
| Maven Central | The environment `maven-central` and its four secrets; the [release key](#a-signature-from-maven-central), found on keyserver.ubuntu.com on 2026-12-10; the namespace `io.github.kmipkit`, *Verified* through the GitHub organisation `KMIPKit`; `io.github.kmipkit:kmipkit` 0.1.0 to 1.3.0, `kmipkit-agility` 1.0.0 to 1.3.0 and `kmipkit-spring-boot-starter` 1.1.0 to 1.3.0 uploaded and validated, published by Central. | Nothing. |
| NuGet | The environment `nuget` (approval; `main`, `release/*`, `hotfix/*`), with no secret; the account on nuget.org and its trusted publishing policy (`garaguv/KMIPKit`, `release.yml`, environment `nuget`; of 2026-12-17); the variable `NUGET_USER`; `KmipKit` and `KmipKit.Agility` 1.0.0 to 1.3.0 and `KmipKit.AspNetCore` 1.1.0 to 1.3.0 pushed. | Nothing. |
| Go | Nothing is needed; proxy.golang.org serves 1.0.0 to 1.3.0 of the core's module, 1.0.0 to 1.2.0 of crypto-agility's and 1.2.0 and 1.3.0 of that of OpenTelemetry. | |
| The editors' marketplaces | The environment `marketplaces`, made by the release of 1.1.0 (2026-12-18): with no protection and no secret. | Everything, if they are wanted, the protection of the environment first: [the plugins](#the-first-release-of-the-plugins-of-the-editors). |
| The registries of Terraform and OpenTofu | The environment `terraform-registry` (approval; `main`, `release/*`, `hotfix/*`), of 2026-12-24, with no secret yet. | The rest: [the provider](#the-first-release-of-the-terraform-provider). |
| GitHub's registry of containers | The environment `ghcr` (approval; `main`, `release/*`, `hotfix/*`), of 2026-12-24, with no secret; the image `kmipkit-kubernetes` 1.3.0, which anyone can pull. | Nothing. |

The release tags of the packages are protected: none can be moved or
deleted ([what GitHub enforces](branching.md#what-github-enforces)).

### crates.io

One job publishes the four crates, `kmipkit` first, then `kmipkit-probe`
and `kmipkit-agility`, which need it, and `kmipkit-cli`, which needs the
three: those that the run released. A crate that
crates.io does not have at all is published only with a token in the
environment (below); without one, the job says so and goes on.

For each, the job checks out the commit of its tag and runs `cargo package
--locked`. cargo cannot upload a `.crate` made somewhere else, so the job
checks that the one it makes is the one attached to the GitHub release: the same file byte for byte (cargo's archives are
reproducible), or at least the same files inside, else it stops before
publishing. Then `cargo publish --locked`, one crate after the other, and it
downloads what crates.io serves and puts both SHA-256 in its summary. docs.rs builds the documentation of
every crate published on crates.io, with the settings of
`[package.metadata.docs.rs]` in `crates/kmipkit/Cargo.toml`.

**A release from `main` publishes the crates in a second run, started by
hand.** crates.io's trusted publishing refuses a run that another workflow
started (`workflow_run`), as a release from `main` is: there the job
publishes nothing and its summary says to start

```sh
gh workflow run release.yml --ref main -f package=crates -f publish=true
```

That run takes `kmipkit`, `kmipkit-probe`, `kmipkit-agility` and `kmipkit-cli` as they are tagged, each from
the commit of its tag, whatever `main` has since. It builds nothing else, makes
no tag or GitHub release (a crate that no release has is an error), and publishes
what crates.io has not got, after the same approval.
(Found with 0.4.0, the first release with trusted publishing.)

**How it authenticates**: with crates.io's trusted publishing for a crate that
exists, and with the secret `CARGO_REGISTRY_TOKEN` of the environment for one
that crates.io does not have yet, because it configures trusted publishing only
for a crate that exists. The summary says which, for each crate.

Before the first release of `kmipkit` (done: [what is set up](#what-is-set-up)):

1. On [crates.io](https://crates.io), sign in with the maintainer's GitHub
   account and verify the e-mail address (*Account Settings*): crates.io
   publishes nothing for an account without one.
2. *Account Settings > API Tokens > New Token*: a name (`KMIPKit first
   release`), a short expiry, the scopes `publish-new` and
   `publish-update`, and the crate pattern `kmipkit`.
3. Paste it as the secret `CARGO_REGISTRY_TOKEN` of the environment
   `crates-io`.

After the first release, the move to trusted publishing (done for
`kmipkit` and `kmipkit-probe` on 2026-12-11):

1. On crates.io, each crate, *Settings > Trusted Publishing >
   Add*, *GitHub*: *Repository owner* `garaguv`, *Repository name*
   `KMIPKit`, *Workflow filename* `release.yml`, *Environment*
   `crates-io`.
2. In GitHub, delete the secret `CARGO_REGISTRY_TOKEN` of the environment
   `crates-io`.
3. On crates.io, *Account Settings > API Tokens*: revoke the token.

From then on the job gets a token from crates.io that lasts 30 minutes,
for this repository, this workflow and this environment only
([`rust-lang/crates-io-auth-action`](https://github.com/rust-lang/crates-io-auth-action),
which revokes it when the job ends), and no secret is kept.

### PyPI

The job uploads the sdist and the five wheels the `python` job made of each
package released, `kmipkit` and `kmipkit-agility` (it checks there are those
six files of each and no other), with
[`pypa/gh-action-pypi-publish`](https://github.com/pypa/gh-action-pypi-publish),
by PyPI's trusted publishing, and with an attestation of each file
(PEP 740). The summary lists the files PyPI has for the version, with their
SHA-256.

Before the first release (done for both packages: [what is set up](#what-is-set-up)):

1. On [pypi.org](https://pypi.org), the maintainer's account (PyPI asks for
   two-factor authentication), *Your account > Publishing*: add a pending
   publisher, *GitHub*: *PyPI Project Name* `kmipkit`, *Owner*
   `garaguv`, *Repository name* `KMIPKit`, *Workflow name*
   `release.yml`, *Environment name* `pypi`.
   For `kmipkit-agility`, the same with that *PyPI Project Name*.
2. Make the environment `pypi` in GitHub ([above](#environments-and-secrets)).
   Both packages use it.

A pending publisher does not reserve the name: if someone else registers
`kmipkit` on PyPI first, it is void. The
first upload makes the project and turns the pending publisher into its
publisher. No password or token exists at any point.

### npm

The job publishes the file the `node` job made of each package released,
`kmipkit` and then `kmipkit-agility`, with `npm publish` and npm's trusted
publishing: GitHub says to npm which repository, workflow and environment
the job is of, and npm gives it a token for that publish. npm writes the
provenance of the version by itself, and its page shows the commit and the
run. No password or token is kept anywhere.

A version npm has already is left alone, and a package it does not have at
all is not published: the job says so
([the first release](#the-first-release-of-the-nodejs-packages)). A version
below the highest one, of an older line, goes with the tag `release-X.Y`, so
that `npm install kmipkit` still gives the highest. The packages have no
install script, and the job runs none.

### Maven Central

Coordinates: **`io.github.kmipkit:kmipkit:X.Y.Z`**. The jar is the same jar
as the release's: up to 1.0.0 with no native library, which came from a C
release; from 1.1.0 on with it inside ([Java install](java/install.md)). What follows is the same for
**`io.github.kmipkit:kmipkit-agility:X.Y.Z`**, from `bindings/java-agility`, and
for **`io.github.kmipkit:kmipkit-spring-boot-starter:X.Y.Z`**, from
`bindings/java-spring-boot`, which has no C library: the same job publishes them
after the core's.

The job checks out the tagged commit and builds the jars again (`mvn
package`: they are reproducible, from `project.build.outputTimestamp`),
with the same C libraries in them (the job `java` keeps them, as the
artifact `java-native`), checks they are the release's byte for byte, then runs `mvn -P release
deploy`. The profile `release` of `bindings/java/pom.xml`:

- signs the pom and the three jars with
  [maven-gpg-plugin](https://maven.apache.org/plugins/maven-gpg-plugin/)
  and its Bouncy Castle signer (the key from the variable `MAVEN_GPG_KEY`,
  its passphrase from `MAVEN_GPG_PASSPHRASE`: no `gpg` program, keyring or
  agent);
- with the Central Portal's
  [central-publishing-maven-plugin](https://central.sonatype.org/publish/publish-portal-maven/),
  adds the MD5, SHA-1, SHA-256 and SHA-512 of each file, uploads the
  bundle with the user token of the server `central`, and waits until
  Central has validated it. Central then publishes it by itself
  (`autoPublish`); it is on Maven Central within about half an hour.

The pom has what Central requires: name, description, URL, licence,
developer, SCM, and the sources and Javadoc jars. The pom published, in the
release and on Central, is the one `flatten-maven-plugin` writes to
`bindings/java/target/kmipkit-X.Y.Z.pom`: only those elements and the
dependencies, without this repository's build settings (paths to the
native library, test settings, plugins).

Before the first release ([what is set up](#what-is-set-up)):

1. **The namespace.** `io.github.kmipkit` belongs to whoever controls the
   GitHub organisation [`KMIPKit`](https://github.com/KMIPKit) (GitHub's
   names ignore case; Maven's are written in lower case). The organisation
   only proves the name; the repository stays where it is. On the
   [Central Portal](https://central.sonatype.com), signed in as the
   maintainer: *Namespaces > Add Namespace*, `io.github.kmipkit`;
   *Verify Namespace*; make a public, empty repository in the organisation
   named with the verification key Central shows; once Central says
   *Verified*, delete that repository. Central's
   [documentation](https://central.sonatype.org/register/namespace/)
   describes this for personal accounts and says an organisation's
   `io.github` namespace is not given automatically; if the verification
   is refused, Central's support does it by hand.
2. **The user token.** On the Central Portal, *View Account > Generate
   User Token*. Its two parts are the secrets `MAVEN_CENTRAL_USERNAME` and
   `MAVEN_CENTRAL_PASSWORD` of the environment `maven-central`. (Not the
   password of the account.)
3. **The GPG key**: the [release key](#a-signature-from-maven-central),
   RSA 4096, made for this project alone, valid until 2031-12-08. Its
   private half, armoured and protected by its passphrase, is the secret
   `MAVEN_GPG_PRIVATE_KEY`, and the passphrase `MAVEN_GPG_PASSPHRASE`;
   neither is anywhere in the repository. Its public half is
   [`docs/release-signing-key.asc`](release-signing-key.asc), and is sent
   to the key servers, against which Central checks the signatures.
   keyserver.ubuntu.com is the one that serves it whole: keys.openpgp.org
   leaves out a user ID that has no verified e-mail address.
4. The environment `maven-central` with its four secrets
   ([above](#environments-and-secrets)).

A new key, when this one expires or is lost, is made the same way, and
this page, the file and the two secrets change in one commit:

```sh
gpg --quick-gen-key "KMIPKit releases" rsa4096 sign 5y      # asks for a passphrase
gpg --armor --export <fingerprint> > docs/release-signing-key.asc
gpg --keyserver hkps://keyserver.ubuntu.com --send-keys <fingerprint>
gpg --keyserver hkps://keys.openpgp.org --send-keys <fingerprint>
gpg --armor --export-secret-keys <fingerprint>              # paste it as MAVEN_GPG_PRIVATE_KEY
```

Keep the revocation certificate gpg writes (`~/.gnupg/openpgp-revocs.d/`)
offline: it is what says the key must no longer be trusted if the private
half leaks.

To see the bundle Central would receive, without sending it, sign with a
throwaway key:

```sh
export GNUPGHOME="$(mktemp -d)"
gpg --batch --pinentry-mode loopback --passphrase test --quick-gen-key "Test only" ed25519 sign 1d
gpg --batch --pinentry-mode loopback --passphrase test --armor --export-secret-keys > "$GNUPGHOME/key.asc"
MAVEN_GPG_KEY="$(cat "$GNUPGHOME/key.asc")" MAVEN_GPG_PASSPHRASE=test \
  mvn -B -f bindings/java/pom.xml -P release deploy -DskipTests -DskipUpload=true
```

(Tested with GnuPG 2.4, Maven 3.9 and Java 25:
[what was tried](decisions/0025-publishing-to-registries.md#record-before-the-first-release).)

`bindings/java/target/central-publishing/central-bundle.zip` then holds the
pom and the three jars, each with its `.asc` and four checksums. (The
`install` phase before it copies them, signatures included, to the local
Maven repository, as `mvn install` does.)

**The group id is temporary.** `io.github.kmipkit` is the namespace a
GitHub organisation gives without owning a domain. When the project has a
domain of its own, the group id and the Java package
(`io.github.kmipkit`) move to it in a MAJOR release of the Java binding,
announced in its changelog; a relocation pom is published under the old
coordinates, so that Maven and Gradle point their users at the new ones
([Java stability](java/stability.md#the-maven-coordinates)).

### NuGet

Package IDs: **`KmipKit`** (`bindings/csharp/src/KmipKit/KmipKit.csproj`), tagged
`csharp-vX.Y.Z`, and **`KmipKit.Agility`**
(`bindings/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj`), tagged
`csharp-agility-vX.Y.Z`, made and published the same way after it; and then
**`KmipKit.AspNetCore`**
(`bindings/csharp-aspnetcore/src/KmipKit.AspNetCore/KmipKit.AspNetCore.csproj`),
tagged `csharp-aspnetcore-vX.Y.Z`, without a C library. The `.nupkg` of the core carries `KmipKit.dll` (targeting `net8.0`,
`IsAotCompatible=true`), XML documentation (`KmipKit.xml`), README and licence,
and, from 1.1.0 on, `kmipkit_c` for the five platforms in
`runtimes/<rid>/native/` with `LICENSE-OpenSSL.txt` (up to 1.0.0 it had no
native library, which came from a C release archive or a build;
[C# install](csharp/install.md)).

The `csharp` job packs the package deterministically with
`dotnet pack bindings/csharp/src/KmipKit/KmipKit.csproj -c Release -p:ContinuousIntegrationBuild=true`
and attaches `KmipKit.X.Y.Z.nupkg` to the GitHub release. After approval in the
`nuget` environment, the `nuget` job logs in with NuGet's
[trusted publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing)
(the action `NuGet/login`), which gives it a key that lasts about an hour, kept
nowhere, and runs with it:

```sh
dotnet nuget push "released/csharp/KmipKit.$version.nupkg" \
  --source https://api.nuget.org/v3/index.json \
  --api-key <the key of this run> \
  --skip-duplicate
```

`--skip-duplicate` makes re-running the job idempotent. Before the first
release ([what is set up](#what-is-set-up)):

1. On [nuget.org](https://www.nuget.org), sign in (the first time, that makes
   the account), and in *Trusted Publishing*, from the menu of the user name,
   add a policy: *Package Owner*, the maintainer's account; *Repository Owner*
   `garaguv`; *Repository* `KMIPKit`; *Workflow File* `release.yml` (the name
   only); *Environment* `nuget`. It is for every package of that owner: one
   policy does for the three ids, also before they exist.
2. In GitHub, *Settings > Environments > nuget > Environment variables > Add
   environment variable*: `NUGET_USER`, the user name on nuget.org (not the
   email address). Without it the job stops and says so.

### Go

Nothing to upload: the tag `bindings/go/vX.Y.Z` (`bindings/go-agility/vX.Y.Z`
for crypto-agility, `bindings/go/otel/vX.Y.Z` for the OpenTelemetry module,
made with the release of `go`) is the release, and
proxy.golang.org reads the module from the repository when it is asked for
it. The job `go-proxy` asks it at once
(`GOPROXY=https://proxy.golang.org go list -m github.com/garaguv/KMIPKit/bindings/go@vX.Y.Z`),
so that the proxy keeps the version and [pkg.go.dev](https://pkg.go.dev)
learns of it from the proxy. Its summary says what the proxy answered.
Nothing to set up.

### C

The GitHub release is where the C library, and that of crypto-agility, is published: the archives,
their checksums and SBOMs. No system package (deb, rpm, Homebrew) and no
C package manager (Conan, vcpkg) has it.

## What is supported

- **The latest release of each package** gets fixes, as a PATCH of its latest
  MINOR. Earlier releases, every 0.x among them, get none as a rule, and there
  is no long-term branch ([governance](evaluating/governance.md#support)). The
  means exists, a `hotfix/` branch cut from the older release's tag
  ([branching](branching.md#a-fix-of-an-older-minor)), for the maintainer to
  use when a fix warrants it.
- **A security fix** (of KMIPKit, or of [the OpenSSL built
  in](#openssl-in-the-prebuilt-libraries)) is released as soon as it is ready,
  as a PATCH of every package that carries it.
- **Compatibility**: a PATCH never breaks, and a MINOR only
  [where it may be stricter](#where-a-minor-may-be-stricter); a MAJOR may, and its
  changelog says how. What is deprecated is said one MINOR before it is
  removed. The ABI number says whether binaries still fit, whatever the
  version.
