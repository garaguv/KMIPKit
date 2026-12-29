# Installation

Part of the [Rust guide](../rust.md). How to add `kmipkit` to a project:
from crates.io, from Git or a clone (for what is not released yet), or
from the `.crate` file of a release; what the build needs; and the
optional features.

| To | Read |
|---|---|
| Know what the build needs | [Requirements](#requirements) |
| Add the crate to a project | [From crates.io](#from-cratesio) |
| Use what is on `main` and not released yet | [From Git](#from-git), [from a clone](#from-a-clone) |
| Use the `.crate` file of a release | [From a release's files](#from-a-releases-files) |
| Use the asynchronous client | [The `tokio` feature](#the-tokio-feature) |
| Load server profiles, or the tables of a vendor, from files at run time | [The `profile-files` feature](#the-profile-files-feature) |
| Measure the calls with OpenTelemetry | [The `opentelemetry` feature](#the-opentelemetry-feature) |
| Know which version a project has | [Which version a project has](#which-version-a-project-has) |

## Requirements

The build needs Rust 1.94 or later, OpenSSL 3.0 or later with its headers,
and a C compiler. [platforms.md](../platforms.md) says what that is on each
system and where it is tested. On Debian and Ubuntu:

```bash
sudo apt install build-essential pkg-config libssl-dev
```

If the build does not find OpenSSL, see
[troubleshooting](troubleshooting.md#the-build-does-not-find-openssl).

The program links the system's OpenSSL, which must then be on the machine
where it runs. To carry OpenSSL inside the program instead, built from
source, add to its `Cargo.toml`:

```toml
openssl = { version = "0.10", features = ["vendored"] }
```

Why each language does what it does:
[OpenSSL: installed apart, or inside](../platforms.md#openssl-installed-apart-or-inside).
To run with OpenSSL's FIPS provider: [FIPS 140](../fips.md).

## From crates.io

The crate is published on [crates.io](https://crates.io/crates/kmipkit),
from version 0.1.0, and this is all:

```sh
cargo add kmipkit                    # cargo add kmipkit --features tokio: with the asynchronous client
```

It writes the dependency into `Cargo.toml`:

```toml
[dependencies]
kmipkit = "1.5.1"
```

`"1.5.1"` (as `"1"`) takes any later 1.x, which adds and fixes but does not
break a program, though [a MINOR may be stricter](../releases.md#where-a-minor-may-be-stricter), and
never a 2.0 ([stability](stability.md)). The
release workflow publishes each release there
([releases](../releases.md#cratesio)), and docs.rs builds its reference:
[docs.rs/kmipkit](https://docs.rs/kmipkit).

## From Git

For a change on `main` that is not released yet, cargo takes the crate
from the repository on GitHub:

```toml
[dependencies]
kmipkit = { git = "https://github.com/garaguv/KMIPKit" }
```

Cargo finds the crate `kmipkit` inside the repository by its name, fetches
the default branch, and records the commit in `Cargo.lock`. Add
`rev = "<commit>"` to name the commit yourself, or `branch = "main"` to
say which branch. Each form works from an empty project: with cargo
1.100.1, no `rev`, `rev`, `branch` and `features = ["tokio"]`; with cargo
1.94.1, the oldest the crate supports, no `rev`; and `cargo fetch` with
`net.git-fetch-with-cli = true`, which uses the system's `git`
([what was tried](../decisions/0025-publishing-to-registries.md#record-before-the-first-release)).
`tag = "rust-v1.5.1"` names a release the same way.

## From a clone

Clone the repository next to your project and depend on the clone by
path, which is what to do to work on the crate itself:

```bash
git clone https://github.com/garaguv/KMIPKit
```

```toml
[dependencies]
kmipkit = { path = "../KMIPKit/crates/kmipkit" }
```

## From a release's files

[The GitHub release](../releases.md#one-release-for-every-package) has
`kmipkit-X.Y.Z.crate` among its files ([releases](../releases.md#what-a-release-contains)),
the file crates.io serves for that version: `cargo add kmipkit` is the
normal way and takes the same file. Without crates.io (a machine with no
access to it), the `.crate` is a gzipped tar of the crate's sources:
unpack it into the project and depend on it by path.

```bash
mkdir -p vendor
tar -xzf kmipkit-1.5.1.crate -C vendor      # vendor/kmipkit-1.5.1/
```

```toml
[dependencies]
kmipkit = { path = "vendor/kmipkit-1.5.1" }
```

Check the file against its checksums, `SHA256SUMS-rust-X.Y.Z`, first
([checking a download](../releases.md#checking-a-download)). cargo
takes no `.crate` from a URL or a file directly. The crate's own
dependencies still come from crates.io, or from a mirror or a `cargo
vendor` directory configured in `.cargo/config.toml` (`[source]`); a
project that already depends on `kmipkit` from crates.io or git can point
it at the unpacked copy with `[patch.crates-io]` or `[patch."<git url>"]`
instead of changing the dependency. A new project builds against the
unpacked `kmipkit-1.5.1.crate` of `cargo package` with `cargo build
--offline` and the dependencies in cargo's cache
([what was tried](../decisions/0025-publishing-to-registries.md#record-before-the-first-release)).

## The `tokio` feature

For the asynchronous client, `kmipkit::aio`, add `features = ["tokio"]`
to the dependency, whichever form it has:

```toml
kmipkit = { version = "1", features = ["tokio"] }
```

It brings in `tokio` and `tokio-openssl`; without it the crate has no
asynchronous dependency
([supply chain](../evaluating/supply-chain.md#with-the-asynchronous-client)).
How the asynchronous client is used is in
[concurrency](concurrency.md#asynchronous-code).

## The `profile-files` feature

For loading server profiles from files at run time
(`Profile::from_file`, `profiles::load_file`;
[profiles](../profiles.md#loading-a-profile-at-run-time)), and the tables of a
vendor the library does not have (`vendors::load_file`;
[vendors](vendors.md#defining-your-own-vendor)), add
`features = ["profile-files"]`:

```toml
kmipkit = { version = "1", features = ["profile-files"] }
```

It brings in the YAML parser `saphyr-parser` and what it uses
([supply chain](../evaluating/supply-chain.md#with-profile-files)); without
it the crate reads no YAML. The profiles built into the library, and
detecting a server's (`client.detect_profile()`), need nothing.

## The `opentelemetry` feature

For metrics and spans of each call through OpenTelemetry
(`kmipkit::telemetry`, [metrics and traces](telemetry.md)), from 1.2.0 on,
add `features = ["opentelemetry"]`:

```toml
kmipkit = { version = "1.5", features = ["opentelemetry"] }
```

It brings in the crate `opentelemetry`, the API alone
([supply chain](../evaluating/supply-chain.md#with-opentelemetry)): the
program chooses the SDK and the exporter.

## Which version a project has

From crates.io, the version: `Cargo.lock` holds the one cargo chose
within what `Cargo.toml` allows (`cargo tree -p kmipkit --depth 0`
prints it), and the tag `rust-vX.Y.Z` names the commit it was built from
([releases](../releases.md)). What each version changed is in the
[changelog](../../crates/kmipkit/CHANGELOG.md).

From Git or a clone, a commit: `Cargo.lock` holds the one a `git`
dependency is at (`source = "git+https://...#<commit>"`), and
`git rev-parse HEAD` the one of a clone. Move it on purpose
([stability](stability.md)).
