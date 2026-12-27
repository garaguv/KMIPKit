# Stability of the Rust interface

Part of the [Rust guide](../rust.md). What can be relied on today, what can
change, and how to live with that. The project's releases, versions and
promises that hold for every language are in [releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions); this page
is what they mean for a Rust program.

## Current status

| | Today |
|---|---|
| Version | `1.4.0` in `crates/kmipkit/Cargo.toml`, the crate's own: the C library and the bindings have theirs ([releases](../releases.md#each-package-has-its-own-version)). |
| Releases | 0.1.0, 0.2.0, 0.3.0, 0.4.0, 1.0.0, 1.0.1, 1.1.0, 1.2.0, 1.3.0 and 1.4.0. The release workflow builds each, tagged `rust-vX.Y.Z`, with the `.crate` file and an SBOM, and publishes the crate to [crates.io](https://crates.io/crates/kmipkit) ([releases](../releases.md#cratesio)), from where docs.rs builds its documentation ([docs.rs/kmipkit](https://docs.rs/kmipkit)). |
| Changelog | [`crates/kmipkit/CHANGELOG.md`](../../crates/kmipkit/CHANGELOG.md): a section per release; what is on `main` and not released yet is under *Unreleased*. |
| Compatibility promise | Semantic Versioning by compatibility. From 1.0.0 on, only a MAJOR version breaks a program: a MINOR adds, a PATCH fixes, and what is deprecated is said one MINOR before it is removed ([what a version number says](../releases.md#what-a-version-number-says)). 1.5.0 is the one exception ([why](../decisions/0084-one-way-in-the-eight-languages.md), [what to change](../upgrading-to-1.5.0.md)). On `main`, between two releases, the interface can change from one commit to the next. |

A program that takes the crate from crates.io has a version:
`kmipkit = "1"` takes every later 1.x and never a 2.0, and
`Cargo.lock` records the one it has. A program that takes what is on
`main` and not released yet, as a `git` dependency or from a clone by path
([installation](install.md#from-git)), has a commit instead.

With a `git` dependency, `Cargo.lock` records the commit
(`source = "git+https://github.com/garaguv/KMIPKit#<commit>"`),
and the build stays there until `cargo update -p kmipkit` moves it to the
newest commit of the branch. To make the commit part of `Cargo.toml`
itself, where a reviewer reads it, name it:

```toml
[dependencies]
kmipkit = { git = "https://github.com/garaguv/KMIPKit", rev = "<commit>" }
```

With a clone, the commit it is at is the version:

```bash
git -C ../KMIPKit rev-parse HEAD          # which commit is this
git -C ../KMIPKit checkout <commit>       # stay at, or go back to, one
```

`Cargo.lock` does not record the commit of a path dependency, so write it
down where a reviewer reads it, for example in the project's own README.

## What does not change

These are fixed, and a test or a generator holds each:

| What | Why it can be relied on |
|---|---|
| The number of each `ErrorKind` (`kind.code()`) | A number is never changed or used again; a new kind gets the next one ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test holds the list. |
| Which kind comes from where (`kind.origin()`) | Part of the interface, as the numbers are ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)). The words of a message, a hint, a detail or a line of the logs are not: they change between versions. Decide by the kind and the `ResultReason`. |
| The names in `kmipkit::spec` | Tags, enumerations and masks are generated from the tables of the specification and are named as it names them ([codegen.md](../codegen.md)). |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The oldest Rust that builds it | 1.94: `rust-version` in `Cargo.toml`, built on every change by the job `msrv` of [`ci.yml`](../../.github/workflows/ci.yml). |

## What can change

Everything public of the crate stays as it is until a MAJOR release: the
names of methods and types, what a builder takes, the fields of a response.
A MINOR release adds to it, in the ways below. What may change in any
release, because no program should decide by it, is the text of a message, a
hint, a line of the logs or a report, and what `{:?}` prints.

KMIP 3.0 is still a draft at OASIS. What the library has of it follows the
draft, and will follow the standard if it changes.

The format of a server profile file is settled: a file with `format: 1`
will be read the same way by every later version
([format](../profiles/format.md)).

## How the interface grows without breaking

The public enumerations and structs that a later release can foreseeably
grow are `#[non_exhaustive]`, so that a new variant or field is not a
breaking change. A `match` on one of these enums needs a `_` arm; a struct
among them cannot be written as a literal outside the crate, and is made
from its constructor or `default()` and changed field by field:

| Type | What may be added |
|---|---|
| `kmipkit::Error`, `kmipkit::ErrorKind`, `kmipkit::Origin` | A variant; a kind, with the next number; an origin. |
| `client::Sent` (made with `Sent::new`) | Something more of how a refused request was written. |
| `kmipkit::client::Event` | An event of the trace. |
| `client::Verdict` | An answer of a request hook. |
| `kmipkit::transport::Error` | A way for an exchange to fail (`ListenerClosed` was one). |
| `protocol::Error`, `codec::Error` (made with `codec::Error::new`), `profiles::{Error, LoadError}` | A failure; a field. |
| `ttlv::{EncodeError, DecodeError, DecodeErrorKind, Value}` | A failure; a TTLV type of a later KMIP. |
| `ttlv::Limits`, `codec::Naming`, `client::{Settings, CallOptions}` | A bound or a setting (from `default()` / `CallOptions::new()`). |
| `Version`, `transport::{TlsVersion, Encoding}` | A KMIP version, a TLS version, an encoding. |
| The settings enums (`TagNames`, `MaskNames`, `EnumerationNames`, `ExtensionNames`, `JsonNumbers`, `JsonDateTimes`, `StructureTypes`, `XmlNamespace`, `TextReading`, `UnreadableAttributes`, `IdentifierCheck`, `Negotiation`) and `profiles::{Setting, Note, Entry, Table, Identifies, VersionFrom, Detected}` | A form a server needs; a way a server names itself; what a detection finds. |
| `client::Connection` | A transport. |
| `transport::tls::TlsDetails` | Something more of a connection. |
| `envelope::{Info, RewrapReport}` | Something more of sealed data, or of a run. |
| `byok::Cloud` | A cloud. |
| `transfer::{TransferOutcome, TransferWay, TransferMaterial, TransferredObject, TransferReport}` | An outcome, a way, a field of the report. |
| `s2c::{End, Refusal, Reply}` | An end of a request a server sends; a field. |
| `protocol::{Credential, Identifier, ManagedObject, KeyMaterial, Attribute, AdjustmentValue, Data, LeaseTime, EphemeralSetting}` | A kind of credential, object, key material or attribute a later KMIP adds. |
| Every enumeration of `kmipkit::spec`, and `Tag` (generated) | A value a later KMIP version adds. |

```rust
use kmipkit::ErrorKind;

match error.kind() {
    ErrorKind::Connection | ErrorKind::Timeout => println!("the server may be down"),
    ErrorKind::Server => println!("the server refused"),
    _ => println!("something else: {error}"),
}
```

Left exhaustive on purpose, because a program builds them as literals or
destructures them and what they hold is fixed:

| Type | Why |
|---|---|
| The request and response payload structs of `kmipkit::protocol` | Their fields are those of the specification's payload; a program reads them by field and destructures them, and the builders make them. They change only when KMIP changes a payload, which only a new KMIP version does. (1.5.0, the exception, gave every response `message_extensions`.) Supporting another version is a MINOR release when the payloads stay as they are ([releases](../releases.md#what-a-version-number-says)); a version that adds a field to an existing payload changes what a program sends and reads, and is released as a breaking change (MAJOR). `#[non_exhaustive]` would cost every program its struct literals and patterns to spare a break that such a version brings anyway. |
| `protocol::{KeyValue, AttributeReference, Enumerated<T>}` | A value with a fixed shape (a known value or a raw number; bytes or a structure) that a program matches on both ways. |
| `transport::Received`, `ttlv::Ttlv` | A tag, a type and a value: the TTLV item itself, which has no more parts. |
| The vendor tables (`vendors::{Vendor, TagEntry, ValueEntry, Life, Since}`) and the products they belong to (`vendors::{Product, ProductVersion}`) | Rows of generated tables, written as literals by the generator. |

Adding to one of these is a breaking change, for a MAJOR release.

The lists of every value (`ErrorKind::ALL`, `Version::ALL`, the `ALL` of the
vendors' enumerations, `logging::TARGETS`) are arrays, so their length grows
when a MINOR release adds one. Go through them with `for kind in
ErrorKind::ALL`, and do not write their length in a type.

## Features

| Feature | Default | What it adds |
|---|---|---|
| `tokio` | off | The asynchronous client, `kmipkit::aio`, and the crates `tokio` and `tokio-openssl`. Without it the crate has no asynchronous dependency. |
| `profile-files` | off | Loading server profiles and the tables of vendors from files at run time (`profiles::load_file`, `vendors::load_file`), and the crate `saphyr-parser`. |
| `opentelemetry` | off | Metrics and spans of each call, `kmipkit::telemetry`, and the crate `opentelemetry`. From 1.2.0 on. |

There is no other feature. The three encodings and both transports are
always built.

## Dependencies in the interface

No type of `openssl`, `tokio`, `serde_json` or `roxmltree` appears in the
public interface, so a new major version of one of them does not change it.
The exceptions are `zeroize`, as `Secret<T>` asks `T: zeroize::Zeroize`;
`log`, whose `LevelFilter` is how `kmipkit::logging` gives a level; and, with
the feature `opentelemetry`, the crate `opentelemetry`, whose `MeterProvider`
and `ObjectSafeTracerProvider` are what `Telemetry::with_providers` takes.

What the crate brings into a build, and how that is kept small, is in
[supply chain](../evaluating/supply-chain.md#the-dependency-tree).

## Minimum supported Rust version

Rust 1.94, the edition 2024. It is checked on every change. When it may be
raised is not decided: there is no policy yet, such as "the last N stable
versions". Raising it changes `rust-version`, so cargo says so instead of
failing in the middle of a build.

## Upgrading from one version to another

### From 1.0 to 1.1

Nothing to change, unless a program names the type of `ErrorKind::ALL`:
it has 15 kinds from 1.1.0 on, with `Integrity` (envelope encryption), so
`[ErrorKind; 14]` becomes `[ErrorKind; 15]`. A `match` on `ErrorKind` or
on `Error` already has its `_` arm: both are `#[non_exhaustive]`.

### From 0.4 to 1.0

Change `kmipkit = "0.4"` to `kmipkit = "1"` in `Cargo.toml` and build. What
may stop compiling:

| What changed | What to write |
|---|---|
| `CryptographicParameters::input_key_material` and `random`, and `ResponseHeader::server_hashed_password`, hold a `Secret<Vec<u8>>` | `.into()` where the field is assigned. The methods with those names take what they took |
| `KeyValue::Wrapped` holds a `Secret<Vec<u8>>` | `.into()` where it is made. Where it is read, the `Secret` gives its bytes as a `&[u8]` does |
| `ErrorKind::ALL` has 14 kinds, with `Refused` | Nothing, unless the length 13 is written somewhere |

```diff
-parameters.input_key_material = Some(material);
+parameters.input_key_material = Some(material.into());

-let value = KeyValue::Wrapped(wrapped);
+let value = KeyValue::Wrapped(wrapped.into());
```

What compiles and behaves in another way:

- **A server that does not follow KMIP.** Some answers the library took are
  refused now, such as one of a KMIP 2.x batch without its *Unique Batch Item
  ID*. The changelog lists them under *Changed*. For the batch,
  `IdentifierCheck::Off` takes the answers by their position, as 0.4.0 did.
- **A program that a server sends requests to** (`Client::serve`,
  `Listener`). A batch stops at the first request that fails, unless it says
  *Continue*, and a message with a critical *Message Extension* is refused
  unless the handler has `on_message_extensions`.
- **The `timeout`** bounds the whole TLS handshake, not each read and write of
  it. If a slow network needs more, raise it.

### Any other

The changelog says what each release changed or removed, under *Changed* and
*Removed*. To move:

1. Read the changelog's sections between the version you have and the one
   you move to. From one commit of `main` to another, read
   `git log <old>..<new> -- crates/kmipkit` instead: the commit messages
   say what changed.
2. Change the version in `Cargo.toml` (`kmipkit = "1"`), or the commit,
   and write down which.
3. Build. The compiler finds what was renamed. What it cannot find is a
   change of behaviour, and those are the commits to read: a default, what
   is retried, what is validated.
4. Run the program against your server before trusting it. The library is
   tested against three real servers
   ([what was tested](../interop.md#servers-tested)); yours may be
   another.

A program that keeps `kmipkit` behind an interface of its own has one place
to change ([how](../evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).

## Known gaps

- A check of semantic versioning by a machine: no `cargo-semver-checks` or
  similar in CI. The rule is written ([releases](../releases.md#what-a-version-number-says));
  it is kept by review.
- A long-term-support branch or backports.
- A policy for raising the minimum Rust version.
