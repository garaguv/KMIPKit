# How the crate is made and tested

Part of the [Rust guide](../rust.md). For contributors who change the crate,
and for reviewers: where each part lives, what is generated, and what the
tests and the documentation checks cover. Using the crate needs none of
this. The crate is also the core of every other language: the C ABI and
the bindings call it ([architecture](../architecture.md)).

## Layout

```text
crates/kmipkit/
  Cargo.toml          the crate; the features `tokio` (the asynchronous client), `profile-files` and `opentelemetry`
  src/
    lib.rs            the crate's documentation and its public names
    version.rs        Version, VersionSet
    spec/             generated: every tag, enumeration and mask of KMIP
    vendors/          generated tables of each vendor, and their hand-written structures
    profiles/         the server profiles, generated from profiles/
    ttlv/             TTLV values, binary encoding and decoding, Limits
    codec/            TTLV to and from JSON and XML; describe, the text of traces
    protocol/         messages, objects, attributes, credentials, one request and response per operation
    transport/        TLS and HTTPS, the listener, encodings: the only layer that does I/O
    client/           Client, Call, Batch, Pool, settings, errors, trace; aio/ for the asynchronous client
    aio.rs            kmipkit::aio, behind the feature `tokio`
    envelope.rs       envelope encryption: data sealed here with a key that a KMS key protects
    blind_index.rs    the fingerprint that finds a row of an encrypted column by its value
    signing.rs        a key of the KMS that signs for other libraries, such as rustls
    jws.rs            signatures of JSON Web Tokens, and the JWK Set
    byok.rs           a key of the KMS wrapped for a cloud to import
    tape.rs           the attributes of the keys of tapes
    transfer.rs       moving the objects of a server to another
    telemetry.rs      metrics and spans, behind the feature `opentelemetry`
    logging.rs        the library's logs: their targets, and the conn=N call=M of each line
    s2c/              answering the requests a server sends
    secret.rs         Secret, which erases what it holds
  tests/              the integration tests (below)
  examples/           the programs of the guides
```

Each layer depends only on those below it; what each does, and how a
request flows through them, is in
[architecture.md](../architecture.md#the-rust-library).

## What is generated

Nothing of KMIP's numbers is written by hand: `cargo xtask check` fails on
a tag value outside generated code
([decision 0005](../decisions/0005-no-hardcoded-protocol-constants.md)).

| Generated | From | By |
|---|---|---|
| `src/spec/generated/` | The tables of the specification in `spec/` | `cargo xtask codegen` ([codegen](../codegen.md)) |
| `src/spec/generated/operation_lines.rs` | The line of each operation in `docs/operations.yaml` | `cargo xtask codegen` |
| `src/vendors/generated/` | The tables of each vendor in `vendors/` | `cargo xtask codegen` ([vendors](../vendors.md#for-the-maintainer)) |
| `src/profiles/generated.rs` | The tables of each server profile in `profiles/` | `cargo xtask codegen` ([profiles](../profiles.md#adding-a-profile)) |
| `tests/doc_examples.rs` | The Rust blocks of the documentation | `cargo xtask doc-examples` ([below](#how-the-documentation-is-checked)) |

Each has a `--check` that CI runs: it fails when a generated file is not
what its sources give.

## How it is tested

Every test checks the crate against something outside it: the
specification, the OASIS test vectors, a server. The levels, what each
covers and where it lives, are in [testing.md](../testing.md#levels):

- unit tests next to the code;
- `tests/profiles_examples.rs` and the `tests/oasis_*.rs` files: the
  examples of the Profiles and the 609 OASIS test vectors;
- `tests/client.rs`, `client_calls.rs`, `batch.rs` and `vendors.rs`: the
  client against the fake server of `tests/fake/`;
- `tests/tls.rs`, `https.rs`, `connection.rs`, `aio.rs`, `aio_pool.rs`,
  `identifiers.rs`, `request_hook.rs`, `settings.rs` and `profiles.rs`: the
  same server behind real TLS and HTTPS on the loopback interface
  (`tests/servers/`);
- `tests/post_quantum.rs`: the example of post-quantum keys, run against a
  server of KMIP 3.0 and one of 2.1;
- `tests/envelope.rs`, `blind_index.rs`, `signing.rs`, `jws.rs`, `byok.rs`,
  `tape.rs` and `transfer.rs`: what is built over the client;
- `tests/telemetry.rs`: the metrics and the spans, with the SDK of
  OpenTelemetry in memory;
- `tests/s2c.rs`: the listener, and answering a server;
- `tests/logs.rs`: the library's logs, and that no secret is in them;
- `tests/program_functions.rs`: no function of the program is called with a
  lock of the library held;
- `tests/profile_files.rs`, `profile_files_limit.rs` and
  `profile_identify.rs`: profiles loaded from files, and which one a server
  needs;
- `tests/interop.rs`: a real server, opt-in ([interop.md](../interop.md));
- the fuzzers of `fuzz/` ([security](../evaluating/security.md#how-it-is-fuzzed)).

`cargo test -p kmipkit --all-features` runs them all: the tests of the
asynchronous client need the feature `tokio`, those of profile files
`profile-files`, and `tests/telemetry.rs` `opentelemetry`. `cargo test
--workspace` runs all but the last: `kmipkit-ffi` turns the first two on for
the whole workspace. The interoperability tests are
`#[ignore]`d unless asked for with `--ignored` and a server named in
`KMIPKIT_INTEROP_HOST`.

## How the documentation is checked

Every Rust block of the documentation compiles, and the programs shown
are the files of `examples/` to the letter: `cargo xtask doc-examples`
copies the blocks into `tests/doc_examples.rs`, and `--check`, which CI
runs, fails when that file or a program shown is not what the documents
say. It also fails when a call of `Client` is missing from
[operations](operations.md). How, and what a block may take for granted,
is in [testing.md](../testing.md#the-examples-of-the-documentation).
