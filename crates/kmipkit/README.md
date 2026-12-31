# kmipkit

A client library for KMIP, the OASIS Key Management Interoperability
Protocol: the protocol key management servers and HSM front ends speak. A
program uses it to have a server create, store, hand out and use keys,
certificates and secrets, without writing the protocol.

```rust
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::Client;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicUsageMask};
use kmipkit::transport::tls::TlsConfig;

// Whom to trust, and who the client is.
let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key");
let mut client = Client::builder("kms.example.com").tls(tls).connect()?;

// The server makes the key and keeps it.
let key = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .send()?
    .unique_identifier;
client.activate(&key).send()?;

// The server encrypts with it.
let gcm = CryptographicParameters::new()
    .block_cipher_mode(BlockCipherMode::Gcm)
    .iv_length(96) // in bits
    .tag_length(16) // in bytes: GCM needs both
    .random_iv(true); // the server makes the IV
let encrypted = client.encrypt(&key, b"the data to protect").parameters(gcm).send()?;
```

Every operation is a call of that shape: a method of `Client` starts it,
more methods refine it, `send()` exchanges it, and the response is a type
with the fields the specification gives that operation.

## Status

Version 1.6.1 (the first stable release was 1.0.0). Only a MAJOR
version breaks a program, though a MINOR may be stricter
([stability](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/stability.md)). Releases are tagged `rust-vX.Y.Z`, built
by CI and published to crates.io ([releases](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/releases.md)); what
each changes is in the [changelog](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/crates/kmipkit/CHANGELOG.md). It is tested against the test cases OASIS
publishes and against five servers, Eviden KMS (formerly Cosmian KMS) 5.31.0, Utimaco
ESKM 8.54.9, the PQCToday KMIP server 0.17.0, PyKMIP 0.11.0 and
keytend-kmip-server 0.10.0-rc.1. It has one maintainer.

## Features

| | |
|---|---|
| KMIP | 2.0, 2.1 and 3.0 (3.0 is a draft at OASIS). Not 1.x. The client speaks the first version of the server's list, its order of preference, that it also has. |
| Operations | A call for every operation a client sends in those versions; answering the five a server can send (*Put*, *Notify*, *Query*, *Discover Versions*, *Set Endpoint Role*). |
| On the wire | TTLV, JSON or XML, straight over TLS (port 5696) or as HTTPS requests. |
| TLS | OpenSSL's: TLS 1.2 and 1.3, mutual TLS, PEM and PKCS#12. |
| Servers that differ | What KMIP says, unless told otherwise. A server's profile (`profiles::cosmian_kms("5.30.0")`, or one loaded from a file) sets what one product at one version needs, and `client.detect_profile()` says which one a server needs; the connection, then one call or batch, can say more ([profiles](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/profiles.md)). |
| Being called by the server | A listener for the connections a server opens to push objects and notices; it can be closed from another thread ([answering the server](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/server-requests.md)). |
| Clients | Blocking, and asynchronous on tokio (feature `tokio`). A pool of connections for each. |
| Connections | Opened again when lost. By default, only requests that only read are sent again by themselves; `Retry::also` adds others, which the server may then perform twice. |
| Envelope encryption | `kmipkit::envelope`: data sealed here with a key of its own that a KMS key protects; streams and files; rewrap for another KMS key ([the guide](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/envelope.md)). From 1.1.0 on. `kmipkit::blind_index`, from 1.3.0 on: an encrypted column searched by its exact value. |
| Errors | One type, from the server or from the library, fifteen kinds with stable numbers, and a hint of what to check when the library can tell. |
| Diagnostics | Validate and preview a request without a server; trace every message without its secrets; the library's own logs go to the `log` facade. |
| Secrets | Key material, passwords and data are overwritten in memory when dropped, and print as `<redacted>`. |

It is not a KMIP server or a proxy, and it has no cryptographic algorithm
of its own: the server makes and uses its keys, and what is computed in the
program (TLS, envelope encryption, blind indexes, the check of a signature) is
OpenSSL's.
Its only `unsafe` code is one file of a few calls to OpenSSL, `src/module.rs`; the
compiler refuses it anywhere else.

## Usage

```sh
cargo add kmipkit                    # --features tokio for the asynchronous client
```

That is `kmipkit = "1.6.1"` under `[dependencies]`. What is on `main` and not
released yet can be taken from Git,
`kmipkit = { git = "https://github.com/garaguv/KMIPKit" }`, or from a
clone by path ([installation](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/install.md)).

| It needs | |
|---|---|
| Rust | 1.94 or later. |
| OpenSSL | 3.0 or later, with its headers, found when building (`libssl-dev` and `pkg-config` on Debian and Ubuntu). |
| Systems | The tests run on Linux, macOS and Windows on every change. |

| Feature | Default | Adds |
|---|---|---|
| `tokio` | off | The asynchronous client, `kmipkit::aio`, and the crates `tokio` and `tokio-openssl`. |
| `profile-files` | off | Loading server profiles and the tables of vendors from YAML files at run time (`Profile::from_file`, `vendors::load_file`), and the crate `saphyr-parser`. |
| `opentelemetry` | off | Metrics and spans of each call through OpenTelemetry (`kmipkit::telemetry`), and the crate `opentelemetry`. |

By default it depends on nine crates: `openssl`, `openssl-sys` and `foreign-types`,
which `openssl` is made on, `zeroize`, `serde_json`, `serde_core`, `roxmltree`,
`log`, the facade its logs are written to, and, on Linux and macOS, `nix`.

```rust
use kmipkit::protocol::operations::KeyPurpose;

// With the feature `tokio`: the same client, with `.await`.
let mut client = Client::builder("kms.example.com").tls(tls).connect_async().await?;
let created = client.create_aes_key(256, KeyPurpose::Encrypt)?.send().await?;
```

## When it fails

```rust
if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");            // what happened
    if let Some(hint) = error.hint() {      // what may fix it
        eprintln!("hint: {hint}");
    }
    if error.nothing_was_sent() {           // what a program decides by
        // safe to try again
    }
}
```

## Documentation

| | |
|---|---|
| [The guide](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust.md) | Install, the first request in five minutes, and a guide for each task: connecting, the life of a key, cryptography, batches, pools, asynchronous code, answering a server, vendors' extensions. |
| [Examples](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/crates/kmipkit/examples/README.md) | Complete programs, one per task, that run against any KMIP server. |
| [Every operation and its call](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/operations.md) | The reference of the calls. |
| [Every setting](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/configuration.md) | With its default and when to change it. |
| [Server profiles and settings](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/profiles.md) | Every point where servers differ, its default, the profile of each known server, and which level wins: the call, the connection, the profile, the standard. |
| [Errors](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/errors.md), [troubleshooting](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/troubleshooting.md) | What each error means and what to do. |
| [What is safe](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/safety.md) | Threads, closing, lifetimes, cancelling, secrets. |
| [Stability](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/rust/stability.md) | What can be relied on today and what can change. |
| [The reference of every type](https://docs.rs/kmipkit) | On docs.rs, built for every version published, with every feature. |

For a server the library has no profile for,
[`kmipkit-probe`](https://github.com/garaguv/KMIPKit/blob/rust-v1.6.1/docs/probe.md),
a program and a crate of its own, measures what it needs and writes its
profile.

The same library is used from C, Java, C#, C++, Python, Go and Node.js: see the
[repository](https://github.com/garaguv/KMIPKit).

## License

Apache-2.0.
