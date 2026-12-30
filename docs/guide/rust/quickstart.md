# Rust Quickstart

`kmipkit` is the core Rust client crate for KMIP 2.0, 2.1, and 3.0. It is synchronous by default, with an optional Tokio async client (`features = ["tokio"]`).

## Install

Requires **Rust 1.94+**, a C compiler, and **OpenSSL 3.0+** headers (`sudo apt install build-essential pkg-config libssl-dev` on Debian/Ubuntu, or `brew install openssl@3` on macOS):

```bash
cargo add kmipkit
# With async support (Tokio):
cargo add kmipkit --features tokio
```

To bundle OpenSSL statically instead of linking the system OpenSSL, add `openssl = { version = "0.10", features = ["vendored"] }` to your `Cargo.toml`.

## First request

Connect with mutual TLS, create and activate an AES-256 key on the KMS, and run an encrypt/decrypt round-trip without the key ever leaving the server:

```rust
use kmipkit::Client;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicUsageMask};
use kmipkit::transport::tls::TlsConfig;

let mut client = Client::builder("kms.example.com")
    .tls(TlsConfig::new().ca_file("ca.pem").identity_files("client.pem", "client.key"))
    .connect()?;

let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
let created = client.create_aes_key(256).name("payments").usage(usage).send()?;
// Newly created KMIP keys start Pre-Active and must be activated before use.
client.activate(&created.unique_identifier).send()?;

let gcm = CryptographicParameters::new()
    .block_cipher_mode(BlockCipherMode::Gcm)
    .iv_length(96)
    .tag_length(16);
let enc = client
    .encrypt(&created.unique_identifier, b"sensitive payload")
    .parameters(gcm.clone().random_iv(true))
    .send()?;
let dec = client
    .decrypt(&created.unique_identifier, enc.data.unwrap_or_default().to_vec())
    .parameters(gcm)
    .iv(enc.iv_counter_nonce.unwrap_or_default())
    .tag(enc.authenticated_encryption_tag.unwrap_or_default())
    .send()?;
assert_eq!(&dec.data.unwrap()[..], b"sensitive payload");
```

## Try it locally without a KMIP server

From a clone of the repository, start the built-in in-memory test server and run the full `quickstart` example against it:

```bash
# Terminal 1: starts the test server and generates certs in /tmp/kmipkit-certs
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
# prints: ready <tls-port> <https-port>

# Terminal 2: run the quickstart example against the printed TLS port
export KMIP_PORT=<tls-port>
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem
export KMIP_KEY=/tmp/kmipkit-certs/client.key
cargo run -p kmipkit --example quickstart
```

## How calls work

Every KMIP operation follows the same fluent pattern:

```rust
use kmipkit::client::WithAttributes;

let response = client
    .create_aes_key(256)     // starts a lazy Call builder
    .name("backups")         // refines request attributes / options
    .extractable(false)
    .send()?;                // executes over TLS and returns typed CreateResponse
```

- A `Call` does nothing until `.send()?` (or `.send().await?` with `kmipkit::aio::Client`).
- Call `.validate()?` or `.preview()?` before `.send()` to verify or inspect a request offline.
- Dropping a `Client` closes the TLS connection cleanly; dropping a response or `Secret` zeroes sensitive bytes in memory.

**Next:** [Rust Usage Guide](guide.md) · [API docs (docs.rs)](https://docs.rs/kmipkit) · [Runnable examples](../../../crates/kmipkit/examples/README.md)
