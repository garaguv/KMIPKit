# Rust Usage Guide

## Connecting, TLS & server profiles

Configure TLS on `TlsConfig` (PEM files, in-memory PEM, PKCS#12 archives, encrypted keys) and transport/profile options on `Client::builder`:

```rust
use std::time::Duration;
use kmipkit::{Client, profiles};
use kmipkit::transport::{Encoding, tls::TlsConfig};

let tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key")
    .server_name("kms.internal"); // needed if connecting by IP or tunnel

let mut client = Client::builder("10.0.0.7")
    .port(9998)
    .tls(tls)
    .https()
    .encoding(Encoding::Json)
    .profile(profiles::cosmian_kms("5.30.0")?)
    .timeout(Some(Duration::from_secs(15)))
    .connect()?;
```

For full connection options, timeouts, and retry rules, see [Configuration & Connections](../concepts/configuration.md).

## Pools & async (Tokio)

`Client` holds one connection (`&mut self`) and is `Send`. For multi-threaded or async services, use `Pool` (blocking) or `aio::Pool` (Tokio, requires feature `tokio`):

```rust
// Blocking thread-safe pool (Send + Sync + Clone)
let pool = Client::builder("kms.example.com").tls(tls).pool(8)?;
let mut conn = pool.get()?;
let _ = conn.ping().send()?;
// `conn` returns to the pool automatically when dropped.
```

```rust
// Async client & pool (with feature = "tokio")
let pool = Client::builder("kms.example.com").tls(tls).pool_async(8).await?;
let mut conn = pool.get().await?;
let _ = conn.ping().send().await?;
```

## Common operations

```rust
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, RevocationReasonCode};

// 1. Create a signing key pair and activate both keys
let pair = client
    .create_key_pair(CryptographicAlgorithm::Ecdsa, 256)
    .name("signing-priv", "signing-pub")
    .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY)
    .send()?;
client.activate(&pair.private_key_unique_identifier).send()?;
client.activate(&pair.public_key_unique_identifier).send()?;

// 2. Locate keys by name
let located = client.locate().name("signing-priv").send()?;

// 3. Rotate (re-key) a symmetric key
let rotated = client.re_key(&key).send()?;

// 4. Retire an object cleanly (revokes/deactivates if active, then destroys)
client
    .retire(
        &rotated.unique_identifier,
        RevocationReason::new(RevocationReasonCode::CessationOfOperation),
    )
    .send()?;
```

To construct any KMIP operation with raw fields (including KMIP 3.0 operations), build the typed request struct from `kmipkit::protocol::operations` and pass it to `client.send(&request)?`.

## Batches

Send multiple operations in one round trip. Omitting an identifier lets the server reuse the previous operation's *ID Placeholder*:

```rust
let create_req = client.create_aes_key(256).name("ephemeral").into_request();
let get_req = client.get("").into_request(); // uses ID Placeholder from Create

let mut batch = client.batch();
let created = batch.add(&create_req)?;
let got = batch.add(&get_req)?;
let results = batch.send()?;

let id = results.get(&created)?.unique_identifier;
let obj = results.get(&got)?.object;
```

## Errors

Inspect `error.origin()`, `error.kind()`, and `error.hint()` rather than matching error message strings:

```rust
use kmipkit::{ErrorKind, Origin};

if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");
    if let Some(hint) = error.hint() {
        eprintln!("hint: {hint}");
    }
    if error.origin() == Origin::Server {
        // KMS refused the request
    } else if error.kind() == ErrorKind::Timeout && error.nothing_was_sent() {
        // Safe to retry
    }
}
```

## Crate features & references

| Feature | Enables |
|---|---|
| `tokio` | Async `kmipkit::aio::{Client, Pool}` |
| `profile-files` | Loading custom server profiles and vendor definitions from YAML |
| `opentelemetry` | OpenTelemetry spans and metrics |

- **API reference**: [docs.rs/kmipkit](https://docs.rs/kmipkit)
- **Runnable examples**: [`crates/kmipkit/examples/`](../../../crates/kmipkit/examples/README.md) (quickstart, connect, encrypt, key lifecycle, batch, envelope, JWT, post-quantum, transfer, telemetry, listener)
- **Next**: [Envelope Encryption](../features/envelope-encryption.md) · [Crypto-Agility](../tools/crypto-agility.md)
