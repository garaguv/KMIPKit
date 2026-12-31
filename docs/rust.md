# KMIPKit for Rust

`kmipkit` is a client library for [KMIP](kmip.md), the OASIS protocol that
key management servers (KMS, HSM front ends) speak. A program uses it to have a
server create, store, hand out and use keys, certificates and secrets,
without knowing how the protocol is written.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{BlockCipherMode, CryptographicUsageMask};

let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
let key = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .name("backups")
    .send()?
    .unique_identifier;
client.activate(&key).send()?; // a new key is Pre-Active: it encrypts nothing yet
let gcm = CryptographicParameters::new()
    .block_cipher_mode(BlockCipherMode::Gcm)
    .iv_length(96) // in bits
    .tag_length(16) // in bytes: GCM needs both
    .random_iv(true); // the server makes the IV
let encrypted = client.encrypt(&key, b"the data").parameters(gcm).send()?;
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions has a call ([the list](rust/operations.md)); the five server-to-client ones are answered ([guide](rust/server-requests.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3, by OpenSSL. |
| **Shape** | Synchronous by default. The same client with `.await`, on tokio, behind the feature `tokio`. A pool for threads and one for tasks. |
| **Needs** | Rust 1.94 or later. OpenSSL 3.0 or later with its headers, found at build time ([platforms.md](platforms.md)). |
| **Systems** | Linux, macOS and Windows: the tests run on the three on every change ([where it is tested](platforms.md#where-it-is-tested)). |
| **Brings in** | Nine crates and what they need: `openssl`, `openssl-sys` and `foreign-types`, which `openssl` is made on, `zeroize`, `serde_json` and `serde_core` (JSON), `roxmltree` (XML), `log`, the facade its [logs](rust/diagnostics.md#the-librarys-logs) are written to, and, on Linux and macOS, `nix` (files). With the feature `tokio`, also `tokio` and `tokio-openssl`; with `profile-files`, the YAML parser `saphyr-parser` ([supply chain](evaluating/supply-chain.md#with-profile-files)); with `opentelemetry`, the crate of that name ([supply chain](evaluating/supply-chain.md#with-opentelemetry)). |
| **Is not** | A KMIP server or proxy, a key store, or a cryptography library: the server makes and uses its keys, and what is computed in the program (TLS, [envelope encryption](rust/envelope.md), the check of a signature) is OpenSSL's. |
| **State** | Version 1.6.1 (the first stable release was 1.0.0), on [crates.io](https://crates.io/crates/kmipkit). Releases are tagged `rust-vX.Y.Z` and published to crates.io, each with its section of the [changelog](../crates/kmipkit/CHANGELOG.md) ([releases](releases.md)). Only a MAJOR version breaks a program, though [a MINOR may be stricter](releases.md#where-a-minor-may-be-stricter). Tested against five servers so far ([what was tested](interop.md)). See [stability](rust/stability.md). |
| **License** | Apache-2.0. |

Using it from C, Java, C#, C++, Python, Go or Node.js: [c-abi.md](c-abi.md),
[java.md](java.md), [csharp.md](csharp.md), [cpp.md](cpp.md), [python.md](python.md), [go.md](go.md), [node.md](node.md).

## Installation

The crate is on crates.io:

```bash
cargo add kmipkit
```

That writes `kmipkit = "1.6.1"` under `[dependencies]`, which takes any
later 1.x as well. For the asynchronous client,
`cargo add kmipkit --features tokio`. The build needs Rust 1.94 or later,
OpenSSL 3.0 or later with its headers, and a C compiler; on Debian and
Ubuntu:

```bash
sudo apt install build-essential pkg-config libssl-dev
```

[Installation](rust/install.md) has the rest: what is not released yet
from Git or a clone, the `.crate` file of a release, and what each system
needs.

## The first request

A whole program: connect, have the server make a key, read it back, destroy
it. It is [`examples/quickstart.rs`](../crates/kmipkit/examples/quickstart.rs);
copy it as the `src/main.rs` of a new project.

<!-- example: crates/kmipkit/examples/quickstart.rs -->
```rust
//! The first request: connect, have the server make a key, read it back and
//! destroy it.
//!
//! This file is a whole program and uses nothing of the other examples, so
//! that it can be copied as the `src/main.rs` of a new project.
//!
//! ```text
//! KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//!     cargo run --example quickstart
//! ```
//!
//! With a server this library has a profile for, name it in `KMIP_PROFILE`,
//! the product and then its version: `KMIP_PROFILE="Cosmian KMS 5.30.0"`.
//! Without one the client speaks standard KMIP.

use std::env;
use std::process::ExitCode;

use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // An error says what happened; its hint, what may fix it.
            eprintln!("error: {error}");
            if let Some(hint) = error.hint() {
                eprintln!("hint: {hint}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Error> {
    // Where the server is, from the environment.
    let host = env::var("KMIP_HOST").unwrap_or_else(|_| "localhost".into());
    let port = match env::var("KMIP_PORT") {
        Ok(port) => port.parse().expect("KMIP_PORT is a number"),
        Err(_) => 5696,
    };

    // Whom to trust (the authority that signed the server's certificate)
    // and who we are (a client certificate and its private key).
    let mut tls = TlsConfig::new();
    if let Ok(ca) = env::var("KMIP_CA") {
        tls = tls.ca_file(ca);
    }
    if let (Ok(certificate), Ok(key)) = (env::var("KMIP_CERT"), env::var("KMIP_KEY")) {
        tls = tls.identity_files(certificate, key);
    }

    // A server that needs more than KMIP says (Cosmian KMS, for one) is named
    // by its profile, which sets what it needs. A server that follows KMIP
    // needs none.
    let mut builder = Client::builder(host).port(port).tls(tls);
    if let Ok(named) = env::var("KMIP_PROFILE") {
        let (product, version) = named.rsplit_once(' ').unwrap_or((&named, ""));
        let profile = kmipkit::profiles::find(product, version)
            .unwrap_or_else(|error| panic!("KMIP_PROFILE: {error}"));
        builder = builder.profile(profile);
    }

    // Connecting agrees on a KMIP version both ends speak.
    let mut client = builder.connect()?;
    println!("connected, speaking KMIP {}", client.version());

    // The server makes a 256-bit AES key and answers with its identifier.
    let created = client.create_aes_key(256, KeyPurpose::Encrypt)?.send()?;
    let id = created.unique_identifier;
    println!("created {id}");

    // Get returns the object. Its bytes are erased from memory when `got`
    // is dropped.
    let got = client.get(&id).send()?;
    let bytes = got.object.key_bytes().map_or(0, <[u8]>::len);
    println!("read it back: {bytes} bytes of key");

    client.destroy(&id).send()?;
    println!("destroyed {id}");
    Ok(())
}
```

Run it against your server:

```bash
export KMIP_HOST=kms.example.com
export KMIP_CA=ca.pem                                # who signed the server's certificate
export KMIP_CERT=client.pem KMIP_KEY=client.key      # who you are, if the server asks
cargo run
```

```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

The identifier is whatever the server chose; `fake-1` is what the test
server of this repository answers.

**No KMIP server at hand?** The repository has the one its tests use. It
answers *Create*, *Get*, *Destroy* and *Discover Versions*, which is what
this program needs, and *Register*, *Get Attributes*, *Locate*,
*Activate*, *Revoke*, *Deactivate*, the four attribute operations,
*Re-key*, *Re-key Key Pair*, *Query*, *Encrypt* and
*Decrypt* (a XOR with the key, not cryptography), keeping its objects in
memory ([how](testing.md#the-fake-server)). In a clone of the repository:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

```text
ready 38797 42069
```

It wrote a certificate authority, a server certificate and a client
certificate into `/tmp/kmipkit-certs`, and listens on the first port (KMIP
over TLS; the second is HTTPS) until its standard input is closed. In
another terminal:

```bash
export KMIP_PORT=38797
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
cargo run -p kmipkit --example quickstart
```

**When it fails** it says why, and usually what to check:

```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `TlsConfig`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `identity_files` the certificate the server expects from this client.
```

That one is a missing `KMIP_CA`. The ones that come up first are in
[troubleshooting](rust/troubleshooting.md).

## How calls work

There is one pattern, and the sixty-odd operations follow it:

```rust
use kmipkit::protocol::operations::KeyPurpose;

use kmipkit::client::WithAttributes;

let response = client             // a `Client`: one connection
    .create_aes_key(256, KeyPurpose::Encrypt)?          // a method per operation starts a call...
    .name("backups")              // ...more methods refine the request...
    .extractable(false)
    .send()?;                     // ...and `send` exchanges it.
let key = response.unique_identifier;   // a response type per operation
```

- **`Client`** is one connection to one server. It is made by
  `Client::builder(host)`, where everything about the connection is said,
  once ([settings](rust/settings.md)).
- **A call** does nothing until `send`. Before that it can be checked
  (`validate`) and printed (`preview`) without a server
  ([diagnostics](rust/diagnostics.md)). The request it holds is a plain
  struct, which can also be written whole and sent with `client.send`
  ([requests](rust/requests.md)).
- **A response** has the fields the specification gives that operation, with
  Rust types: `response.unique_identifier`, `response.object`,
  `response.data`.
- **An error** is a `kmipkit::Error`. `error.kind()` says which of sixteen
  kinds it is, and `error.hint()` what may fix it
  ([errors](rust/errors.md)).
- **Nothing of the protocol shows** unless you ask for it: no tags, no TTLV,
  no batch items. They are there when needed (`kmipkit::protocol`,
  `kmipkit::ttlv`: [requests](rust/requests.md#items-any-structure-of-kmip)).

## Guides

Each starts from a program of
[`crates/kmipkit/examples/`](../crates/kmipkit/examples/README.md) that runs
against any KMIP server.

### Introduction

| To | Read | Program |
|---|---|---|
| Add the crate to a project: from crates.io, Git, a clone or a release's file; what the build needs | [Installation](rust/install.md) | |

### Basic

What almost every program needs.

| To | Read | Program |
|---|---|---|
| Connect: TLS, a client certificate, HTTPS, JSON or XML, a user name and password, a KMIP version | [Connecting](rust/connecting.md) | [`connect.rs`](../crates/kmipkit/examples/connect.rs) |
| Write a request whole, read a response, build any structure of KMIP; send a request built by hand | [Requests, responses, attributes and items](rust/requests.md) | [`diagnostics.rs`](../crates/kmipkit/examples/diagnostics.rs) |
| Write the requests programs write most: `create_aes_key(256, KeyPurpose::Encrypt)?.name(..)`, `encrypt(key, data)`; every call and refinement | [Shortcuts](rust/shortcuts.md) | [`key_lifecycle.rs`](../crates/kmipkit/examples/key_lifecycle.rs) |
| Create a key, find it, activate it, rotate it, retire it | [Keys: the life of a key](rust/keys.md#the-life-of-a-key) | [`key_lifecycle.rs`](../crates/kmipkit/examples/key_lifecycle.rs) |
| Read and change attributes; find objects with *Locate* | [Keys: attributes](rust/keys.md#attributes) | [`key_lifecycle.rs`](../crates/kmipkit/examples/key_lifecycle.rs) |
| Store a key you have; take one out, wrapped or in the clear | [Keys: getting keys in and out](rust/keys.md#importing-and-exporting-keys) | [`wrap_export.rs`](../crates/kmipkit/examples/wrap_export.rs) |
| Have the server issue a certificate | [Keys: certificates](rust/keys.md#certificates) | [`certificate.rs`](../crates/kmipkit/examples/certificate.rs) |
| Encrypt and decrypt with a key that stays on the server | [Cryptography](rust/cryptography.md#encrypt-and-decrypt) | [`encrypt.rs`](../crates/kmipkit/examples/encrypt.rs) |
| Sign and verify; MAC; hash; random bytes | [Cryptography](rust/cryptography.md#sign-and-verify) | [`sign.rs`](../crates/kmipkit/examples/sign.rs) |
| Find out why something fails; see an answer that cannot be read; see a payload the library will not read (`send_raw`) | [Diagnostics](rust/diagnostics.md), [the library's logs](rust/diagnostics.md#the-librarys-logs), [Troubleshooting](rust/troubleshooting.md#the-server-answers-something-the-library-does-not-read) | [`diagnostics.rs`](../crates/kmipkit/examples/diagnostics.rs) |

### Operations

A page for each operation of KMIP, with a basic and an advanced example,
its fields and what can go wrong: the ones [the client
sends](rust/operations.md), and the ones
[the server sends](rust/operations.md#sent-by-the-server).

### Advanced

What a program needs when it grows, or when its server is particular. None
of it is needed to start.

| To | Read | Program |
|---|---|---|
| Talk to a server that reads only some forms: its profile, the settings of a connection and of a call; several servers at once | [Server profiles and settings](profiles.md), [connecting: a server's profile](rust/connecting.md#a-servers-profile), [settings](rust/settings.md) | [`profiles.rs`](../crates/kmipkit/examples/profiles.rs) |
| Send several requests in one message; let the server answer later | [Batches and asynchronous operations](rust/batches.md) | [`batch.rs`](../crates/kmipkit/examples/batch.rs) |
| Use the server from several threads | [Threads, pools and asynchronous code](rust/concurrency.md#a-pool-for-several-threads) | [`pool.rs`](../crates/kmipkit/examples/pool.rs) |
| Use it from `async` code | [Asynchronous code](rust/concurrency.md#asynchronous-code) | [`async_pool.rs`](../crates/kmipkit/examples/async_pool.rs) |
| Receive what a server sends: *Put*, *Notify*, *Query*; listen, and stop listening | [Answering the server](rust/server-requests.md), [stopping a listener](rust/server-requests.md#stopping) | [`listener.rs`](../crates/kmipkit/examples/listener.rs) |
| Measure what a server needs beyond the standard, and write its profile: the crate and the command `kmipkit-probe` | [The probe](probe.md), [from Rust](rust/probe.md) | [`probe.rs`](../crates/kmipkit-probe/examples/probe.rs) |
| Change the key under encrypted data without the plaintext reaching the program | [Keeping an output on the server](rust/batches.md#keeping-an-output-on-the-server-ephemeral) | [`reencrypt.rs`](../crates/kmipkit/examples/reencrypt.rs) |
| Encrypt data, fields of a database or files here, with a key of their own that a KMS key protects; rotate the KMS key without encrypting the data again | [Envelope encryption](rust/envelope.md) | [`envelope.rs`](../crates/kmipkit/examples/envelope.rs) |
| Offer a post-quantum key exchange (`X25519MLKEM768`) and see which one TLS agreed on | [Key exchange groups](rust/connecting.md#key-exchange-groups-and-post-quantum-tls) | [`connect.rs`](../crates/kmipkit/examples/connect.rs) |
| See calls, latency, failures and the pool's connections in Prometheus, Grafana or any OpenTelemetry backend | [Metrics and traces](rust/telemetry.md) | [`telemetry.rs`](../crates/kmipkit/examples/telemetry.rs) |
| Sign with ML-DSA; share a secret with ML-KEM (post-quantum keys, KMIP 3.0) | [Post-quantum keys](rust/post-quantum.md) | [`post_quantum.rs`](../crates/kmipkit/examples/post_quantum.rs) |
| Sign JSON Web Tokens with a key of the KMS, and publish its JWK Set (from 1.3.0 on) | [Signing JSON Web Tokens](rust/jwt.md) | [`jwt.rs`](../crates/kmipkit/examples/jwt.rs) |
| Give rustls, or another crate, a private key that stays in the KMS (from 1.3.0 on) | [A key of the KMS as a private key](rust/platform-keys.md) | [`tls_key.rs`](../crates/kmipkit/examples/tls_key.rs) |
| Take a key of the KMS to AWS, Azure or Google, wrapped for their import (from 1.3.0 on) | [Taking a key to a cloud](rust/byok.md) | [`byok.rs`](../crates/kmipkit/examples/byok.rs) |
| Name the key of a tape, and find it by what the tape says, as the *Tape Library Client* profile asks (from 1.6.0 on) | [The keys of tapes](rust/tape.md) | [`tape.rs`](../crates/kmipkit/examples/tape.rs) |
| Move the keys of a server to another (from 1.3.0 on) | [Moving keys to another server](rust/transfer.md) | [`transfer.rs`](../crates/kmipkit/examples/transfer.rs) |
| Know which certificates of the KMS end soon, and have them issued again (from 1.2.0 of `kmipkit-agility` on) | [Certificates that expire, and their renewal](rust/agility.md#certificates-that-expire-and-their-renewal) | [`certificate_expiry.rs`](../crates/kmipkit-agility/examples/certificate_expiry.rs) |
| Know which keys and certificates are in the KMS, without any policy, and write a CycloneDX CBOM of them (from 1.3.0 of `kmipkit-agility` on) | [What is in the KMS, without policies](rust/agility.md#what-is-in-the-kms-without-policies) | [`kms_cbom.rs`](../crates/kmipkit-agility/examples/kms_cbom.rs) |
| Check every request before it leaves: refuse what a rule does not allow, add a field every request must have | [Checking requests before they leave](rust/request-hook.md) | [`request_hook.rs`](../crates/kmipkit/examples/request_hook.rs) |
| Change algorithms without changing the program: a policy file says how each key is made and what is refused (the crate `kmipkit-agility`) | [Crypto-agility in Rust](rust/agility.md), [the format of a policy](agility/policy-format.md) | [`policy.rs`](../crates/kmipkit-agility/examples/policy.rs), [`policy_rollout.rs`](../crates/kmipkit-agility/examples/policy_rollout.rs) |
| Ask for a key by its name, rotate it and list the keys that are no longer as the policy says | [Keys by name, rotation and the inventory](rust/agility.md#keys-by-name-rotation-and-the-inventory) | [`policy_rotate.rs`](../crates/kmipkit-agility/examples/policy_rotate.rs) |
| Replace a key by one of another algorithm or length, encrypt its data again, and sign with two algorithms | [Migration, re-encryption and two signatures](rust/agility.md#migration-re-encryption-and-two-signatures) | [`policy_migrate.rs`](../crates/kmipkit-agility/examples/policy_migrate.rs) |
| Use what a product adds to KMIP | [Vendor extensions](rust/vendors.md) | [`certificate.rs`](../crates/kmipkit/examples/certificate.rs) |

## Reference

| What | Where |
|---|---|
| Every setting and where it is given | [rust/settings.md](rust/settings.md); what each decides, its default and when to change it, in every language: [configuration.md](configuration.md) |
| What happens when a connection is lost; what is sent again | [connections.md](connections.md) |
| Threads, pools, `async` | [rust/concurrency.md](rust/concurrency.md) |
| Every operation and its call | [rust/operations.md](rust/operations.md) |
| Every shortcut and refinement, and which the bindings have | [rust/shortcuts.md](rust/shortcuts.md); what each fills, in every language: [shortcuts.md](shortcuts.md) |
| Every kind of error, its cause and what to do | [rust/errors.md](rust/errors.md); the kinds, in every language: [diagnostics.md](diagnostics.md#error-kinds) |
| Threads, closing, lifetimes, cancelling | [rust/safety.md](rust/safety.md) |
| Secrets in memory and in logs | [secrets.md](secrets.md), and [in Rust](rust/safety.md#secrets) |
| KMIP versions: how one is chosen, what differs | [versioning.md](versioning.md) |
| What is stable, what may change, supported Rust | [rust/stability.md](rust/stability.md) |
| How the crate is made and tested | [rust/internals.md](rust/internals.md) |
| Every type, function and constant | The crate's rustdoc, below |

The rustdoc is the reference to search: every operation is a method of
`Client`, every request and response a type of `kmipkit::protocol::operations`,
every tag, enumeration and mask of the specification a constant of
`kmipkit::spec`. docs.rs builds it for every version published on
crates.io, with every feature: [docs.rs/kmipkit](https://docs.rs/kmipkit).
To read it offline, or for a commit not released, build it in a clone:

```bash
cargo doc -p kmipkit --all-features --no-deps --open
```

## Switching to another library

A program that wants to be able to change library keeps `kmipkit` behind a
trait of its own with the few things it does (`encrypt`, `decrypt`,
`new_key`...). Nothing in the library works against that: `Client` is a
plain value, the identifiers are text (`Identifier::Id`), and keys and data
come out as bytes. What stays on the other side of the server (the keys,
their names and attributes) is KMIP's, not this library's: any other KMIP
client reads it.
