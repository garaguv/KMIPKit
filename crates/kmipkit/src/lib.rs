//! A client for KMIP, the OASIS Key Management Interoperability Protocol:
//! the protocol that key management servers and HSM front ends speak. A
//! program uses it to have a server create, store, hand out and use keys,
//! certificates and secrets, without writing the protocol: no tags, no TTLV,
//! no batch items.
//!
//! ```no_run
//! use kmipkit::Client;
//! use kmipkit::protocol::attributes::CryptographicParameters;
//! use kmipkit::protocol::operations::KeyPurpose;
//! use kmipkit::spec::{BlockCipherMode, CryptographicUsageMask};
//! use kmipkit::transport::tls::TlsConfig;
//!
//! // Whom to trust, and who the client is.
//! let tls = TlsConfig::new()
//!     .ca_file("ca.pem")
//!     .identity_files("client.pem", "client.key");
//! let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
//!
//! // The server makes the key and keeps it.
//! let key = client
//!     .create_aes_key(256, KeyPurpose::Encrypt).unwrap()
//!     .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
//!     .send()?
//!     .unique_identifier;
//! client.activate(&key).send()?;
//!
//! // The server encrypts with it.
//! let gcm = CryptographicParameters::new()
//!     .block_cipher_mode(BlockCipherMode::Gcm)
//!     .iv_length(96) // in bits
//!     .tag_length(16) // in bytes: GCM needs both
//!     .random_iv(true); // the server makes the IV
//! let encrypted = client
//!     .encrypt(&key, b"the data to protect")
//!     .parameters(gcm)
//!     .send()?;
//! # let _ = encrypted;
//! # Ok::<(), kmipkit::Error>(())
//! ```
//!
//! | | |
//! |---|---|
//! | KMIP | 2.0, 2.1 and 3.0 (3.0 is a draft at OASIS); not 1.x. The version is agreed with the server when connecting. |
//! | On the wire | TTLV, JSON or XML, straight over TLS (port 5696) or as HTTPS requests. TLS is OpenSSL's. |
//! | Clients | Blocking ([`Client`]) and, with the feature `tokio`, asynchronous (`kmipkit::aio`). |
//! | It is not | A KMIP server or a proxy, nor a cryptography library: the server makes and uses the keys. |
//! | State | Version 1.6.1 (the first stable release was 1.0.0); only a MAJOR version breaks a program, though [a MINOR may be stricter](https://github.com/garaguv/KMIPKit/blob/main/docs/releases.md#where-a-minor-may-be-stricter). |
//!
//! `cargo add kmipkit` (with `--features tokio` for the asynchronous
//! client) adds it from crates.io
//! ([installation](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/install.md)):
//!
//! ```toml
//! [dependencies]
//! kmipkit = "1"
//! ```
//!
//! # How every call is shaped
//!
//! 1. [`Client::builder`] takes the server's name and returns a
//!    [`ClientBuilder`](client::ClientBuilder), where everything about the
//!    connection is said once: TLS
//!    ([`TlsConfig`](transport::tls::TlsConfig)), timeouts, retries. Its
//!    `connect()` gives a [`Client`]: one connection.
//! 2. A method of [`Client`] for each operation (`create_aes_key`, `get`,
//!    `locate`, `encrypt`, `sign`...) starts a [`Call`](client::Call).
//!    Nothing is sent yet.
//! 3. More methods refine the request: `.name("backups")`,
//!    `.extractable(false)`. Those that set attributes come from the trait
//!    [`WithAttributes`](client::WithAttributes), which must be in scope.
//! 4. [`send`](client::Call::send) exchanges it and returns the response of
//!    that operation, a type of [`protocol::operations`] with the fields the
//!    specification gives it.
//!
//! When it fails, the [`Error`] says what happened, its
//! [`hint`](Error::hint) what may fix it, and its [`kind`](Error::kind)
//! which of fifteen kinds it is: what a program decides by.
//!
//! ```no_run
//! # use kmipkit::Client;
//! # fn example(client: &mut Client) {
//! if let Err(error) = client.get("an-identifier").send() {
//!     eprintln!("error: {error}");
//!     if let Some(hint) = error.hint() {
//!         eprintln!("hint: {hint}");
//!     }
//!     if error.nothing_was_sent() {
//!         // Safe to try again: the request never left.
//!     }
//! }
//! # }
//! ```
//!
//! # Where to look
//!
//! | To | Look at |
//! |---|---|
//! | Connect, and every setting of a connection | [`Client::builder`], [`ClientBuilder`](client::ClientBuilder), [`TlsConfig`](transport::tls::TlsConfig) |
//! | Find the call of an operation | The methods of [`Client`] |
//! | Set attributes on a call, or read them | [`WithAttributes`](client::WithAttributes), [`protocol::attributes`] |
//! | Read a response, a key, a certificate | [`protocol::operations`], [`ManagedObject`](protocol::objects::ManagedObject) |
//! | Handle an error | [`Error`], [`ErrorKind`], [`Error::hint`] |
//! | Take a key to AWS, Azure or Google | [`byok`] |
//! | Move the keys of a server to another | [`transfer`](mod@transfer) |
//! | Name the key of a tape, and find it by the tape | [`tape`] |
//! | Use the server from several threads | [`Pool`](client::Pool) |
//! | Use it from `async` code | `kmipkit::aio`, with the feature `tokio` |
//! | Send several requests in one message | [`Batch`](client::Batch) |
//! | Decide what is sent again after a lost connection | [`Retry`](client::Retry) |
//! | See what is sent and received | [`Call::preview`](client::Call::preview), [`ClientBuilder::trace`](client::ClientBuilder::trace), [`Event`](client::Event) |
//! | Receive what a server sends (*Put*, *Notify*) | [`s2c`], [`transport::listener`] |
//! | Talk to a server that does not follow KMIP everywhere | [`profiles`], [`Settings`](client::Settings) |
//! | Use what a product adds to KMIP | [`vendors`] |
//! | Name a tag, an enumeration value or a mask of KMIP | [`spec`] |
//!
//! # Features
//!
//! | Feature | Default | Adds |
//! |---|---|---|
//! | `tokio` | off | The asynchronous client, `kmipkit::aio`, on the tokio runtime, and the crates `tokio` and `tokio-openssl`. |
//! | `profile-files` | off | Server profiles and tables of vendors read from a file or a text while the program runs (`profiles::load_file`, `vendors::load_file`), and the crate `saphyr-parser`. |
//!
//! Building needs Rust 1.94 or later and OpenSSL with its headers.
//!
//! # What is safe
//!
//! - A [`Client`] is one connection and serves one request at a time: its
//!   calls take `&mut self`. It is `Send`. Threads share a
//!   [`Pool`](client::Pool), which is `Send + Sync`.
//! - There is nothing to close: dropping a client closes its connection.
//! - A client made by the builder opens its connection again when it is
//!   lost, and sends again only the requests that only read
//!   ([`ClientBuilder::retry`](client::ClientBuilder::retry)).
//! - Key material, passwords and the data of cryptographic operations are
//!   [`Secret`]s: overwritten in memory when dropped, and printed as
//!   `<redacted>`.
//! - The crate has `unsafe` code in one file, `src/module.rs`: the few calls
//!   to OpenSSL that the crate `openssl` does not have, for [`fips_state`],
//!   for the suite 2 of [`envelope`] and for a revocation list given as text.
//!
//! # The layers
//!
//! Most programs use [`client`] and the types it returns. The layers under
//! it are public for the programs that need them: a proxy, a test double, a
//! tool that reads messages.
//!
//! | Module | What it is |
//! |---|---|
//! | [`client`] | The client applications use: builder, calls, batches, pool, errors, trace. |
//! | `aio` | The same client without blocking, on tokio (feature `tokio`). |
//! | [`s2c`] | Answering the requests a server sends to a client. |
//! | [`profiles`] | How a connection talks to one product at one version: settings, with why. |
//! | [`vendors`] | What each vendor's product adds to KMIP, in tables of its own. |
//! | [`protocol`] | The typed model of KMIP: messages, attributes, objects, and a request and a response type per operation. No I/O. |
//! | [`transport`] | Moving encoded messages: TLS, HTTPS, and a listener. |
//! | [`codec`] | The JSON and XML encodings, and messages as text without their secrets. |
//! | [`ttlv`] | The TTLV tree and its binary encoder and decoder. |
//! | [`spec`] | Tags, enumerations and bit masks, generated from the specification. |
//! | [`version`] | The KMIP versions supported, and sets of them. |
//! | [`logging`] | The library's logs: targets, levels, and `KMIPKIT_LOG`. |
//! | [`secret`] | Values that are erased from memory when dropped. |
//!
//! # The guide
//!
//! This reference says what each item is. The guide in the repository says
//! how to do each task, starting from programs that run:
//!
//! - [The Rust guide](https://github.com/garaguv/KMIPKit/blob/main/docs/rust.md): install, the first request, and a
//!   guide per task.
//! - [Examples](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit/examples/README.md): complete programs,
//!   one per task.
//! - [Every operation and its call](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/operations.md).
//! - [Every setting](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/settings.md), and
//!   [its default and when to change it](https://github.com/garaguv/KMIPKit/blob/main/docs/configuration.md).
//! - [Diagnostics](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/diagnostics.md): hints, previews,
//!   traces, an answer that cannot be read.
//! - [Errors](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/errors.md) and
//!   [troubleshooting](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/troubleshooting.md).
//! - [What is safe](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/safety.md) and
//!   [what is stable](https://github.com/garaguv/KMIPKit/blob/main/docs/rust/stability.md).

// The tables of the payloads are read a word at a time.
#![recursion_limit = "256"]

#[cfg(feature = "tokio")]
pub mod aio;
pub mod blind_index;
pub mod byok;
pub mod client;
pub mod codec;
mod encoded;
pub mod envelope;
mod files;
mod fips;
pub mod jws;
pub mod logging;
mod module;
#[doc(hidden)]
pub mod pages;
pub mod profiles;
pub mod protocol;
pub mod s2c;
pub mod secret;
pub mod signing;
pub mod spec;
pub mod tape;
#[cfg(feature = "opentelemetry")]
pub mod telemetry;
pub mod transfer;
pub mod transport;
pub mod ttlv;
pub mod vendors;
pub mod version;

#[doc(inline)]
pub use client::{Client, DEFAULT_POOL_WAIT, Error, ErrorKind, Origin};
pub use fips::{FipsState, fips_state};
#[doc(inline)]
pub use secret::Secret;
#[doc(inline)]
pub use version::{Version, VersionSet};

/// The OpenSSL this program runs with, as OpenSSL names itself
/// (`"OpenSSL 3.5.4 30 Sep 2025"`): the one it was linked to, read at run
/// time. Whether a vulnerability of OpenSSL reaches the program is a question
/// of this version (docs/releases.md, "OpenSSL in the prebuilt libraries").
///
/// ```
/// assert!(kmipkit::openssl_version().starts_with("OpenSSL "));
/// ```
#[must_use]
pub fn openssl_version() -> &'static str {
    openssl::version::version()
}
