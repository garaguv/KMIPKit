//! The asynchronous client, on the tokio runtime.
//!
//! It needs the feature `tokio`:
//!
//! ```toml
//! kmipkit = { version = "1", features = ["tokio"] }
//! ```
//!
//! (`cargo add kmipkit --features tokio` writes it.)
//!
//! It is the client of [`client`](crate::client) with `.await` after
//! `send()`, and nothing else changes: the same builder and options, the
//! same call for each operation, the same requests, responses and
//! [`Error`](crate::Error).
//!
//! ```no_run
//! # async fn example() -> Result<(), kmipkit::Error> {
//! use kmipkit::aio::Client;
//! use kmipkit::protocol::operations::KeyPurpose;
//! use kmipkit::spec::CryptographicUsageMask;
//! use kmipkit::transport::tls::TlsConfig;
//!
//! let tls = TlsConfig::new()
//!     .ca_file("ca.pem")
//!     .identity_files("client-cert.pem", "client-key.pem");
//! let mut client = Client::builder("kms.example.com")
//!     .tls(tls)
//!     .connect_async()
//!     .await?;
//!
//! let created = client
//!     .create_aes_key(256, KeyPurpose::Encrypt)?
//!     .name("backups")
//!     .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
//!     .send()
//!     .await?;
//! let key = client.get(&created.unique_identifier).send().await?;
//! assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
//! client.destroy(&created.unique_identifier).send().await?;
//! # Ok(())
//! # }
//! ```
//!
//! What is the same because it is the same code: every method that starts a
//! call (`create_aes_key`, `get`, `encrypt`...) and every method that
//! refines one, batches ([`Client::batch`]), the negotiation of the KMIP
//! version, the checks before sending (`validate`, `preview`), reconnection
//! and [`Retry`](crate::client::Retry) with their rules, connections per
//! request, the trace, and the reading of responses. Only carrying the
//! bytes is different ([`AsyncTransport`]), over the same TLS (OpenSSL) and
//! HTTPS, in TTLV, JSON or XML.
//!
//! A client is one connection and serves one request at a time: a call
//! borrows it until its response arrives. Tasks that talk to the server at
//! once share a [`Pool`], whose waiting does not block a thread.
//!
//! Dropping the future of a call before it ends (a `select!`, a timeout
//! around it) leaves the connection in the middle of an exchange: the next
//! call on that client fails, and a client made by the builder then opens
//! another connection. Whether the server performed the request that was
//! abandoned is not known, as with any lost connection. To limit how long a
//! call may take, prefer the timeout of
//! [`TlsConfig`](crate::transport::tls::TlsConfig).
//!
//! Not here yet: answering the requests a server sends
//! ([`Client::serve`](crate::Client::serve) and [`s2c`](crate::s2c)), which
//! only the synchronous client does.

pub use crate::client::aio::{Client, Pool, PooledClient};
pub use crate::transport::aio::{
    AsyncHttpsTransport, AsyncTlsTransport, AsyncTransport, Closing, Exchange,
};
