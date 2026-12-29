//! Be the end a KMIP server sends requests to: accept the connections it
//! opens and answer its *Put*, *Notify*, *Query* and *Discover Versions*.
//!
//! A server pushes objects (*Put*) and tells that attributes changed
//! (*Notify*) to clients that listen for it. The program says what to do
//! with those two; the library answers the rest and writes the responses.
//!
//! ```text
//! KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
//!     cargo run --example listener
//! ```
//!
//! | Variable | Meaning | Default |
//! |---|---|---|
//! | `KMIP_LISTEN` | Address and port to listen on. | `127.0.0.1:5696` |
//! | `KMIP_CERT`, `KMIP_KEY` | PEM files with the certificate this end presents and its key. Required. | |
//! | `KMIP_CA` | PEM file with the authority that signed the certificates of the servers to accept. Required. | |
//! | `KMIP_SERVER_NAME` | The name their certificate must be for. | any certificate of that authority |
//!
//! It runs until it is stopped.

use std::env;
use std::process::ExitCode;

use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{self, Handler, Refusal};
use kmipkit::spec::Enumeration;
use kmipkit::transport;
use kmipkit::transport::listener::{self, Listener, ListenerConfig};

/// What this program does with what a server sends: it prints it. A real
/// one would store the object, or drop its copy of what changed.
struct Print;

impl Handler for Print {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        // `put.object` holds the key material; it is erased from memory
        // when `put` is dropped. Returning `Ok` tells the server we have it.
        let bytes = put.object.key_bytes().map_or(0, <[u8]>::len);
        println!(
            "put: {} ({}, {}, {bytes} bytes of key)",
            put.unique_identifier,
            put.put_function,
            put.object.object_type().name()
        );
        Ok(())
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        let changed = notification
            .attributes
            .map_or(0, |attributes| attributes.len());
        println!(
            "notify: {} ({changed} attributes changed, {} deleted)",
            notification.unique_identifier,
            notification.deleted_attributes.len()
        );
        Ok(())
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), transport::Error> {
    let variable = |name: &str| {
        env::var(name).map_err(|_| transport::Error::Configuration(format!("{name} is not set")))
    };
    let address = env::var("KMIP_LISTEN").unwrap_or_else(|_| "127.0.0.1:5696".into());

    // Like any TLS server, the listener presents a certificate. It accepts
    // only servers whose own certificate is signed by the authority given and,
    // if that authority signs others too, is for the name of the server: what
    // arrives here is key material to trust.
    let mut config = ListenerConfig::new()
        .identity_files(variable("KMIP_CERT")?, variable("KMIP_KEY")?)
        .ca_file(variable("KMIP_CA")?);
    if let Ok(name) = env::var("KMIP_SERVER_NAME") {
        config = config.server_name(name);
    }
    let listener = Listener::bind(address, &config)?;
    println!("listening on {}", listener.local_addr()?);

    let mut handler = Print;
    loop {
        let mut connection = match listener.accept() {
            Ok(connection) => connection,
            // Nobody connected in the accept timeout (5 minutes unless told
            // otherwise): not a failure, accept again.
            Err(error) if listener::is_accept_timeout(&error) => continue,
            // A peer that was not accepted: the listener is still usable.
            Err(transport::Error::Handshake(reason)) => {
                eprintln!("not accepted: {reason}");
                continue;
            }
            // `listener.close()`, from another thread, ends the loop here.
            // Nothing in this program closes it: it runs until stopped.
            Err(transport::Error::ListenerClosed) => return Ok(()),
            Err(error) => return Err(error),
        };
        println!("connection from {}", connection.peer_addr()?);
        // Answers every request until the server closes the connection.
        match s2c::serve(&mut connection, &mut handler) {
            Ok(end) => println!("the connection ended: {end:?}"),
            Err(error) => eprintln!("the connection failed: {error}"),
        }
    }
}
