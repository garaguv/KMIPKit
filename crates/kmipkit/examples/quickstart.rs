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
