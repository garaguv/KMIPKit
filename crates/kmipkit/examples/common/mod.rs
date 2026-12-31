//! What every example shares: where the server is, and what to do when a
//! call fails. Not an example itself.
//!
//! The server is named with environment variables, so that the examples run
//! against any KMIP server without editing them:
//!
//! | Variable | Meaning | Default |
//! |---|---|---|
//! | `KMIP_HOST` | Host name of the server. | `localhost` |
//! | `KMIP_PORT` | Port. | 5696 |
//! | `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's |
//! | `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its key. | none |
//! | `KMIP_PROFILE` | The server's profile, its product and version (`Cosmian KMS 5.30.0`). | none: standard KMIP |
//! | `KMIP_CONNECTION` | `per-request` opens a connection for each request, for a server that closes it after each answer. | one that stays open |
//! | `KMIP_TRACE` | Set to anything to print every message exchanged. | off |
#![allow(dead_code)]

use std::env;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use kmipkit::client::{ClientBuilder, Connection};
use kmipkit::profiles::Profile;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::spec::RevocationReasonCode;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};

/// A variable of the environment, or `None` if it is not set or is empty.
pub fn variable(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

/// How to connect to the server the environment names, with its profile if
/// `KMIP_PROFILE` names one. `connect.rs` does the same step by step.
pub fn builder() -> ClientBuilder {
    match profile() {
        Some(profile) => standard_builder().profile(profile),
        None => standard_builder(),
    }
}

/// The profile `KMIP_PROFILE` names: the product, then its version.
pub fn profile() -> Option<Profile> {
    let named = variable("KMIP_PROFILE")?;
    let (product, version) = named.rsplit_once(' ').unwrap_or((&named, ""));
    Some(
        kmipkit::profiles::find(product, version)
            .unwrap_or_else(|error| panic!("KMIP_PROFILE: {error}")),
    )
}

/// How to connect to the server the environment names, without a profile
/// whatever `KMIP_PROFILE` says: standard KMIP.
pub fn standard_builder() -> ClientBuilder {
    let mut tls = TlsConfig::new();
    if let Some(ca) = variable("KMIP_CA") {
        tls = tls.ca_file(ca);
    }
    if let (Some(certificate), Some(key)) = (variable("KMIP_CERT"), variable("KMIP_KEY")) {
        tls = tls.identity_files(certificate, key);
    }
    let host = variable("KMIP_HOST").unwrap_or_else(|| "localhost".into());
    let mut builder = Client::builder(host).tls(tls);
    if let Some(port) = variable("KMIP_PORT") {
        builder = builder.port(port.parse().expect("KMIP_PORT is a number"));
    }
    match variable("KMIP_CONNECTION").as_deref() {
        None | Some("persistent") => {}
        Some("per-request") => builder = builder.connection(Connection::PerRequest),
        Some(other) => panic!("KMIP_CONNECTION is persistent or per-request, not {other}"),
    }
    if variable("KMIP_TRACE").is_some() {
        builder = builder.trace(|event| eprintln!("{event}"));
    }
    builder
}

/// Says why an example failed and, when the library knows, what may fix it.
pub fn report(error: &Error) -> ExitCode {
    eprintln!("error: {error}");
    if let Some(hint) = error.hint() {
        eprintln!("hint: {hint}");
    }
    ExitCode::FAILURE
}

/// Connects and runs an example, reporting its error if it fails.
pub fn run(example: impl FnOnce(&mut Client) -> Result<(), Error>) -> ExitCode {
    match builder()
        .connect()
        .and_then(|mut client| example(&mut client))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => report(&error),
    }
}

/// The error of an answer that says "success" and leaves out what was asked.
/// It is returned, and not a panic: the example then still removes its keys.
pub fn missing(what: &str) -> Error {
    Error::UnexpectedResponse(format!("the server did not return {what}"))
}

/// Removes an object from the server whatever state it is in, so that an
/// example leaves nothing behind: `Client::retire` revokes it if it is
/// Active, then destroys it. `key_lifecycle.rs` shows the steps one by one.
/// If the server refuses that, it is asked again without a reason, which KMIP
/// 3.0 lets a *Deactivate* leave out.
pub fn retire(client: &mut Client, id: &Identifier) {
    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    if let Err(error) = client.retire(id, reason).send() {
        let _ = client.deactivate(id).send();
        if client.destroy(id).send().is_ok() {
            return;
        }
        eprintln!("could not destroy {id}: {error}");
    }
}

/// A name no other run of the examples uses.
pub fn unique_name(what: &str) -> String {
    format!("kmipkit-example-{what}-{}", std::process::id())
}

/// Puts `text` in `file` of the folder as a whole: written apart, then
/// renamed over the old one, so that nobody reads half of it. Windows refuses
/// that while someone reads the old one: it is tried again for a second.
pub fn replace(folder: &Path, file: &str, text: &str) -> std::io::Result<()> {
    let temporary = folder.join(format!(".{file}.new"));
    std::fs::write(&temporary, text)?;
    for _ in 0..100 {
        if std::fs::rename(&temporary, folder.join(file)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::rename(&temporary, folder.join(file))
}
