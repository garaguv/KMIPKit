//! Talk to two servers that need different things, with the same code.
//!
//! Each server gets its own builder; one of them a server profile, the
//! settings the library keeps for a product at a version (masks written as
//! numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0).
//! The code that uses them never asks which server it talks to. One request
//! then says something of its own, before what its connection says. Each
//! server is also asked which product it is, and which profile there is for
//! it: only a suggestion, which the program prints.
//!
//! ```text
//! KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
//!     cargo run --example profiles
//! ```
//!
//! The first server is the one `KMIP_HOST`, `KMIP_PORT`... name, taken as
//! one that follows KMIP. The second is on the same host, at
//! `KMIP_PROFILE_PORT` (the same port if not set; with `KMIP_PROFILE_HTTPS`
//! set, in HTTPS and JSON), with the profile `KMIP_PROFILE` names: the
//! product and its version (Cosmian KMS 5.30.0 if not set). With the
//! feature `profile-files`, `KMIP_PROFILE_FILE` is a profile to load first
//! (docs/profiles/format.md), which `KMIP_PROFILE` can then name.

mod common;

use std::process::ExitCode;

use kmipkit::client::{ClientBuilder, UnreadableAttributes};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::KeyFormatType;
use kmipkit::transport::Encoding;
use kmipkit::{Client, Error, profiles};

fn main() -> ExitCode {
    let servers = match servers() {
        Ok(servers) => servers,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    for (name, builder) in servers {
        println!("{name}:");
        let used = builder.connect().and_then(|mut client| {
            // What the server says it is, and its profile: the program
            // decides whether to use it.
            println!("  {}", client.detect_profile()?);
            example(&mut client)
        });
        if let Err(error) = used {
            return common::report(&error);
        }
    }
    ExitCode::SUCCESS
}

/// Each server, by what the program calls it, with its builder.
fn servers() -> Result<Vec<(String, ClientBuilder)>, profiles::Error> {
    let named = common::variable("KMIP_PROFILE").unwrap_or_else(|| "Cosmian KMS 5.30.0".into());
    let (product, version) = named.rsplit_once(' ').unwrap_or(("", &named));
    // A profile the library does not have, from a file.
    #[cfg(feature = "profile-files")]
    if let Some(path) = common::variable("KMIP_PROFILE_FILE") {
        profiles::load_file(&path)?;
    }
    // A profile the library does not have, or a version it was not prepared
    // for, is an error here, before anything is sent: its message names the
    // versions the library knows.
    let profile = profiles::find(product, version)?;
    let mut profiled = common::standard_builder().profile(profile);
    if let Some(port) = common::variable("KMIP_PROFILE_PORT") {
        profiled = profiled.port(port.parse().expect("KMIP_PROFILE_PORT is a number"));
    }
    if common::variable("KMIP_PROFILE_HTTPS").is_some() {
        profiled = profiled.https().encoding(Encoding::Json);
    }
    Ok(vec![
        ("the standard".into(), common::standard_builder()),
        (profile.to_string(), profiled),
    ])
}

/// The same work, whatever the server: create a key, read it back, destroy
/// it.
fn example(client: &mut Client) -> Result<(), Error> {
    let key = client
        .create_aes_key(256, KeyPurpose::Encrypt)?
        .name(common::unique_name("profiles"))
        .send()?
        .unique_identifier;
    // One request may say more than its connection: this one keeps apart
    // the attributes of the answer it cannot read, instead of failing
    // (`UnreadableAttributes::Keep`), whatever the server's profile says.
    let got = client
        .get(&key)
        .key_format(KeyFormatType::Raw)
        .unreadable_attributes(UnreadableAttributes::Keep)
        .send();
    // The key goes whatever the answer was.
    common::retire(client, &key);
    let bits = 8 * got?.object.key_bytes().map_or(0, <[u8]>::len);
    println!("  created a key of {bits} bits and read it back");
    Ok(())
}
