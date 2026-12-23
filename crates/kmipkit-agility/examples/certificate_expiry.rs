//! The certificates of the server that end within 30 days and, if one is
//! named, its renewal for the same key pair. Without an argument it changes
//! nothing. No policy is needed.
//!
//! ```text
//! cargo run -p kmipkit-agility --example certificate_expiry -- [IDENTIFIER]
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;
use std::time::Duration;

use kmipkit::{Client, Error};
use kmipkit_agility::{InventoryOptions, RenewOptions, certificates, renew_certificate};

const DAY: u64 = 86_400;

fn main() -> ExitCode {
    common::run(|client| match std::env::args().nth(1) {
        Some(id) => renew(client, &id),
        None => expiring(client),
    })
}

fn expiring(client: &mut Client) -> Result<(), Error> {
    let within = Duration::from_secs(30 * DAY);
    let found = certificates(client, within, InventoryOptions::default())?;
    if !found.complete {
        println!("the server did not give every certificate it says it has");
    }
    for one in &found.certificates {
        // What a server wrote goes to a terminal escaped (`{:?}`).
        let (id, subject) = (one.unique_identifier.to_string(), &one.subject);
        match one.expiring {
            Some(true) => println!("expires: {id:?}, {subject:?}, at {:?}", one.not_after),
            Some(false) => {}
            // Not a no: somebody has to look at it.
            None => println!("not known: {id:?}: {:?}", one.error),
        }
    }
    Ok(())
}

fn renew(client: &mut Client, id: &str) -> Result<(), Error> {
    // Of a new key: RenewOptions::public_key, or certificate_request.
    let renewed = renew_certificate(client, id, &RenewOptions::default())?;
    println!(
        "renewed: {:?} replaces {id:?}",
        renewed.created.unique_identifier.to_string()
    );
    for problem in &renewed.problems {
        println!("look at it before you install it: {:?}", problem.message);
    }
    // The old one is still in the server, and Active: revoke it once the new
    // one is installed everywhere.
    Ok(())
}
