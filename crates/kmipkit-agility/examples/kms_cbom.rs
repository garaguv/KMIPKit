//! What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys
//! and its certificates on standard output, and on standard error the keys
//! that could not be read. It changes nothing.
//!
//! ```text
//! cargo run -p kmipkit-agility --example kms_cbom > cbom.json
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;
use std::time::Duration;

use kmipkit_agility::{InventoryOptions, certificates, inventory};

fn main() -> ExitCode {
    common::run(|client| {
        let options = InventoryOptions::default();
        let keys = inventory(client, options)?;
        for key in &keys.keys {
            if let Some(why) = &key.error {
                // What a server wrote goes to a terminal escaped (`{:?}`).
                let id = key.unique_identifier.to_string();
                eprintln!("not read: {id:?}: {why:?}");
            }
        }
        // The time is for `expiring`, which a CBOM does not say.
        let certificates = certificates(client, Duration::ZERO, options)?;
        println!("{}", keys.cbom_with(&certificates));
        Ok(())
    })
}
