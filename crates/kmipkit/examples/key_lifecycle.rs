//! The life of a key: create it, find it by name, put it in use, rotate it,
//! retire it and destroy it.
//!
//! A key on a KMIP server has a *state*. It is created Pre-Active (nobody
//! can use it yet), becomes Active, and must be Deactivated or
//! Compromised before it can be destroyed (with *Revoke*; in KMIP 3.0, which
//! makes it Compromised, with *Deactivate*): KMIP has the server enforce the
//! order, which not every server does every time. Doing it first works with
//! all of them.
//!
//! ```text
//! cargo run --example key_lifecycle
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, RevocationReason};
use kmipkit::spec::{CryptographicUsageMask, RevocationReasonCode, Tag};
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(|client| {
        let mut made = Vec::new();
        let result = example(client, &mut made);
        // Only what a failure left behind.
        for key in &made {
            common::retire(client, key);
        }
        result
    })
}

fn example(client: &mut Client, made: &mut Vec<Identifier>) -> Result<(), Error> {
    // 1. Create. The server makes the key; it never has to leave it. The
    //    usage mask says what the key may do, and the server refuses the
    //    rest.
    let name = common::unique_name("lifecycle");
    let created = client
        .create_aes_key(256)
        .name(&name)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()?;
    let key = created.unique_identifier;
    made.push(key.clone());
    println!("created {key}");

    // 2. Find it again. A program usually keeps the name, not the
    //    identifier the server chose.
    let found = client.locate().name(&name).send()?;
    for id in &found.unique_identifiers {
        println!("found by name: {id}");
    }

    // 3. Activate: from now on the key can be used.
    client.activate(&key).send()?;
    print_state(client, &key)?;

    // 4. Rotate: a new key with the same attributes replaces this one. The
    //    server links the two, so the old one can still decrypt old data.
    let rotated = client.re_key(&key).send()?.unique_identifier;
    made.push(rotated.clone());
    println!("rotated: {key} is replaced by {rotated}");

    // 5. Retire both. KMIP does not let an Active key be destroyed: it is
    //    revoked first (in 3.0, deactivated), saying why. Some servers leave
    //    the old key Deactivated after the Re-key (Cosmian KMS 5.30.0 does), and
    //    the new one may not be Active yet, so `retire` reads
    //    the state (Get Attributes), does that only if the key is Active,
    //    and then destroys it (Destroy).
    for id in [&key, &rotated] {
        let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation)
            .message("the example is over");
        client.retire(id, reason).send()?;
        println!("destroyed {id}");
        made.retain(|left| left != id);
    }
    Ok(())
}

fn print_state(client: &mut Client, key: &Identifier) -> Result<(), Error> {
    // Ask for the attributes wanted, by tag; without any, the server
    // returns all of them.
    let read = client.get_attributes(key).attribute(Tag::State).send()?;
    for attribute in read.attributes {
        if let Attribute::State(state) = attribute {
            println!("state: {state}");
        }
    }
    Ok(())
}
