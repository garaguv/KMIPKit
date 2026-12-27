//! A setting of a program that comes from the KMS: the configuration has the
//! name of the secret (`name=database-password`) and the program reads its
//! value once, when it starts. If it cannot be read, the program does not
//! start.
//!
//! Copy `secret`. The rest registers a secret to read, and destroys it at the
//! end. `docs/config-secrets.md` says what to look after.
//!
//! ```text
//! cargo run --example config_secret
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::spec::{SecretDataType, State, Tag};
use kmipkit::{Client, Error};

/// The text of the secret that `reference` names: `name=NAME`, or a Unique
/// Identifier. It fails if there is not exactly one, if it was revoked, if its
/// state cannot be read, if it is empty or if it is not text; no error has the
/// value.
pub fn secret(client: &mut Client, reference: &str) -> Result<String, Box<dyn std::error::Error>> {
    let failed = |why: &dyn std::fmt::Display| format!("{reference}: {why}");
    let id = match reference.strip_prefix("name=") {
        Some(name) => {
            let found = client.locate().name(name).send();
            let found = found.map_err(|error| failed(&error))?;
            // A server may give the first alone, and say how many there are.
            let more = found.located_items.filter(|&count| count > 1);
            let ([id], None) = (&found.unique_identifiers[..], more) else {
                let count = found.unique_identifiers.len();
                let count = more.map_or(count, |all| count.max(all as usize));
                return Err(failed(&format!("the KMS has {count} objects with that name")).into());
            };
            id.clone()
        }
        None => Identifier::from(reference),
    };
    let read = client.get_attributes(&id).attribute(Tag::State).send();
    let read = read.map_err(|error| failed(&error))?;
    // Set apart, and not an error, with UnreadableAttributes::Keep or a profile that has it.
    if read
        .unread_attributes
        .iter()
        .any(|item| item.tag == Tag::State)
    {
        return Err(failed(&"its state cannot be read").into());
    }
    let revoked = |attribute: &Attribute| {
        matches!(attribute, Attribute::State(state)
            if *state != State::PreActive && *state != State::Active)
    };
    if read.attributes.iter().any(revoked) {
        return Err(failed(&"it was revoked or destroyed").into());
    }
    let got = client.get(&id).send().map_err(|error| failed(&error))?;
    let ManagedObject::SecretData(_) = &got.object else {
        return Err(failed(&"it is not a Secret Data").into());
    };
    match got.object.key_bytes().map(std::str::from_utf8) {
        None => Err(failed(&"the KMS did not give its bytes").into()),
        Some(Err(_)) => Err(failed(&"it is not text in UTF-8").into()),
        Some(Ok("")) => Err(failed(&"it is empty").into()),
        Some(Ok(text)) => Ok(text.to_string()),
    }
}

fn main() -> ExitCode {
    common::run(|client| {
        let name = common::unique_name("database-password");
        let password = KeyBlock::opaque(b"correct horse".to_vec());
        let password = SecretData::new(SecretDataType::Password, password);
        let registered = client
            .register(ManagedObject::SecretData(password))
            .name(&name)
            .send()?
            .unique_identifier;
        let result = example(client, &name);
        common::retire(client, &registered);
        result
    })
}

fn example(client: &mut Client, name: &str) -> Result<(), Error> {
    let password = secret(client, &format!("name={name}"))
        .map_err(|error| Error::UnexpectedResponse(error.to_string()))?;
    println!("a password of {} characters", password.len());
    match secret(client, &format!("name={name}-of-another-program")) {
        Ok(_) => return Err(common::missing("an error for a secret that is not there")),
        Err(error) => println!("without it the program would not start: {error}"),
    }
    Ok(())
}
