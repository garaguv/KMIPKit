//! Which policies each key was made under: the guard writes them in the key
//! (*Application Specific Information*, namespace `kmipkit-agility`), the
//! program reads them back, and a *Locate* by the same text finds every key
//! made under the same versions.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_tag
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::attributes::{ApplicationSpecificInformation, Attribute, WithAttributes};
use kmipkit::spec::Tag;
use kmipkit_agility::{Guard, Mode, Policy, TAG_NAMESPACE};

const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    let policy = match Policy::from_yaml(PAYMENTS) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "policy {:?}, version {}, serial {}",
        policy.name(),
        policy.version(),
        policy.serial()
    );
    let guard = Guard::new(policy, Mode::Enforce);
    common::run(|client| {
        client.set_request_hook(guard.hook());
        let made = guard.create_key(client, "payments-dek", &common::unique_name("dek"))?;
        let key = made.unique_identifier;

        // The mark, as the server keeps it.
        let read = client
            .get_attributes(&key)
            .attribute(Tag::ApplicationSpecificInformation)
            .send()?;
        let mark = read
            .attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                Attribute::ApplicationSpecificInformation(information)
                    if information.namespace == TAG_NAMESPACE =>
                {
                    information.data
                }
                _ => None,
            });
        let Some(mark) = mark else {
            common::retire(client, &key);
            return Err(kmipkit::Error::Refused("the key has no mark".into()));
        };
        println!("{key} was made under {mark}");

        // Every key made under the same versions, by recipe.
        let found = client
            .locate()
            .application_specific_information(
                ApplicationSpecificInformation::new(TAG_NAMESPACE.to_string())
                    .with(|made| made.data = Some(mark)),
            )
            .send()?;
        println!(
            "a Locate by it finds {} key(s), {key} among them: {}",
            found.unique_identifiers.len(),
            found.unique_identifiers.contains(&key)
        );
        common::retire(client, &key);
        Ok(())
    })
}
