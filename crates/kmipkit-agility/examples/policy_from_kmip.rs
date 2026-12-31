//! Keep a policy on a KMIP server, as an *Opaque Object* found by its name,
//! and replace it: the store reads it from there, and puts the new object in
//! force at its next refresh. The program never reads the policy itself.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_from_kmip
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::client::UnreadableAttributes;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, Tag};
use kmipkit::{Client, Error};
use kmipkit_agility::{Mode, Source, Store};

/// The sample policy, whose name is changed to the object's.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

/// The *Opaque Data Type* the policies are kept with: the specification
/// defines none, so one of the extension range.
const POLICY_DATA_TYPE: u32 = 0x8000_0001;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // The client that keeps the policies on the server: in a real
    // deployment, whoever administers them.
    // An attribute it cannot read is kept as it came, so that the Name of
    // an object can be checked on any server before it is removed.
    let mut admin = common::builder()
        .unreadable_attributes(UnreadableAttributes::Keep)
        .connect()?;
    // The policy's name is the object's: unique to this run here.
    let name = common::unique_name("policy");
    // The objects of this run on the server, removed at the end.
    let mut kept = Vec::new();
    let outcome = example(&mut admin, &name, &mut kept);
    for id in &kept {
        retire_policy(&mut admin, id, &name);
    }
    outcome
}

fn example(
    admin: &mut Client,
    name: &str,
    kept: &mut Vec<Identifier>,
) -> Result<(), Box<dyn std::error::Error>> {
    let first = PAYMENTS.replace("name: payments", &format!("name: {name}"));
    let v1 = publish(admin, name, &first)?;
    kept.push(v1.clone());

    // 1. A store that reads from the server, with a client of its own; and
    //    a guard of the policy, named as the object. Without `every`, the
    //    program says when to refresh.
    let store = Store::builder(Source::kmip(|| common::builder().connect(), [name])).build();
    let guard = store.guard(Mode::Enforce)?;
    println!("the store read the policy from the object {v1}");
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    let dek = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(&mut client, "payments-dek", &dek)?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );
    common::retire(&mut client, &key.unique_identifier);

    // 2. The new version, which also refuses ChaCha20. Names are unique on
    //    a server, so the old object is removed first, then the new one
    //    added. A refresh in between finds no policy, and keeps the version
    //    in force (or refuses, with WhenUnavailable::Refuse) until the next.
    let second = first.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    retire_policy(admin, &v1, name);
    kept.retain(|id| *id != v1);
    kept.push(publish(admin, name, &second)?);
    for change in store.refresh() {
        println!("the store says of the policy: {:?}", change.kind);
    }
    match client
        .create_symmetric_key(CryptographicAlgorithm::ChaCha20, 256, KeyPurpose::Encrypt)?
        .name(common::unique_name("chacha"))
        .send()
    {
        Err(Error::Refused(reason)) => {
            println!("refused, as the new version says: {reason}");
            Ok(())
        }
        Err(other) => Err(other.into()),
        Ok(created) => {
            common::retire(&mut client, &created.unique_identifier);
            Err("the new version did not refuse ChaCha20".into())
        }
    }
}

/// Keeps `text` on the server as an *Opaque Object* named `name`.
fn publish(admin: &mut Client, name: &str, text: &str) -> Result<Identifier, Error> {
    let object = ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: POLICY_DATA_TYPE,
        opaque_data_value: text.as_bytes().to_vec().into(),
    });
    Ok(admin.register(object).name(name).send()?.unique_identifier)
}

/// Removes the object `id`, once its *Get Attributes* says it is named
/// `name`: never an object of someone else's.
fn retire_policy(admin: &mut Client, id: &Identifier, name: &str) {
    let named = admin
        .get_attributes(id)
        .attribute(Tag::Name)
        .send()
        .map(|response| {
            response
                .attributes
                .iter()
                .any(|attribute| matches!(attribute, Attribute::Name(named) if named.value == name))
        });
    match named {
        Ok(true) => common::retire(admin, id),
        Ok(false) => eprintln!("{id} is not named {name:?}: left as it is"),
        Err(error) => eprintln!("could not read the name of {id}: {error}"),
    }
}
