//! A key asked for by its name, rotated, and the inventory: the program
//! keeps the identifier of the key with what it encrypts, so what was
//! encrypted before the rotation is still read. It destroys at the end only
//! the two keys it made.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_rotate
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, Enumeration, State};
use kmipkit::{Client, Error};
use kmipkit_agility::{Guard, InventoryOptions, Mode, Policy, RotateOptions, RulesToday};

const ORDERS: &str = "format: 1
name: orders
recipes:
  orders-dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: aes-only
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Algorithm
    allow: AES
";

fn main() -> ExitCode {
    let policy = match Policy::from_yaml(ORDERS) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(policy, Mode::Enforce);
    common::run(|client| {
        client.set_request_hook(guard.hook());
        let name = common::unique_name("orders");
        let made = guard.create_key(client, "orders-dek", &name)?;
        let mut mine = vec![made.unique_identifier];
        let result = example(&guard, client, &name, &mut mine);
        for key in &mine {
            common::retire(client, key);
        }
        result
    })
}

fn example(
    guard: &Guard,
    client: &mut Client,
    name: &str,
    mine: &mut Vec<Identifier>,
) -> Result<(), Error> {
    // A key is made Pre-Active: the program activates it, once.
    client.activate(&mine[0]).send()?;

    // The key in use, by its name. What is kept is the identifier of the
    // key with the data, not the name: the name will lead to another key.
    let key = guard.key(client, name)?;
    let order = b"order 1: 3 pens";
    let gcm = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        iv_length: Some(96),  // in bits
        tag_length: Some(16), // in bytes: GCM needs both
        ..CryptographicParameters::default()
    };
    // To encrypt, the server makes the IV, and returns it.
    let random_iv = CryptographicParameters {
        random_iv: Some(true),
        ..gcm.clone()
    };
    let encrypted = client
        .encrypt(&key, &order[..])
        .parameters(random_iv)
        .send()?;

    // Just made, it is not due: nothing happens.
    let options = RotateOptions::default();
    let due = guard.rotate_if_due(client, "orders-dek", name, options)?;
    println!("rotated because it was due: {}", due.is_some());
    mine.extend(due.map(|rotated| rotated.created.unique_identifier));

    // New material now, whatever its age.
    let rotated = guard.rotate(client, "orders-dek", name, options)?;
    mine.push(rotated.created.unique_identifier.clone());
    let state = |state: Option<State>| state.map_or("not known", State::name);
    println!(
        "rotated: the new key is {}, the old one {}",
        state(rotated.state),
        state(rotated.replaced_state)
    );
    // The new key was made all the same: whether the program can go on with
    // it depends on the kind of each problem.
    for problem in &rotated.problems {
        println!("problem: {:?}: {problem}", problem.kind);
    }
    let in_use = guard.key(client, name)?;
    println!(
        "the name leads to the new key: {}",
        in_use == rotated.created.unique_identifier
    );

    // With the identifier kept, what the old key encrypted is still read.
    let data = encrypted.data.unwrap_or_default().to_vec();
    let mut decrypt = client.decrypt(&key, data).parameters(gcm);
    if let (Some(iv), Some(tag)) = (
        encrypted.iv_counter_nonce,
        encrypted.authenticated_encryption_tag,
    ) {
        decrypt = decrypt.iv(iv).tag(tag);
    }
    let read = decrypt.send()?.data.unwrap_or_default();
    println!("the old order is read: {}", read[..] == order[..]);

    // Every key this client can see; shown, only those of this example. A
    // name comes from the server: it is printed escaped.
    let inventory = guard.inventory(client, InventoryOptions::default())?;
    println!("every page was read: {}", inventory.complete);
    for key in &inventory.keys {
        if !mine.contains(&key.unique_identifier) {
            continue;
        }
        let today = match &key.today {
            RulesToday::Allowed => "allowed today".to_string(),
            RulesToday::Refused { rule, message, .. } => format!("refused by {rule}: {message}"),
            other => format!("{other:?}"),
        };
        println!(
            "{}, {}: made under {:?}, {today}, due: {:?}",
            if key.names.is_empty() {
                "the old key"
            } else {
                "the new key"
            },
            state(key.state),
            key.made_under,
            key.due
        );
    }
    // The same inventory as a CycloneDX CBOM, for tools that read one.
    let cbom = inventory.cbom();
    println!(
        "the CBOM is CycloneDX 1.6: {}",
        cbom.contains("\"specVersion\": \"1.6\"")
    );
    Ok(())
}
