//! The function that a program copies to read a secret of its configuration
//! (docs/rust/keys.md#a-secret-for-the-programs-settings).

#[allow(dead_code)]
#[path = "../examples/config_secret.rs"]
mod config_secret;
mod fake;

use config_secret::secret;
use fake::Shared;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{RevocationReasonCode, SecretDataType, Tag};
use kmipkit::{Client, Version};

fn password(client: &mut Client, name: &str, value: &[u8]) -> String {
    let value = SecretData::new(SecretDataType::Password, KeyBlock::opaque(value.to_vec()));
    let made = client.register(ManagedObject::SecretData(value)).name(name);
    made.send().unwrap().unique_identifier.to_string()
}

#[test]
fn a_secret_is_read_and_what_is_not_one_is_refused() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    shared.0.lock().unwrap().sends_unreadable_attribute = false;

    let good = password(&mut client, "good", "contraseña".as_bytes());
    assert_eq!(secret(&mut client, "name=good").unwrap(), "contraseña");
    assert_eq!(secret(&mut client, &good).unwrap(), "contraseña");
    client.activate(good.as_str()).send().unwrap();
    assert_eq!(secret(&mut client, "name=good").unwrap(), "contraseña");

    password(&mut client, "empty", b"");
    password(&mut client, "binary", b"hidden\xff");
    // Two of one name, as a server that is not strict lets there be.
    shared.0.lock().unwrap().repeats_names = true;
    password(&mut client, "two", b"hidden");
    password(&mut client, "two", b"hidden");
    let key = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("key")
        .send()
        .unwrap();
    let revoked = password(&mut client, "revoked", b"hidden");
    client.activate(revoked.as_str()).send().unwrap();
    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.revoke(revoked.as_str(), reason).send().unwrap();
    for (reference, why) in [
        ("name=empty", "it is empty"),
        ("name=binary", "it is not text in UTF-8"),
        ("name=two", "the KMS has 2 objects with that name"),
        ("name=none", "the KMS has 0 objects with that name"),
        ("name=revoked", "it was revoked or destroyed"),
        (&revoked, "it was revoked or destroyed"),
        ("name=key", "it is not a Secret Data"),
    ] {
        let error = secret(&mut client, reference).unwrap_err().to_string();
        assert_eq!(error, format!("{reference}: {why}"));
    }
    drop(key);
    // The first alone, and how many there are.
    shared.0.lock().unwrap().longest_page = 1;
    let error = secret(&mut client, "name=two").unwrap_err().to_string();
    assert_eq!(error, "name=two: the KMS has 2 objects with that name");
    assert_eq!(secret(&mut client, "name=good").unwrap(), "contraseña");

    // A State that is not one: an error of the answer, or set apart.
    shared.0.lock().unwrap().garbles = vec![Tag::State];
    let error = secret(&mut client, "name=good").unwrap_err().to_string();
    assert!(error.starts_with("name=good: "), "{error}");
}

/// The page has the function as the example has it.
#[test]
fn the_page_has_the_function() {
    let page = include_str!("../../../docs/rust/keys.md").replace("\r\n", "\n");
    let example = include_str!("../examples/config_secret.rs").replace("\r\n", "\n");
    let from = example.find("/// The text of the secret").unwrap();
    let to = example.find("fn main()").unwrap();
    assert!(page.contains(example[from..to].trim_end()));
}
