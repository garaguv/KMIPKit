//! A guard on a client, against the fake server of the library's tests:
//! keys made by recipe, fields filled in on the wire, and refusals that
//! send nothing.

#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;

use fake::Shared;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, Tag};
use kmipkit::ttlv::Value;
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{Guard, Mode, Policy};

const POLICY: &str = "\
format: 1
name: payments
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  payments-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: ECDSA
      Cryptographic Length: 256
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
rules:
  - rule: no-des
    operations: [Create, Register]
    field: Cryptographic Algorithm
    deny: [DES, 3DES]
  - rule: group
    operations: [Create, Create Key Pair]
    names: [payments-*]
    field: Object Group
    fill: payments
";

fn client(version: Version) -> (Client, Shared, Guard) {
    let guard = Guard::new(Policy::from_yaml(POLICY).unwrap(), Mode::Enforce);
    let shared = Shared::new(&[version]);
    let mut client = Client::over(shared.clone(), version);
    client.set_request_hook(guard.hook());
    (client, shared, guard)
}

/// The last request the server received, as text.
fn last_request(shared: &Shared) -> String {
    let server = shared.0.lock().unwrap();
    format!("{:?}", server.received.last().unwrap())
}

#[test]
fn a_key_is_made_as_its_recipe_says_with_the_fields_the_rules_fill_in() {
    for &version in Version::ALL {
        let (mut client, shared, guard) = client(version);
        let created = guard
            .create_key(&mut client, "payments-dek", "payments-2026")
            .unwrap();
        assert_eq!(created.public_key, None);

        // What the server received: the recipe's attributes, the name, and
        // the group the rule `group` filled in.
        let shown = last_request(&shared);
        assert!(
            shown.contains("CryptographicAlgorithm: Enumeration(AES)"),
            "{version}: {shown}"
        );
        assert!(
            shown.contains("CryptographicLength: Integer(256)"),
            "{version}: {shown}"
        );
        assert!(shown.contains("payments-2026"), "{version}: {shown}");
        // KMIP 3.0 has no Object Group: the rule does not apply there.
        let grouped = shown.contains("ObjectGroup: TextString(\"payments\")");
        assert_eq!(grouped, version != Version::V3_0, "{version}: {shown}");
        assert_eq!(shared.0.lock().unwrap().stored(), 1);
    }
}

#[test]
fn a_key_pair_is_asked_for_as_its_recipe_says() {
    let (mut client, shared, guard) = client(Version::V2_1);
    // The fake server does not make key pairs: what matters is what it was
    // asked for.
    let error = guard
        .create_key(&mut client, "payments-signing", "payments-signing-2026")
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Create Key Pair is not supported"),
        "{error}"
    );
    let sent = last_request(&shared);
    for expected in [
        "CreateKeyPair",
        "CommonAttributes",
        "TextString(\"payments\")",
    ] {
        assert!(sent.contains(expected), "{expected} in {sent}");
    }
    // Each key its own name, in its own attributes; none in the common ones.
    let server = shared.0.lock().unwrap();
    let payload = &server.received.last().unwrap().batch_items[0].payload;
    let part = |tag: Tag| {
        format!(
            "{:?}",
            payload
                .iter()
                .find(|item| item.tag.known() == Some(tag))
                .unwrap()
        )
    };
    let common = part(Tag::CommonAttributes);
    assert!(!common.contains("payments-signing-2026"), "{common}");
    // The mark of the policies goes in the common ones, with the recipe.
    assert!(common.contains("kmipkit-agility"), "{common}");
    assert!(
        common.contains("\\\"recipe\\\":\\\"payments-signing\\\""),
        "{common}"
    );
    assert!(part(Tag::PrivateKeyAttributes).contains("\"payments-signing-2026\""));
    assert!(part(Tag::PublicKeyAttributes).contains("\"payments-signing-2026-public\""));
}

#[test]
fn a_request_the_policy_refuses_is_not_sent() {
    let (mut client, shared, _guard) = client(Version::V2_1);
    let error = client
        .create_symmetric_key(CryptographicAlgorithm::Des, 64, KeyPurpose::Encrypt)
        .unwrap()
        .name("legacy")
        .send()
        .unwrap_err();
    let Error::Refused(reason) = &error else {
        panic!("expected a refusal, got {error:?}");
    };
    assert_eq!(
        reason,
        "policy \"payments\", rule \"no-des\": Cryptographic Algorithm DES is denied"
    );
    assert!(error.nothing_was_sent());
    assert!(shared.0.lock().unwrap().received.is_empty());
}

#[test]
fn a_recipe_the_policy_does_not_have_is_refused() {
    let (mut client, shared, guard) = client(Version::V2_1);
    let error = guard
        .create_key(&mut client, "payments-kek", "x")
        .unwrap_err();
    assert!(
        matches!(&error, Error::Refused(reason) if reason == "no policy in force (\"payments\") has a recipe \"payments-kek\""),
        "{error:?}"
    );
    assert!(shared.0.lock().unwrap().received.is_empty());
}

#[test]
fn an_attribute_the_version_does_not_have_fails_before_anything_is_sent() {
    let policy = "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: AES\n      Cryptographic Length: 256\n      Rotate Automatic: true\n";
    let guard = Guard::new(Policy::from_yaml(policy).unwrap(), Mode::Enforce);
    let shared = Shared::new(&[Version::V2_0]);
    let mut client = Client::over(shared.clone(), Version::V2_0);
    let error = guard.create_key(&mut client, "k", "x").unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    assert!(error.to_string().contains("Rotate Automatic"), "{error}");
    assert!(shared.0.lock().unwrap().received.is_empty());
}

#[test]
fn the_fields_filled_in_are_on_the_wire() {
    let (mut client, shared, _guard) = client(Version::V2_1);
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("payments-x")
        .send()
        .unwrap();
    let server = shared.0.lock().unwrap();
    let sent = &server.received[0].batch_items[0].payload;
    let Value::Structure(attributes) = &sent[1].value else {
        panic!("the attributes are a structure");
    };
    assert!(
        attributes
            .iter()
            .any(|item| item.tag.known() == Some(Tag::ObjectGroup))
    );
}
