//! The common tests of crypto-agility: one for each case of
//! `tests/common/cases.txt`, under the same name in every language
//! (docs/testing.md#the-common-tests).

mod keys;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use keys::{At, active, connected, fake, over, sent};
use kmipkit::protocol::Identifier;
use kmipkit::spec::Operation;
use kmipkit::{Client, Version};
use kmipkit_agility::{
    Guard, InventoryOptions, KeyError, KeySignature, Mode, Policy, PolicyError, RenewOptions,
    SignWith, Status, VerifyOptions, certificates, renew_certificate,
};

/// The fields of each `data` line of the case `name`.
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    let list = include_str!("../../../tests/common/cases.txt");
    let found: Vec<Vec<&str>> = list
        .lines()
        .skip_while(|line| *line != format!("case {name}"))
        .skip(1)
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect();
    assert!(!found.is_empty(), "no data of {name}");
    found
}

/// The text a line has in hexadecimal.
fn text(hex: &str) -> String {
    let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    String::from_utf8((0..hex.len()).step_by(2).map(byte).collect()).unwrap()
}

#[test]
fn common_agility_inventory_as_it_is_now() {
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "a-key");
    let options = InventoryOptions::default();
    let mut inventory = guard.inventory(&mut client, options).unwrap();
    for row in rows("agility_inventory_as_it_is_now") {
        inventory.keys[0].names = vec![text(row[0])];
        let csv = inventory.csv();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2, "{csv}");
        assert!(lines[1].contains(&text(row[1])), "{csv}");
    }
}

#[test]
fn common_agility_status_that_needs_a_person() {
    for row in rows("agility_status_that_needs_a_person") {
        let read = Status::from_json(&text(row[1]));
        match row[0] {
            "refused" => assert!(read.is_err(), "{row:?}"),
            said => assert_eq!(read.unwrap().has_trouble(), said == "true", "{row:?}"),
        }
    }
}

#[test]
fn common_agility_name_with_a_zero() {
    let error = Policy::from_yaml("format: 1\nname: \"a\\0b\"\n").unwrap_err();
    assert!(matches!(error, PolicyError::Invalid(_)), "{error:?}");
    assert!(error.to_string().contains("zero character"), "{error}");
}

#[test]
fn common_agility_interval_of_a_recipe() {
    for row in rows("agility_interval_of_a_recipe") {
        let policy = Policy::from_yaml(&format!(
            "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    \
             rotate_every: {} days\n",
            row[0]
        ))
        .unwrap();
        let every = policy.recipe("dek").unwrap().rotate_every().unwrap();
        assert_eq!(every.as_secs().to_string(), row[1]);
    }
}

fn pairs(recipes: &[&str]) -> Policy {
    let recipe = |name: &&str| {
        let algorithm = if *name == "signing" {
            "ECDSA"
        } else {
            "Ed25519"
        };
        format!(
            "  {name}:\n    object_type: Key Pair\n    attributes: {{Cryptographic Algorithm: \
             {algorithm}, Cryptographic Length: 256}}\n    private_key_attributes: {{Cryptographic \
             Usage Mask: [Sign]}}\n    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}\n"
        )
    };
    let recipes: String = recipes.iter().map(recipe).collect();
    Policy::from_yaml(&format!("format: 1\nname: two\nrecipes:\n{recipes}")).unwrap()
}

#[test]
fn common_agility_two_policies_do_not_sign_together() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    guard.set_policy(pairs(&["signing", "classic"]));
    active(&mut client, &guard, "signing", "one");
    active(&mut client, &guard, "classic", "other");
    shared.0.lock().unwrap().received.clear();
    guard.set_policy(pairs(&["signing"]));
    let refreshed = guard.clone();
    let change = move |_: &fake::Shared, at: usize| {
        if at == 0 {
            refreshed.set_policy(pairs(&["classic"]));
        }
    };
    let mut client = over(&guard, At(shared.clone(), 0, change), Version::V2_1);
    let keys = [
        SignWith::new("signing", "one"),
        SignWith::new("classic", "other"),
    ];
    let error = guard.sign_dual(&mut client, &keys, b"data").unwrap_err();
    assert!(error.to_string().contains("\"classic\""), "{error}");
    let sent = sent(&shared);
    assert!(
        !sent.is_empty() && !sent.contains(&Operation::Sign),
        "{sent:?}"
    );
}

#[test]
fn common_agility_reference_stays_one() {
    let (mut client, shared, guard) = connected(Version::V3_0);
    let one = active(&mut client, &guard, "dek", "one").unique_identifier;
    let other = active(&mut client, &guard, "dek", "other").unique_identifier;
    shared.0.lock().unwrap().refers = true;
    for (reference, expected) in [(false, "given as a reference"), (true, "of one kind")] {
        let signature = |id: &Identifier, bytes: &[u8]| {
            let id = id.to_string();
            let id = if reference {
                Identifier::Reference(id)
            } else {
                Identifier::from(id)
            };
            KeySignature::new(id, bytes.to_vec())
        };
        let both = [signature(&one, b"one"), signature(&other, b"other")];
        let error = guard
            .verify_dual(&mut client, b"data", &both, VerifyOptions::default())
            .unwrap_err();
        assert!(matches!(error, KeyError::NotVerified { .. }), "{error:?}");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn common_agility_link_by_name() {
    let shared = fake::Shared::new(&[Version::V3_0]);
    let mut server = shared.0.lock().unwrap();
    server.issues = true;
    server.stock_certificates(Version::V3_0);
    (server.refers, server.links_by_name) = (true, true);
    drop(server);
    let mut client = Client::over(shared, Version::V3_0);
    let found = certificates(&mut client, Duration::ZERO, InventoryOptions::default());
    let found = found.unwrap().certificates;
    let web = found.iter().find(|one| one.names == ["web"]).unwrap();
    let mut made = Vec::new();
    for _ in 0..2 {
        let options = RenewOptions::default();
        let renewed = renew_certificate(&mut client, &web.unique_identifier, &options).unwrap();
        assert_eq!(renewed.problems, []);
        assert_eq!(renewed.created.public_key, renewed.replaced.public_key);
        assert_eq!(
            renewed.replaced.replaced_by.as_ref(),
            Some(&renewed.created.unique_identifier)
        );
        made.push(renewed.created.unique_identifier);
    }
    assert_eq!(made[0], made[1]);
}

#[test]
fn common_agility_page_of_size_zero() {
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "a-key");
    let options = InventoryOptions::default().page_size(0);
    let inventory = guard.inventory(&mut client, options).unwrap();
    assert_eq!(inventory.keys.len(), 1);
    assert_eq!(inventory.keys[0].names, ["a-key"]);
}

#[test]
fn common_agility_listener_that_throws() {
    static TOLD: AtomicUsize = AtomicUsize::new(0);
    let (_, shared, _) = connected(Version::V2_1);
    let warns = "format: 1\nname: orders\nrules:\n  - {rule: only-aes-256, field: Cryptographic \
                 Length, allow: [256]}\n";
    let guard = Guard::new(Policy::from_yaml(warns).unwrap(), Mode::Warn);
    guard.on_finding(|_| {
        TOLD.fetch_add(1, Ordering::Relaxed);
        panic!("the listener panics");
    });
    let mut client = over(&guard, shared.clone(), Version::V2_1);
    client.create_aes_key(128).send().unwrap();
    assert_eq!(TOLD.load(Ordering::Relaxed), 1);
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
}
