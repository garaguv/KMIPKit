//! The inventory (decision 0039), against the fake server of the library's
//! tests: each key against the policies in force, every page of a server,
//! and nothing taken for right that could not be read.

mod common;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;

use std::io;

use fake::{FakeServer, Shared};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    ApplicationSpecificInformation, Attribute, CryptographicParameters,
};
use kmipkit::protocol::message::{ResponseBatchItem, ResponseHeader, ResponseMessage};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::{AddAttributeRequest, KeyPurpose, SetAttributeRequest};
use kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, ObjectType, Operation, SecretDataType, State, Tag,
};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Guard, Inventory, InventoryKey, InventoryOptions, MadeUnder, Mode, Policy, RotateOptions,
    RulesToday, Source, Store, TAG_NAMESPACE, inventory,
};

const RECIPES: &str = "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256, Cryptographic Usage Mask: [Encrypt, Decrypt]}
  signing:
    object_type: Key Pair
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: Sign}
    public_key_attributes: {Cryptographic Usage Mask: Verify}
";

/// A guard of the recipes and `rules`.
fn policy(rules: &str) -> Policy {
    Policy::from_yaml(&format!("{RECIPES}{rules}")).unwrap()
}

fn connected(version: Version) -> (Client, Shared, Guard) {
    let guard = Guard::new(policy(""), Mode::Enforce);
    let shared = Shared::new(&[version]);
    shared.0.lock().unwrap().certifies = true; // answers Create Key Pair
    let mut client = Client::over(shared.clone(), version);
    client.set_request_hook(guard.hook());
    (client, shared, guard)
}

fn add(client: &mut Client, id: &Identifier, new_attribute: Attribute) {
    client
        .send(
            &AddAttributeRequest::new(new_attribute)
                .with(|made| made.unique_identifier = Some(id.clone())),
        )
        .unwrap();
}

/// An Active key `name` of the recipe `recipe`, made at `date`.
fn active(client: &mut Client, guard: &Guard, recipe: &str, name: &str, date: i64) -> Identifier {
    let made = guard.create_key(client, recipe, name).unwrap();
    for id in std::iter::once(&made.unique_identifier).chain(&made.public_key) {
        client.activate(id).send().unwrap();
        let new_attribute = Attribute::InitialDate(date);
        client
            .send(
                &SetAttributeRequest::new(new_attribute)
                    .with(|made| made.unique_identifier = Some(id.clone())),
            )
            .unwrap();
    }
    made.unique_identifier
}

fn inventory_of(guard: &Guard, client: &mut Client) -> Result<Inventory, Error> {
    guard.inventory(client, InventoryOptions::default())
}

fn one<'a>(inventory: &'a Inventory, id: &Identifier) -> &'a InventoryKey {
    let mut found = inventory
        .keys
        .iter()
        .filter(|key| key.unique_identifier == *id);
    let key = found.next().unwrap();
    assert_eq!(found.next(), None);
    key
}

fn refusing_rule(today: &RulesToday) -> &str {
    match today {
        RulesToday::Refused { rule, .. } => rule,
        other => panic!("{other:?}"),
    }
}

fn now() -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(now.as_secs()).unwrap()
}

const LONG_AGO: i64 = 978_307_200;
const FAR_AHEAD: i64 = 4_102_444_800;

#[test]
fn each_key_is_compared_with_the_policies_in_force() {
    for &version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let old = active(&mut client, &guard, "dek", "old", LONG_AGO);
        let policies = guard.policies();
        let first_version = policies[0].version().to_string();
        guard.set_policy(policy("# a newer version\n"));
        let new = active(&mut client, &guard, "dek", "new", now());
        guard.set_mode(Mode::Off);
        let other = client
            .create_symmetric_key(CryptographicAlgorithm::Des, 64, KeyPurpose::Encrypt)
            .unwrap()
            .name("other")
            .send()
            .unwrap()
            .unique_identifier;
        guard.set_mode(Mode::Enforce);
        let before = shared.0.lock().unwrap().live();
        shared.0.lock().unwrap().received.clear();

        let inventory = inventory_of(&guard, &mut client).unwrap();
        assert!(inventory.complete);
        assert_eq!(inventory.keys.len(), 3);

        let key = one(&inventory, &new);
        assert_eq!(key.names, ["new"]);
        assert_eq!(key.object_type, ObjectType::SymmetricKey);
        assert_eq!(key.state, Some(State::Active));
        assert_eq!(key.algorithm, Some(CryptographicAlgorithm::Aes.into()));
        assert_eq!(key.length, Some(256));
        assert_eq!(key.quantum_safe, Some(true));
        assert_eq!(key.made_under, MadeUnder::InForce);
        assert_eq!(key.recipe.as_deref(), Some("dek"));
        assert_eq!(key.today, RulesToday::Allowed);
        assert_eq!(key.due, Some(false));
        assert_eq!(key.error, None);

        let key = one(&inventory, &old);
        assert_eq!(key.made_under, MadeUnder::Other);
        assert_eq!(key.policies[0].version, first_version);
        assert_eq!(key.due, Some(true));

        let key = one(&inventory, &other);
        assert_eq!(key.made_under, MadeUnder::Unmarked);
        assert_eq!((key.recipe.as_deref(), key.due), (None, None));
        assert_eq!(key.quantum_safe, Some(false));

        // It read, and changed nothing.
        let server = shared.0.lock().unwrap();
        assert!(
            server
                .received
                .iter()
                .flat_map(|m| &m.batch_items)
                .all(|item| item.operation == Operation::Locate
                    || item.operation == Operation::GetAttributes)
        );
        assert_eq!(server.live(), before);
    }
}

#[test]
fn the_rules_of_making_a_key_judge_those_there_are() {
    let (mut client, _shared, guard) = connected(Version::V2_1);
    let pair = guard.create_key(&mut client, "signing", "pair").unwrap();
    let public = pair.public_key.unwrap();
    let key = guard.create_key(&mut client, "dek", "k").unwrap();
    let key = key.unique_identifier;
    let mut today = |rules: &str, id: &Identifier| {
        // In force for the inventory, whatever its recipes: a recipe its
        // rules refuse is not read.
        let recipes = "format: 1\nname: payments\n";
        let policy = Policy::from_yaml(&format!("{recipes}rules:\n{rules}")).unwrap();
        guard.set_policy(policy);
        let inventory = inventory_of(&guard, &mut client).unwrap();
        one(&inventory, id).today.clone()
    };
    let rule = |text: &str| format!("  - rule: r\n    {}\n", text.replace("; ", "\n    "));

    let no_aes = rule("operations: Create; field: Cryptographic Algorithm; deny: AES");
    assert_eq!(
        today(&no_aes, &key),
        RulesToday::Refused {
            policy: "payments".to_string(),
            rule: "r".to_string(),
            message: "Cryptographic Algorithm AES is denied".to_string(),
        }
    );
    // Rules of other operations, or of the other key of the pair, do not.
    assert_eq!(today(&no_aes, &public), RulesToday::Allowed);
    let others = rule("operations: Encrypt; field: Cryptographic Algorithm; deny: AES");
    assert_eq!(today(&others, &key), RulesToday::Allowed);
    let on_public = rule(
        "operations: Create Key Pair; object_types: Public Key; field: Cryptographic Usage Mask; allow: Encrypt",
    );
    assert_eq!(refusing_rule(&today(&on_public, &public)), "r");
    assert_eq!(
        today(&on_public, &pair.unique_identifier),
        RulesToday::Allowed
    );
    let required = rule(
        "operations: Create Key Pair; object_types: Public Key; field: Comment; require: true",
    );
    assert_eq!(refusing_rule(&today(&required, &public)), "r");
    assert_eq!(
        today(&required, &pair.unique_identifier),
        RulesToday::Allowed
    );
    // By name, as the key is called.
    let named = rule("names: [k*]; operations: Create; field: Object Group; require: true");
    assert_eq!(refusing_rule(&today(&named, &key)), "r");
    // What a rule fills in would be there.
    let filled = format!(
        "{named}  - rule: f\n    operations: Create\n    field: Object Group\n    fill: payments\n"
    );
    assert_eq!(today(&filled, &key), RulesToday::Allowed);
    // A warning is not a refusal.
    let warned = rule("operations: Create; field: Cryptographic Algorithm; warn: AES");
    assert_eq!(today(&warned, &key), RulesToday::Allowed);
}

#[test]
fn what_was_not_said_is_unknown_and_never_allowed() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &guard, "dek", "k", LONG_AGO);
    let rules = "rules:
  - rule: aes
    operations: [Create]
    field: Cryptographic Algorithm
    allow: AES
";
    guard.set_policy(policy(rules));
    let today = |client: &mut Client| {
        let inventory = inventory_of(&guard, client).unwrap();
        one(&inventory, &id).clone()
    };
    assert_eq!(today(&mut client).today, RulesToday::Allowed);

    shared.0.lock().unwrap().hides = vec![Tag::CryptographicAlgorithm];
    let key = today(&mut client);
    assert_eq!(key.algorithm, None);
    assert_eq!(
        key.today,
        RulesToday::Unknown(
            "policy \"payments\", rule \"aes\": the Cryptographic Algorithm of the key was not read"
                .to_string()
        )
    );
    // What is certain is still said: another rule refuses it.
    let both = format!(
        "{rules}  - rule: grouped\n    names: [k]\n    operations: [Create]\n    field: Object Group\n    require: true\n"
    );
    guard.set_policy(policy(&both));
    assert_eq!(refusing_rule(&today(&mut client).today), "grouped");

    // Nor does a rule that only warns leave it unknown.
    guard.set_policy(policy(&rules.replace("allow", "warn")));
    assert_eq!(today(&mut client).today, RulesToday::Allowed);

    // Whether it is due, without its state or its dates.
    for tag in [Tag::State, Tag::InitialDate] {
        shared.0.lock().unwrap().hides = vec![tag];
        assert_eq!(today(&mut client).due, None);
    }
    shared.0.lock().unwrap().hides.clear();
    assert_eq!(today(&mut client).due, Some(true));

    // A field only a request has: a key does not show whether it was there.
    guard.set_policy(policy(
        "rules:\n  - rule: stored\n    names: [k]\n    operations: [Create]\n    field: Protection Storage Masks\n    require: true\n",
    ));
    assert!(matches!(today(&mut client).today, RulesToday::Unknown(_)));
}

#[test]
fn what_every_key_has_and_the_server_did_not_say_is_unknown() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let key = active(&mut client, &guard, "dek", "k", LONG_AGO);
    let pair = active(&mut client, &guard, "signing", "pair", LONG_AGO);
    guard.set_mode(Mode::Off);
    let mut register = |algorithm| {
        let pair = client
            .create_key_pair(algorithm, 2048, KeyPurpose::Sign)
            .unwrap()
            .send()
            .unwrap();
        pair.private_key_unique_identifier
    };
    let rsa = register(CryptographicAlgorithm::Rsa);
    let secret = client
        .register(ManagedObject::SecretData(SecretData::new(
            SecretDataType::Password,
            KeyBlock::raw(vec![1; 16], CryptographicAlgorithm::Aes, 128),
        )))
        .send()
        .unwrap()
        .unique_identifier;
    guard.set_mode(Mode::Enforce);
    let mut today = |rule: &str, id: &Identifier| {
        let rules = format!("format: 1\nname: payments\nrules:\n  - rule: r\n    {rule}\n");
        guard.set_policy(Policy::from_yaml(&rules).unwrap());
        one(&inventory_of(&guard, &mut client).unwrap(), id)
            .today
            .clone()
    };
    let mut unknown = |rule: &str, id: &Identifier| matches!(today(rule, id), RulesToday::Unknown(why) if why.contains("rule \"r\""));
    assert!(unknown("field: Extractable\n    deny: 'true'", &key));
    assert!(unknown("field: Sensitive\n    allow: 'true'", &key));
    let curve = "field: Recommended Curve\n    allow: P-384";
    assert!(unknown(curve, &pair));
    // An RSA key has none, nor a symmetric one.
    assert!(!unknown(curve, &rsa));
    assert!(!unknown(curve, &key));
    assert!(unknown(
        "field: Protection Storage Masks\n    deny: Software",
        &key
    ));
    assert!(unknown(
        "field: Cryptographic Usage Mask\n    allow: Encrypt",
        &secret
    ));
    // Secret data has no algorithm, and a key may have no group.
    assert!(!unknown(
        "field: Cryptographic Algorithm\n    deny: DES",
        &secret
    ));
    // Nor a curve; but a length, as a key has.
    assert!(!unknown(curve, &secret));
    shared.0.lock().unwrap().hides = vec![Tag::CryptographicLength, Tag::CryptographicAlgorithm];
    let length = "field: Cryptographic Length\n    allow: {at_least: 3072}";
    let of_rsa = format!("when: {{Cryptographic Algorithm: RSA}}\n    {length}");
    let fills = "\n  - rule: f\n    field: Cryptographic Algorithm\n    fill: RSA";
    assert!(unknown(length, &secret));
    assert!(!unknown(&of_rsa, &secret));
    assert!(unknown(&format!("{of_rsa}{fills}"), &secret));
    assert!(!unknown("field: Object Group\n    deny: old", &key));
}

#[test]
fn without_a_policy_in_force_nothing_is_allowed_nor_refused() {
    let (mut client, _shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &guard, "dek", "k", LONG_AGO);
    guard.set_policy(Policy::from_yaml(&format!("{RECIPES}deprecated: true\n")).unwrap());
    let inventory = inventory_of(&guard, &mut client).unwrap();
    let key = one(&inventory, &id);
    assert!(matches!(&key.today, RulesToday::Unknown(why) if why == "no policy is in force"));
    assert_eq!((key.made_under, key.due), (MadeUnder::Other, None));
}

/// A recipe is looked for in the policies that the mark names, in any version of them, and
/// not in another that has one of the same name.
#[test]
fn a_key_is_due_by_the_recipe_of_a_policy_that_its_mark_names() {
    let (mut client, _shared, _) = connected(Version::V2_1);
    let folder = common::folder("inventory-own");
    common::write(&folder, "payments", RECIPES);
    common::write(&folder, "ledger", &common::policy("ledger", "DES", "AES"));
    let store = Store::builder(Source::folder(&folder)).build();
    let both = store.guard(Mode::Enforce).unwrap();
    let id = active(&mut client, &both, "dek", "k", LONG_AGO);
    let mut due = |text: &str| {
        let guard = Guard::new(Policy::from_yaml(text).unwrap(), Mode::Enforce);
        let inventory = inventory_of(&guard, &mut client).unwrap();
        let key = one(&inventory, &id);
        assert_eq!(
            (key.policies.len(), key.recipe.as_deref()),
            (2, Some("dek"))
        );
        key.due
    };
    assert_eq!(due(&format!("{RECIPES}# a newer version\n")), Some(true));
    let other = RECIPES.replacen("name: payments", "name: other", 1);
    assert_eq!(due(&other), None);
    // One that the mark names, without that recipe.
    assert_eq!(due(&common::policy("ledger", "DES", "AES")), None);
}

/// The rules of a store's floor are in force with no policy of its source.
#[test]
fn the_floor_alone_judges_every_key() {
    let (mut client, _shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &guard, "dek", "k", LONG_AGO);
    let folder = common::folder("inventory-floor");
    common::write(&folder, "gone", "format: 1\nname: gone\ndeprecated: true\n");
    let floor = "format: 1\nname: floor\nrules:\n  - rule: no-aes\n    field: Cryptographic Algorithm\n    deny: AES\n";
    let store = Store::builder(Source::folder(&folder))
        .floor(Policy::from_yaml(floor).unwrap())
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert!(refusing_rule(&one(&inventory, &id).today).contains("no-aes"));
}

#[test]
fn a_key_is_due_only_if_it_would_be_rotated() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &guard, "dek", "k", LONG_AGO);
    let due = |client: &mut Client| one(&inventory_of(&guard, client).unwrap(), &id).due;
    assert_eq!(due(&mut client), Some(true));
    // The recipe says another length now: that is not a rotation.
    let longer = RECIPES.replacen("Length: 256", "Length: 128", 1);
    guard.set_policy(Policy::from_yaml(&longer).unwrap());
    assert_eq!(due(&mut client), Some(false));
    guard.set_policy(policy(""));
    shared.0.lock().unwrap().hides = vec![Tag::CryptographicLength];
    assert_eq!(due(&mut client), None);
    shared.0.lock().unwrap().hides.clear();
    // Made in the future: one of the clocks is wrong.
    let new_attribute = Attribute::InitialDate(FAR_AHEAD);
    client
        .send(
            &SetAttributeRequest::new(new_attribute)
                .with(|made| made.unique_identifier = Some(id.clone())),
        )
        .unwrap();
    assert_eq!(due(&mut client), None);
}

#[test]
fn an_attribute_that_cannot_be_read_hides_no_other() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &guard, "dek", "k", LONG_AGO);
    add(&mut client, &id, Attribute::RotateInterval(90_000));
    // As Cosmian KMS 5.30.0 writes it after a Re-key: a Long Integer.
    shared.0.lock().unwrap().garbles = vec![Tag::RotateInterval];
    let rules = |operations: &str| {
        format!(
            "rules:\n  - rule: interval\n    operations: [{operations}]\n    field: Rotate Interval\n    allow: {{at_least: 86400}}\n"
        )
    };
    // No rule looks at it.
    guard.set_policy(policy(&rules("Register")));
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert_eq!(one(&inventory, &id).today, RulesToday::Allowed);
    // One does: the rest is read, and the rule is not taken for passed.
    guard.set_policy(policy(&rules("Create")));
    let inventory = inventory_of(&guard, &mut client).unwrap();
    let key = one(&inventory, &id);
    assert_eq!(key.error, None);
    assert_eq!(key.state, Some(State::Active));
    assert!(
        matches!(&key.today, RulesToday::Unknown(why) if why.contains("Rotate Interval")),
        "{:?}",
        key.today
    );
}

#[test]
fn a_rule_on_a_field_inside_an_attribute_sees_it() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let sha1 = active(&mut client, &guard, "dek", "a", LONG_AGO);
    let plain = active(&mut client, &guard, "dek", "b", LONG_AGO);
    let parameters = CryptographicParameters::default()
        .with(|made| made.hashing_algorithm = Some(HashingAlgorithm::Sha1.into()));
    add(
        &mut client,
        &sha1,
        Attribute::CryptographicParameters(parameters),
    );
    guard.set_policy(policy(
        "rules:\n  - rule: no-sha1\n    field: Hashing Algorithm\n    deny: SHA-1\n",
    ));
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert_eq!(refusing_rule(&one(&inventory, &sha1).today), "no-sha1");
    assert_eq!(one(&inventory, &plain).today, RulesToday::Allowed);
    shared.0.lock().unwrap().garbles = vec![Tag::CryptographicParameters];
    let inventory = inventory_of(&guard, &mut client).unwrap();
    let today = &one(&inventory, &sha1).today;
    assert!(matches!(today, RulesToday::Unknown(_)), "{today:?}");
}

#[test]
fn a_mark_that_cannot_be_read_is_unknown() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let mut register = |attribute: Attribute| {
        guard.set_mode(Mode::Off);
        let made = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .attribute(attribute)
            .send();
        guard.set_mode(Mode::Enforce);
        let id = made.unwrap().unique_identifier;
        let inventory = inventory_of(&guard, &mut client).unwrap();
        let key = one(&inventory, &id).clone();
        (key.made_under, key.policies.len())
    };
    let information = |namespace: &str, data: &str| {
        Attribute::ApplicationSpecificInformation(
            ApplicationSpecificInformation::new(namespace.to_string())
                .with(|made| made.data = Some(data.to_string())),
        )
    };
    assert_eq!(
        register(information(TAG_NAMESPACE, "not a mark")),
        (MadeUnder::Unknown, 0)
    );
    assert_eq!(
        register(information("ledger", "x")),
        (MadeUnder::Unmarked, 0)
    );
    // Made under one more policy than there is in force.
    let version = guard.policies()[0].version().to_string();
    let two = format!(
        "{{\"policies\":[{{\"name\":\"base\",\"version\":\"0\",\"serial\":0}},{{\"name\":\"payments\",\"version\":\"{version}\",\"serial\":0}}]}}"
    );
    assert_eq!(
        register(information(TAG_NAMESPACE, &two)),
        (MadeUnder::Other, 2)
    );
    shared.0.lock().unwrap().garbles = vec![Tag::ApplicationSpecificInformation];
    assert_eq!(
        register(information("ledger", "x")),
        (MadeUnder::Unknown, 0)
    );
}

#[test]
fn a_replaced_key_is_not_due() {
    for deactivates in [true, false] {
        let (mut client, shared, guard) = connected(Version::V2_1);
        shared.0.lock().unwrap().deactivates_rekeyed = deactivates;
        let old = active(&mut client, &guard, "signing", "k", LONG_AGO);
        let before = inventory_of(&guard, &mut client).unwrap();
        // The pair is one key to rotate, named by its private key.
        let due: Vec<_> = before.keys.iter().map(|k| (k.object_type, k.due)).collect();
        assert_eq!(
            due,
            [
                (ObjectType::PrivateKey, Some(true)),
                (ObjectType::PublicKey, Some(false))
            ]
        );
        shared.0.lock().unwrap().garbles = vec![Tag::Name];
        let unread = inventory_of(&guard, &mut client).unwrap();
        assert_eq!(one(&unread, &old).due, None);
        shared.0.lock().unwrap().garbles.clear();
        guard
            .rotate(&mut client, "signing", "k", RotateOptions::default())
            .unwrap();
        // As old as it was, and not the one to rotate.
        let after = inventory_of(&guard, &mut client).unwrap();
        assert_eq!(after.keys.len(), 4);
        let key = one(&after, &old);
        assert_eq!(key.names, Vec::<String>::new());
        let state = if deactivates {
            State::Deactivated
        } else {
            State::Active
        };
        assert_eq!((key.state, key.due), (Some(state), Some(false)));
    }
}

#[test]
fn every_page_is_read_and_a_server_without_pages_is_told() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    for number in 0..5 {
        let name = number.to_string();
        guard.create_key(&mut client, "dek", &name).unwrap();
    }
    // Shorter pages than asked for are not the end.
    shared.0.lock().unwrap().longest_page = 2;
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (5, true));
    // Asked for by twos too.
    let options = InventoryOptions::default().page_size(2);
    shared.0.lock().unwrap().longest_page = usize::MAX;
    shared.0.lock().unwrap().received.clear();
    let inventory = guard.inventory(&mut client, options).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (5, true));
    let asked = format!("{:?}", shared.0.lock().unwrap().received[0]);
    assert!(asked.contains("Integer(2)"), "{asked}");
    // Zero is the default.
    shared.0.lock().unwrap().received.clear();
    let none = InventoryOptions::default().page_size(0);
    assert_eq!(guard.inventory(&mut client, none).unwrap().keys.len(), 5);
    let asked = format!("{:?}", shared.0.lock().unwrap().received[0]);
    assert!(asked.contains("Integer(500)"), "{asked}");
    shared.0.lock().unwrap().longest_page = 2;
    // It says there are five, and lets four be reached.
    shared.0.lock().unwrap().furthest = 4;
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (4, false));
    shared.0.lock().unwrap().furthest = usize::MAX;
    // The first page again and again.
    shared.0.lock().unwrap().ignores_offset_items = true;
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (2, false));
}

/// A server whose every page has identifiers it had not given.
struct Endless(std::ops::Range<usize>);

impl Transport for Endless {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let ids = self.0.by_ref().take(1 << 16);
        let ids = ids.map(|id| Ttlv::new(Tag::UniqueIdentifier, Value::TextString(id.to_string())));
        let response = ResponseMessage::new(ResponseHeader::new(Version::V2_1, 0)).with(|made| {
            made.batch_items = vec![ResponseBatchItem::success(Operation::Locate, ids.collect())]
        });
        Ok(ttlv::encode(&response.encode().unwrap()).unwrap())
    }
}

#[test]
fn a_server_whose_pages_do_not_end_is_an_error() {
    // It does end, far past the limit, so that without one this fails.
    let mut client = Client::over(Endless(0..3 << 20), Version::V2_1);
    let within = std::time::Duration::ZERO;
    let options = InventoryOptions::default();
    let error = kmipkit_agility::certificates(&mut client, within, options).unwrap_err();
    assert_eq!(error.kind(), kmipkit::ErrorKind::InvalidResponse);
    let error = error.to_string();
    assert!(error.contains("does not end"), "{error}");
}

#[test]
fn once_the_time_is_over_nothing_more_is_asked() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    for name in ["1", "2", "3"] {
        guard.create_key(&mut client, "dek", name).unwrap();
    }
    let read = |client: &mut Client, limit| {
        shared.0.lock().unwrap().received.clear();
        let options = InventoryOptions::default().time_limit(limit);
        let keys = guard.inventory(client, options).unwrap().keys;
        let errors: Vec<_> = keys.into_iter().map(|key| key.error).collect();
        let asked = format!("{:?}", shared.0.lock().unwrap().received);
        (errors, asked.matches("GetAttributes").count())
    };
    let second = std::time::Duration::from_secs(1);
    // An hour, with zero too, and as long as it takes.
    assert_eq!(InventoryOptions::default().time_limit, 3600 * second);
    let (whole, asked) = read(&mut client, std::time::Duration::ZERO);
    assert_eq!(whole, [None, None, None]);
    assert_eq!(read(&mut client, std::time::Duration::MAX), (whole, asked));
    // The keys were listed, and reading the first takes all the time.
    shared.0.lock().unwrap().attributes_take = second;
    let (errors, less) = read(&mut client, second / 2);
    let over = Some("the time limit of 500ms is over".to_string());
    assert_eq!(errors, [None, over.clone(), over]);
    assert_eq!(less * 3, asked);
}

/// A connection that does `before` something to the server when it is the
/// turn of each request, counted from 0; `false`: the connection is lost.
struct Watched<F>(Shared, usize, F);

impl<F: FnMut(&mut FakeServer, usize) -> bool + Send> Transport for Watched<F> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let turn = self.1;
        self.1 += 1;
        if !(self.2)(&mut self.0.0.lock().unwrap(), turn) {
            return Err(io::Error::from(io::ErrorKind::ConnectionReset).into());
        }
        self.0.exchange(request)
    }
}

#[test]
fn a_key_hidden_by_another_destroyed_meanwhile_is_told() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let first = guard.create_key(&mut client, "dek", "0").unwrap();
    for name in ["1", "2", "3", "4"] {
        guard.create_key(&mut client, "dek", name).unwrap();
    }
    shared.0.lock().unwrap().longest_page = 2;
    // The first of five goes after the first page: the third takes the place
    // of the second, and is in no page.
    let other = shared.clone();
    let mut pages = 0;
    let destroy = Counted(shared, move || {
        pages += 1;
        if pages == 2 {
            let mut client = Client::over(other.clone(), Version::V2_1);
            client.destroy(&first.unique_identifier).send().unwrap();
        }
    });
    let mut client = Client::over(destroy, Version::V2_1);
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (4, false));
}

/// A connection that calls a function before each request.
struct Counted<F>(Shared, F);

impl<F: FnMut() + Send> Transport for Counted<F> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        (self.1)();
        self.0.exchange(request)
    }
}

#[test]
fn a_key_that_cannot_be_read_is_listed_with_the_error() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    for name in ["a", "b", "c"] {
        guard.create_key(&mut client, "dek", name).unwrap();
    }
    // Four Locates (each type: the server says how many there are), then the
    // keys. The second is refused, and only that one.
    let refuse_second = |server: &mut FakeServer, turn| {
        server.refuses = if turn == 5 {
            vec![Operation::GetAttributes]
        } else {
            Vec::new()
        };
        true
    };
    let mut watched = Client::over(Watched(shared.clone(), 0, refuse_second), Version::V2_1);
    let inventory = inventory_of(&guard, &mut watched).unwrap();
    assert_eq!(inventory.keys.len(), 3);
    let errors: Vec<bool> = inventory.keys.iter().map(|k| k.error.is_some()).collect();
    assert_eq!(errors, [false, true, false]);
    let key = &inventory.keys[1];
    assert_eq!(key.object_type, ObjectType::SymmetricKey);
    assert_eq!((key.made_under, key.due), (MadeUnder::Unknown, None));
    assert!(matches!(key.today, RulesToday::Unknown(_)));

    // The connection is lost at the second: the first is kept, the rest are
    // listed, and nothing more is asked.
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = std::sync::Arc::clone(&asked);
    let lose = move |_: &mut FakeServer, turn| {
        count.store(turn + 1, std::sync::atomic::Ordering::SeqCst);
        turn < 5
    };
    let mut watched = Client::over(Watched(shared.clone(), 0, lose), Version::V2_1);
    let inventory = inventory_of(&guard, &mut watched).unwrap();
    let errors: Vec<bool> = inventory.keys.iter().map(|k| k.error.is_some()).collect();
    assert_eq!(errors, [false, true, true]);
    assert_eq!(inventory.keys[1].error, inventory.keys[2].error);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 6);

    // Without the list there is no inventory.
    shared.0.lock().unwrap().refuses = vec![Operation::Locate];
    inventory_of(&guard, &mut client).unwrap_err();
}

#[test]
fn what_is_not_known_matters_only_to_a_key_the_rule_may_be_about() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &guard, "dek", "k", LONG_AGO);
    let today = |client: &mut Client, rule: &str| {
        let rules = format!(
            "format: 1\nname: payments\nrules:\n  - rule: r\n    operations: [Create]\n    {rule}\n"
        );
        guard.set_policy(Policy::from_yaml(&rules).unwrap());
        one(&inventory_of(&guard, client).unwrap(), &id)
            .today
            .clone()
    };
    let length = |of: &str| {
        format!(
            "when: {{Cryptographic Algorithm: {of}}}\n    field: Cryptographic Length\n    allow: {{at_least: 3072}}"
        )
    };
    let masks =
        |of: &str| format!("names: [{of}]\n    field: Protection Storage Masks\n    require: true");
    shared.0.lock().unwrap().hides = vec![Tag::CryptographicLength];
    let unknown = |today: RulesToday| matches!(today, RulesToday::Unknown(_));
    assert_eq!(today(&mut client, &length("RSA")), RulesToday::Allowed);
    assert!(unknown(today(&mut client, &length("AES"))));
    assert_eq!(
        today(&mut client, &masks("payments-*")),
        RulesToday::Allowed
    );
    assert!(unknown(today(&mut client, &masks("k"))));
    // Nor is it about one that has not got a field of its scope, inside an
    // attribute that it has not got.
    let tags = "when: {Block Cipher Mode: GCM}\n    field: Tag Length\n    require: true";
    assert_eq!(today(&mut client, tags), RulesToday::Allowed);
    let gcm = CryptographicParameters::default()
        .with(|made| made.block_cipher_mode = Some(kmipkit::spec::BlockCipherMode::Gcm.into()));
    add(&mut client, &id, Attribute::CryptographicParameters(gcm));
    assert!(unknown(today(&mut client, tags)));
    // The scope itself is not known.
    shared.0.lock().unwrap().garbles = vec![Tag::CryptographicParameters];
    assert!(unknown(today(&mut client, tags)));
    shared.0.lock().unwrap().garbles.clear();
    let both = vec![Tag::CryptographicLength, Tag::CryptographicAlgorithm];
    shared.0.lock().unwrap().hides = both;
    assert!(unknown(today(&mut client, &length("RSA"))));
}

/// A connection to a server that says it located -1 objects.
struct Negative(Shared);

impl Transport for Negative {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        use kmipkit::ttlv::{Ttlv, Value, decode, encode};
        fn below_zero(item: &mut Ttlv) {
            if item.tag == Tag::LocatedItems {
                item.value = Value::Integer(-1);
            } else if let Value::Structure(fields) = &mut item.value {
                fields.iter_mut().for_each(below_zero);
            }
        }
        let mut answer = decode(&self.0.exchange(request)?).unwrap();
        below_zero(&mut answer);
        Ok(encode(&answer).unwrap())
    }
}

#[test]
fn a_number_of_keys_below_zero_says_nothing() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    guard.create_key(&mut client, "dek", "k").unwrap();
    let mut client = Client::over(Negative(shared.clone()), Version::V2_1);
    // It is the empty page after the key that says it is all.
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (1, true));
    shared.0.lock().unwrap().ignores_offset_items = true;
    let inventory = inventory_of(&guard, &mut client).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (1, false));
}

/// The CSV has a row for each key, the CBOM a component for each key and
/// each algorithm; texts of the server are quoted and never a formula.
#[test]
fn the_inventory_is_exported_as_csv_and_cbom() {
    let (mut client, _shared, guard) = connected(Version::V2_1);
    let aes = active(&mut client, &guard, "dek", "=cmd,\"x\"", now());
    let signing = active(&mut client, &guard, "signing", "signing", now());
    let inventory = inventory_of(&guard, &mut client).unwrap();

    let csv = inventory.csv();
    let rows: Vec<&str> = csv.split_terminator("\r\n").collect();
    assert!(
        rows[0].starts_with(
            "unique_identifier,object_type,names,state,algorithm,length,quantum_safe,"
        )
    );
    assert_eq!(rows.len(), 1 + inventory.keys.len());
    let row = rows
        .iter()
        .find(|row| row.starts_with(&aes.to_string()))
        .unwrap();
    assert!(
        row.contains(",\"'=cmd,\"\"x\"\"\",Active,AES,256,yes,in-force,dek,allowed,,no,"),
        "{row}"
    );
    let row = rows
        .iter()
        .find(|row| row.starts_with(&signing.to_string()))
        .unwrap();
    assert!(row.contains(",ECDSA,256,no,"), "{row}");

    let cbom: serde_json::Value = serde_json::from_str(&inventory.cbom()).unwrap();
    assert_eq!(
        (cbom["bomFormat"].as_str(), cbom["specVersion"].as_str()),
        (Some("CycloneDX"), Some("1.6"))
    );
    let components = cbom["components"].as_array().unwrap();
    assert_eq!(components.len(), inventory.keys.len() + 2);
    let key = components
        .iter()
        .find(|c| c["bom-ref"] == format!("key:{aes}"))
        .unwrap();
    let material = &key["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(material["type"], "secret-key");
    assert_eq!(material["state"], "active");
    assert_eq!(material["size"], 256);
    assert_eq!(material["algorithmRef"], "algorithm:AES");
    assert!(
        key["properties"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!({"name": "kmipkit:quantum-safe", "value": "yes"}))
    );
    assert!(
        components.iter().any(|c| c["bom-ref"] == "algorithm:ECDSA"
            && c["cryptoProperties"]["assetType"] == "algorithm")
    );
}

/// Without policies the same keys are read, with fewer attributes, and
/// nothing is said of the policies: not that a key is allowed.
#[test]
fn without_policies_nothing_is_said_of_them() {
    for &version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let aes = active(&mut client, &guard, "dek", "k", LONG_AGO);
        active(&mut client, &guard, "signing", "signing", now());
        let judged = inventory_of(&guard, &mut client).unwrap();
        assert_eq!(one(&judged, &aes).due, Some(true));

        let mut client = Client::over(shared.clone(), version);
        shared.0.lock().unwrap().received.clear();
        let options = InventoryOptions::default().page_size(1);
        let read = inventory(&mut client, options).unwrap();
        assert!(read.complete);
        assert_eq!(read.keys.len(), judged.keys.len());
        for (key, judged) in read.keys.iter().zip(&judged.keys) {
            assert_eq!(key.unique_identifier, judged.unique_identifier);
            assert_eq!(key.names, judged.names);
            assert_eq!(
                (key.object_type, key.state, key.algorithm, key.length),
                (
                    judged.object_type,
                    judged.state,
                    judged.algorithm,
                    judged.length
                )
            );
            assert_eq!(key.quantum_safe, judged.quantum_safe);
            assert_eq!(key.made_under, MadeUnder::NotAsked);
            assert_eq!(key.today, RulesToday::NotAsked);
            assert_eq!((key.due, &key.recipe, &key.error), (None, &None, &None));
            assert!(key.policies.is_empty());
        }

        // The mark of the key names its recipe: it is not said either.
        let csv = read.csv();
        let same_columns = judged.csv().lines().next().map(str::to_string);
        assert_eq!(csv.lines().next().map(str::to_string), same_columns);
        let row = csv.lines().find(|row| row.starts_with(&aes.to_string()));
        let row = row.unwrap();
        assert!(row.ends_with(",Active,AES,256,yes,,,,,,"), "{row}");
        let cbom = read.cbom();
        for of_policies in ["made-under", "rules-today", "due", "recipe"] {
            let of_policies = format!("kmipkit:{of_policies}");
            assert!(judged.cbom().contains(&of_policies), "{of_policies}");
            assert!(!cbom.contains(&of_policies), "{cbom}");
        }
        assert!(cbom.contains("kmipkit:quantum-safe"));
    }
}

/// An attribute that came and cannot be read is not one the server does not
/// say, and a key that cannot be read is listed.
#[test]
fn without_policies_what_cannot_be_read_is_said() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    guard.create_key(&mut client, "dek", "k").unwrap();
    let read = |shared: &Shared| {
        let mut client = Client::over(shared.clone(), Version::V2_1);
        inventory(&mut client, InventoryOptions::default()).inspect(|read| {
            assert_eq!(read.keys.len(), 1);
        })
    };
    shared.0.lock().unwrap().garbles = vec![Tag::State];
    let found = read(&shared).unwrap();
    let key = &found.keys[0];
    assert_eq!((key.state, key.names.as_slice()), (None, &["k".into()][..]));
    assert_eq!(key.error.as_deref(), Some("its State cannot be read"));
    assert!(found.csv().contains("its State cannot be read"));
    assert!(found.cbom().contains("its State cannot be read"));

    let mut server = shared.0.lock().unwrap();
    server.garbles.clear();
    server.hides = vec![Tag::State];
    drop(server);
    let key = read(&shared).unwrap().keys.remove(0);
    assert_eq!((key.state, key.error), (None, None));

    shared.0.lock().unwrap().refuses = vec![Operation::GetAttributes];
    let key = read(&shared).unwrap().keys.remove(0);
    assert!(key.error.is_some());
    assert_eq!(
        (key.made_under, key.today),
        (MadeUnder::NotAsked, RulesToday::NotAsked)
    );
    shared.0.lock().unwrap().refuses = vec![Operation::Locate];
    read(&shared).unwrap_err();
}
