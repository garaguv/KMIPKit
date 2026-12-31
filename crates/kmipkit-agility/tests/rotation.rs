//! Keys by name and their rotation (decision 0039), against the fake server
//! of the library's tests: what is sent, what is refused before anything
//! changes, and what is left when something fails after the *Re-key*.

#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;

use std::sync::{Arc, Mutex};

use fake::Shared;
use kmipkit::client::Verdict;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{ApplicationSpecificInformation, Attribute};
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::operations::{AddAttributeRequest, KeyPurpose, SetAttributeRequest};
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, Operation, State, Tag};
use kmipkit::transport::{self, Transport};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Created, Finding, FindingKind, Guard, InventoryOptions, KeyError, Mode, Policy, PolicyTag,
    RotateOptions, Rotated, RotationProblemKind, TAG_NAMESPACE,
};

/// A policy in its version `serial`, with a recipe of each kind.
fn policy(serial: u64) -> Policy {
    Policy::from_yaml(&format!(
        "format: 1
name: payments
serial: {serial}
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256}}
  short:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 128}}
  camellia:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: Camellia, Cryptographic Length: 256}}
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}}
  wrapping:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256, Cryptographic Usage Mask: [Wrap Key, Unwrap Key]}}
  data:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256, Cryptographic Usage Mask: [Encrypt, Decrypt]}}
  token:
    object_type: Secret Data
    attributes: {{Cryptographic Length: 256}}
"
    ))
    .unwrap()
}

fn connected(version: Version) -> (Client, Shared, Guard) {
    let guard = Guard::new(policy(1), Mode::Enforce);
    let shared = Shared::new(&[version]);
    shared.0.lock().unwrap().certifies = true; // answers Create Key Pair
    let mut client = Client::over(shared.clone(), version);
    client.set_request_hook(guard.hook());
    (client, shared, guard)
}

/// An Active key of `recipe`, named `name`, and nothing in the record of
/// what the server received.
fn active(
    client: &mut Client,
    shared: &Shared,
    guard: &Guard,
    recipe: &str,
    name: &str,
) -> Created {
    let made = guard.create_key(client, recipe, name).unwrap();
    client.activate(&made.unique_identifier).send().unwrap();
    if let Some(public) = &made.public_key {
        client.activate(public).send().unwrap();
    }
    shared.0.lock().unwrap().received.clear();
    made
}

fn sent(shared: &Shared) -> Vec<Operation> {
    let server = shared.0.lock().unwrap();
    let items = server.received.iter().flat_map(|m| &m.batch_items);
    items.map(|item| item.operation.known().unwrap()).collect()
}

fn read(client: &mut Client, id: &Identifier, tag: Tag) -> Vec<Attribute> {
    let call = client.get_attributes(id).attribute(tag);
    let call = call.unreadable_attributes(kmipkit::client::UnreadableAttributes::Keep);
    let mut attributes = call.send().unwrap().attributes;
    attributes.retain(|attribute| attribute.tag() == tag);
    attributes
}

/// The texts of *Application Specific Information* of `id`, by namespace.
fn information(client: &mut Client, id: &Identifier) -> Vec<(String, String)> {
    read(client, id, Tag::ApplicationSpecificInformation)
        .into_iter()
        .map(|attribute| match attribute {
            Attribute::ApplicationSpecificInformation(found) => {
                (found.namespace, found.data.unwrap())
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

/// Why nothing was done; not an error of the server or the connection.
fn refusal<T: std::fmt::Debug>(result: Result<T, KeyError>) -> String {
    match Error::from(result.unwrap_err()).cause() {
        Error::Refused(why) => why.clone(),
        other => panic!("not a refusal: {other:?}"),
    }
}

fn kinds(rotated: &Rotated) -> Vec<RotationProblemKind> {
    rotated.problems.iter().map(|p| p.kind).collect()
}

fn set(client: &mut Client, id: &Identifier, new_attribute: Attribute) {
    client
        .send(&SetAttributeRequest {
            unique_identifier: Some(id.clone()),
            new_attribute,
        })
        .unwrap();
}

fn findings(guard: &Guard) -> Arc<Mutex<Vec<Finding>>> {
    let found = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&found);
    guard.on_finding(move |finding| into.lock().unwrap().push(finding.clone()));
    found
}

fn rotate(guard: &Guard, client: &mut Client, recipe: &str) -> Result<Rotated, KeyError> {
    guard.rotate(client, recipe, "k", RotateOptions::default())
}

#[test]
fn a_name_gives_the_one_active_key_or_an_error() {
    for &version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let pair = active(&mut client, &shared, &guard, "signing", "pair");
        assert_eq!(
            guard.key(&mut client, "pair").unwrap(),
            pair.unique_identifier
        );
        assert_eq!(
            Some(guard.key(&mut client, "pair-public").unwrap()),
            pair.public_key
        );

        // None: a key that is not Active does not count.
        let first = guard
            .create_key(&mut client, "dek", "k")
            .unwrap()
            .unique_identifier;
        let why = refusal(guard.key(&mut client, "k"));
        assert!(
            why.starts_with("no Active key is named \"k\"")
                && why.contains(&format!("{first} is, and it is Pre-Active")),
            "{why}"
        );
        let error = guard.key(&mut client, "nobody").unwrap_err();
        assert!(matches!(error, KeyError::NotFound(_)), "{error:?}");
        assert_eq!(error.to_string(), "no Active key is named \"nobody\"");
        client.activate(&first).send().unwrap();
        assert_eq!(guard.key(&mut client, "k").unwrap(), first);

        // Two: neither is chosen, also when the server says there are two
        // and gives one.
        shared.0.lock().unwrap().repeats_names = true;
        let second = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
        let why = refusal(guard.key(&mut client, "k"));
        assert!(
            why.starts_with("more than one Active key is named \"k\"")
                && why.contains(&first.to_string())
                && why.contains(&second.to_string()),
            "{why}"
        );
        shared.0.lock().unwrap().longest_page = 1;
        let error = guard.key(&mut client, "k").unwrap_err();
        assert!(matches!(error, KeyError::Several { .. }), "{error:?}");
        let error = rotate(&guard, &mut client, "dek").unwrap_err();
        assert!(matches!(error, KeyError::Several { .. }), "{error:?}");
        assert!(!sent(&shared).contains(&Operation::ReKey));
    }
}

/// It may give one at a time and not say how many there are.
#[test]
fn a_key_is_the_only_one_with_its_name_if_that_is_known() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let first = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
    shared.0.lock().unwrap().longest_page = 1;
    let locates = |shared: &Shared| {
        let sent = sent(shared);
        sent.iter().filter(|of| **of == Operation::Locate).count()
    };
    for (says, asked) in [(true, 1), (false, 2)] {
        let mut server = shared.0.lock().unwrap();
        server.says_located_items = says;
        server.received.clear();
        drop(server);
        assert_eq!(guard.key(&mut client, "k").unwrap(), first);
        assert_eq!(locates(&shared), asked);
    }
    // The same one again: it may not be the only one.
    shared.0.lock().unwrap().ignores_offset_items = true;
    let error = guard.key(&mut client, "k").unwrap_err();
    assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
    let error = rotate(&guard, &mut client, "dek").unwrap_err();
    assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
    assert!(!sent(&shared).contains(&Operation::ReKey));

    let mut server = shared.0.lock().unwrap();
    (server.ignores_offset_items, server.repeats_names) = (false, true);
    server.longest_page = usize::MAX;
    drop(server);
    active(&mut client, &shared, &guard, "dek", "k");
    shared.0.lock().unwrap().longest_page = 1;
    let error = guard.key(&mut client, "k").unwrap_err();
    assert!(matches!(error, KeyError::Several { .. }), "{error:?}");
}

#[test]
fn a_rotation_moves_the_name_and_leaves_the_old_key() {
    for &version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let old = active(&mut client, &shared, &guard, "dek", "k");
        let encrypt = client.encrypt(&old.unique_identifier, b"before".to_vec());
        let encrypted = encrypt.send().unwrap().data.unwrap();
        shared.0.lock().unwrap().received.clear();

        let rotated = rotate(&guard, &mut client, "dek").unwrap();
        // The mark was right already: nothing was written.
        assert_eq!(
            sent(&shared),
            [
                Operation::Locate,
                Operation::GetAttributes,
                Operation::ReKey,
                Operation::GetAttributes,
                Operation::GetAttributes
            ]
        );
        assert_eq!(rotated.problems, []);
        assert_eq!(rotated.replaced, old);
        assert_eq!(rotated.state, Some(State::Active));
        assert_eq!(rotated.replaced_state, Some(State::Active));
        let new = rotated.created.unique_identifier;
        assert_ne!(new, old.unique_identifier);
        assert_eq!(guard.key(&mut client, "k").unwrap(), new);
        let decrypt = client.decrypt(&old.unique_identifier, encrypted.as_slice().to_vec());
        assert_eq!(decrypt.send().unwrap().data.unwrap().as_slice(), b"before");
    }
}

#[test]
fn a_key_pair_rotates_whole() {
    for &version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let old = active(&mut client, &shared, &guard, "signing", "k");
        guard.set_policy(policy(2));
        let rotated = rotate(&guard, &mut client, "signing").unwrap();
        assert_eq!(rotated.problems, []);
        assert_eq!(rotated.replaced, old);
        assert_eq!(rotated.public_state, Some(State::Active));
        assert_eq!(rotated.replaced_public_state, Some(State::Active));
        let public = rotated.created.public_key.unwrap();
        assert_eq!(guard.key(&mut client, "k-public").unwrap(), public);
        // Both keys say the policies in force now.
        for id in [&rotated.created.unique_identifier, &public] {
            let marks = information(&mut client, id);
            assert_eq!(marks.len(), 1);
            assert!(marks[0].1.contains("\"serial\":2"), "{marks:?}");
        }
        // By the name of the public key there is nothing to rotate.
        let why =
            refusal(guard.rotate(&mut client, "signing", "k-public", RotateOptions::default()));
        assert!(
            why.contains("is Public Key") && why.contains("says Private Key"),
            "{why}"
        );
    }
}

#[test]
fn what_is_not_the_recipe_s_is_refused_before_anything_changes() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    for (recipe, expected) in [
        (
            "short",
            "the Cryptographic Length of fake-1, named \"k\", is 256, and the recipe \"short\" says 128",
        ),
        (
            "camellia",
            "the Cryptographic Algorithm of fake-1, named \"k\", is AES, and the recipe \"camellia\" says Camellia",
        ),
        ("signing", "is Symmetric Key"),
        ("token", "makes a Secret Data"),
        ("nothing", "has a recipe \"nothing\""),
    ] {
        let why = refusal(rotate(&guard, &mut client, recipe));
        assert!(why.contains(expected), "{why}");
    }
    // What the server does not say is not taken for right.
    for tag in [
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::ObjectType,
    ] {
        shared.0.lock().unwrap().hides = vec![tag];
        let why = refusal(rotate(&guard, &mut client, "dek"));
        assert!(why.starts_with("the server does not say the "), "{why}");
    }
    for tag in [Tag::State, Tag::Name] {
        shared.0.lock().unwrap().hides = vec![tag];
        let why = refusal(rotate(&guard, &mut client, "dek"));
        assert!(why.contains("its attributes do not say so"), "{why}");
    }
    assert!(!sent(&shared).contains(&Operation::ReKey));
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
}

#[test]
fn a_policy_or_a_server_that_refuses_re_key_leaves_the_key_as_it_was() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
    shared.0.lock().unwrap().refuses = vec![Operation::ReKey];
    let error = rotate(&guard, &mut client, "dek").unwrap_err();
    assert!(
        matches!(error, KeyError::Client(Error::Server { .. })),
        "{error:?}"
    );
    assert_eq!(guard.key(&mut client, "k").unwrap(), old);

    shared.0.lock().unwrap().refuses.clear();
    shared.0.lock().unwrap().received.clear();
    let overlap = "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
rules:
  - rule: overlap
    operations: [Re-key]
    field: Offset
    require: true
";
    guard.set_policy(Policy::from_yaml(overlap).unwrap());
    let why = refusal(rotate(&guard, &mut client, "dek"));
    assert!(why.contains("rule \"overlap\""), "{why}");
    assert!(!sent(&shared).contains(&Operation::ReKey));
    let options = RotateOptions::default().offset(60);
    guard.rotate(&mut client, "dek", "k", options).unwrap();
}

#[test]
fn the_mark_is_written_again_beside_the_program_s_own() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
    let own = ApplicationSpecificInformation {
        namespace: "ledger".to_string(),
        data: Some("mine".to_string()),
    };
    client
        .send(&AddAttributeRequest {
            unique_identifier: Some(old),
            new_attribute: Attribute::ApplicationSpecificInformation(own),
        })
        .unwrap();
    guard.set_policy(policy(2));
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.problems, []);
    // The one to replace is named: there are two.
    let modified = format!("{:?}", shared.0.lock().unwrap().received);
    assert!(modified.contains("CurrentAttribute"), "{modified}");
    let mut texts = information(&mut client, &rotated.created.unique_identifier);
    texts.sort();
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert_eq!(texts[0].0, TAG_NAMESPACE);
    assert!(texts[0].1.contains("\"serial\":2") && texts[0].1.contains("\"recipe\":\"dek\""));
    assert_eq!(texts[1], ("ledger".to_string(), "mine".to_string()));

    // In another place, where the key has none yet.
    guard.set_tag(PolicyTag::VendorAttribute);
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.problems, []);
    assert!(sent(&shared).contains(&Operation::AddAttribute));

    // Nowhere: nothing is written.
    guard.set_tag(PolicyTag::Off);
    guard.set_policy(policy(3));
    shared.0.lock().unwrap().received.clear();
    rotate(&guard, &mut client, "dek").unwrap();
    assert!(!sent(&shared).contains(&Operation::ModifyAttribute));
    assert!(!sent(&shared).contains(&Operation::AddAttribute));
}

#[test]
fn a_mark_that_cannot_be_written_is_a_finding_and_the_rotation_stands() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    let found = findings(&guard);
    guard.set_policy(policy(2));
    shared.0.lock().unwrap().refuses = vec![Operation::ModifyAttribute];
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    let new = rotated.created.unique_identifier.clone();
    assert_eq!(guard.key(&mut client, "k").unwrap(), new);
    assert_eq!(rotated.state, Some(State::Active));
    assert_eq!(rotated.problems.len(), 1);
    let finding = found.lock().unwrap().pop().unwrap();
    assert_eq!(finding.kind, FindingKind::NotMarked);
    assert_eq!(finding.message, rotated.problems[0].message);
    assert_eq!(kinds(&rotated), [RotationProblemKind::NotMarked]);
    assert!(
        finding.message.contains(&new.to_string()) && finding.message.contains("Permission Denied"),
        "{finding:?}"
    );

    // A Description of the program's is not written over.
    guard.set_tag(PolicyTag::Description);
    client
        .send(&AddAttributeRequest {
            unique_identifier: Some(new),
            new_attribute: Attribute::Description("the ledger's".to_string()),
        })
        .unwrap();
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert!(
        rotated.problems[0].message.contains("one of the program's"),
        "{:?}",
        rotated.problems
    );
    assert_eq!(
        read(
            &mut client,
            &rotated.created.unique_identifier,
            Tag::Description
        ),
        [Attribute::Description("the ledger's".to_string())]
    );
}

#[test]
fn a_new_key_the_server_leaves_pre_active_is_activated() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    shared.0.lock().unwrap().rekeyed_state = Some(State::PreActive);
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.state, Some(State::Active));
    let new = rotated.created.unique_identifier;
    assert_eq!(guard.key(&mut client, "k").unwrap(), new);

    // It cannot be: the program has its identifier, and why.
    shared.0.lock().unwrap().refuses_once_rekeyed = vec![Operation::Activate];
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.state, Some(State::PreActive));
    assert_eq!(rotated.replaced.unique_identifier, new);
    let new = rotated.created.unique_identifier.to_string();
    assert_eq!(rotated.problems.len(), 1);
    assert!(
        rotated.problems[0]
            .message
            .starts_with(&format!("the new key {new} could not be activated")),
        "{:?}",
        rotated.problems
    );
    assert_eq!(kinds(&rotated), [RotationProblemKind::NotActive]);
    // Asked for by its name, the program is told of it again.
    let why = refusal(guard.key(&mut client, "k"));
    assert!(why.contains(&new), "{why}");

    // Nor is another state taken for right.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    shared.0.lock().unwrap().rekeyed_state = Some(State::Deactivated);
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.state, Some(State::Deactivated));
    assert!(
        rotated.problems[0]
            .message
            .ends_with("its state is Deactivated")
    );
    assert_eq!(kinds(&rotated), [RotationProblemKind::NotActive]);
}

#[test]
fn an_offset_leaves_an_overlap_if_the_server_does() {
    for deactivates in [false, true] {
        let (mut client, shared, guard) = connected(Version::V2_1);
        active(&mut client, &shared, &guard, "dek", "k");
        shared.0.lock().unwrap().deactivates_rekeyed = deactivates;
        let options = RotateOptions::default().offset(3600);
        let rotated = guard.rotate(&mut client, "dek", "k", options).unwrap();
        assert_eq!(rotated.state, Some(State::PreActive));
        assert!(!sent(&shared).contains(&Operation::Activate));
        // Until it passes, the name has no Active key.
        assert!(refusal(guard.key(&mut client, "k")).starts_with("no Active key"));
        if deactivates {
            assert_eq!(rotated.replaced_state, Some(State::Deactivated));
            assert_eq!(kinds(&rotated), [RotationProblemKind::ReplacedNotActive]);
        } else {
            assert_eq!(rotated.replaced_state, Some(State::Active));
            assert_eq!(rotated.problems, []);
        }
    }
}

#[test]
fn whatever_fails_after_the_re_key_the_program_gets_the_new_key() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &shared, &guard, "signing", "k");
    let found = findings(&guard);
    shared.0.lock().unwrap().refuses_once_rekeyed = vec![Operation::GetAttributes];
    let rotated = rotate(&guard, &mut client, "signing").unwrap();
    assert_eq!(rotated.replaced, old);
    assert_eq!((rotated.state, rotated.replaced_state), (None, None));
    let private = rotated.created.unique_identifier;
    let public = rotated.created.public_key.unwrap();
    // Two for each new key (its state, its mark), one for each old one.
    assert_eq!(rotated.problems.len(), 6, "{:?}", rotated.problems);
    for id in [&private, &public, &old.unique_identifier] {
        assert!(
            rotated
                .problems
                .iter()
                .any(|p| p.message.contains(&id.to_string())),
            "{id}: {:?}",
            rotated.problems
        );
    }
    assert_eq!(found.lock().unwrap().len(), 2);
}

/// Gives the key `id` this *Initial Date*, and *Activation Date* if any.
fn date(client: &mut Client, id: &Identifier, initial: i64, activation: Option<i64>) {
    set(client, id, Attribute::InitialDate(initial));
    if let Some(activation) = activation {
        set(client, id, Attribute::ActivationDate(activation));
    }
}

fn days_ago(days: i64) -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(now.as_secs()).unwrap() - days * 86_400
}

#[test]
fn a_key_is_rotated_when_it_is_older_than_its_recipe_says() {
    let due = |initial: Option<i64>, activation: Option<i64>| {
        let (mut client, shared, guard) = connected(Version::V2_1);
        let id = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
        match initial {
            Some(initial) => date(&mut client, &id, initial, activation),
            None => shared.0.lock().unwrap().hides = vec![Tag::InitialDate],
        }
        let options = RotateOptions::default();
        let first = guard.rotate_if_due(&mut client, "dek", "k", options);
        // Whatever it did, the key is not due again: Re-key copied its
        // Activation Date, which is as old as it was.
        if let Ok(Some(_)) = &first {
            let again = guard.rotate_if_due(&mut client, "dek", "k", options);
            assert_eq!(again.unwrap(), None);
        }
        first.map(|rotated| rotated.is_some())
    };
    assert!(due(Some(days_ago(91)), None).unwrap());
    assert!(due(Some(days_ago(90)), None).unwrap());
    assert!(due(Some(days_ago(200)), Some(days_ago(91))).unwrap());
    assert!(!due(Some(days_ago(89)), None).unwrap());
    // In use for less than its age.
    assert!(!due(Some(days_ago(200)), Some(days_ago(89))).unwrap());
    // Copied by an earlier rotation.
    assert!(!due(Some(days_ago(1)), Some(days_ago(200))).unwrap());
    // Not said: neither rotated nor taken for new.
    let why = refusal(due(None, None));
    assert!(why.contains("cannot be known"), "{why}");
    // A clock a little ahead is no reason to stop; years are.
    assert!(!due(Some(days_ago(0) + 60), None).unwrap());
    for ahead in [(days_ago(-1), None), (days_ago(200), Some(days_ago(-1)))] {
        let error = due(Some(ahead.0), ahead.1).unwrap_err();
        assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
    }
}

#[test]
fn a_recipe_without_rotate_every_is_never_due_and_nothing_is_sent() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "short", "k");
    let options = RotateOptions::default();
    let rotated = guard.rotate_if_due(&mut client, "short", "k", options);
    assert_eq!(rotated.unwrap(), None);
    assert!(sent(&shared).is_empty());
    refusal(guard.rotate_if_due(&mut client, "nothing", "k", options));
}

#[test]
fn a_key_the_program_made_otherwise_is_compared_too() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let made = client
        .create_symmetric_key(CryptographicAlgorithm::Blowfish, 256, KeyPurpose::Encrypt)
        .unwrap()
        .name("k")
        .send()
        .unwrap();
    client.activate(&made.unique_identifier).send().unwrap();
    let why = refusal(rotate(&guard, &mut client, "dek"));
    assert!(
        why.contains("Blowfish") && why.contains("says AES"),
        "{why}"
    );
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
}

/// A connection that does something to the server before the request
/// `turn`, counted from 0.
struct Meanwhile<F>(Shared, usize, F);

impl<F: FnMut(&Shared, usize) + Send> Transport for Meanwhile<F> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        (self.2)(&self.0, self.1);
        self.1 += 1;
        self.0.exchange(request)
    }
}

#[test]
fn a_new_key_without_the_name_is_a_problem() {
    // Another program rotates it between the read and the Re-key.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    let other = guard.clone();
    let race = move |shared: &Shared, turn| {
        if turn == 2 {
            let mut client = Client::over(shared.clone(), Version::V2_1);
            let first = rotate(&other, &mut client, "dek").unwrap();
            assert_eq!(first.problems, []);
        }
    };
    let mut slow = Client::over(Meanwhile(shared.clone(), 0, race), Version::V2_1);
    let rotated = rotate(&guard, &mut slow, "dek").unwrap();
    assert_eq!(kinds(&rotated), [RotationProblemKind::NameNotMoved]);
    let new = rotated.created.unique_identifier;
    assert!(rotated.problems[0].message.contains(&new.to_string()));
    assert_ne!(guard.key(&mut client, "k").unwrap(), new);

    // A server that does not move names: said of each key of a pair.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "signing", "k");
    shared.0.lock().unwrap().keeps_names = true;
    let rotated = rotate(&guard, &mut client, "signing").unwrap();
    // And of each old key, which still has it.
    assert_eq!(kinds(&rotated), [RotationProblemKind::NameNotMoved; 4]);
    for name in ["[\"k\"]", "[\"k-public\"]"] {
        let told = |problem: &&kmipkit_agility::RotationProblem| problem.message.contains(name);
        assert_eq!(rotated.problems.iter().filter(told).count(), 2);
    }

    // Names that come unreadable are not known to have moved.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    let garble = |shared: &Shared, turn| {
        if turn == 3 {
            shared.0.lock().unwrap().garbles = vec![Tag::Name];
        }
    };
    let mut client = Client::over(Meanwhile(shared.clone(), 0, garble), Version::V2_1);
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(kinds(&rotated), [RotationProblemKind::Unread]);
}

#[test]
fn a_key_whose_dates_would_end_the_new_one_is_not_rotated() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
    // Once: the clock may go on to the next second.
    let far = days_ago(-400);
    for passed in [
        Attribute::ProtectStopDate(days_ago(1)),
        Attribute::DeactivationDate(days_ago(1)),
    ] {
        set(&mut client, &id, passed.clone());
        shared.0.lock().unwrap().received.clear();
        let error = rotate(&guard, &mut client, "dek").unwrap_err();
        assert!(
            matches!(&error, KeyError::Expired(why) if why.contains(passed.tag().known().unwrap().name())),
            "{error:?}"
        );
        assert!(!sent(&shared).contains(&Operation::ReKey));
        // Nor is it called due.
        set(&mut client, &id, Attribute::InitialDate(days_ago(200)));
        let options = InventoryOptions::default();
        let inventory = guard.inventory(&mut client, options).unwrap();
        assert_eq!(inventory.keys[0].due, Some(false));
        set(
            &mut client,
            &id,
            match passed {
                Attribute::ProtectStopDate(_) => Attribute::ProtectStopDate(far),
                _ => Attribute::DeactivationDate(far),
            },
        );
    }
    shared.0.lock().unwrap().garbles = vec![Tag::ProtectStopDate];
    let error = rotate(&guard, &mut client, "dek").unwrap_err();
    assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
    shared.0.lock().unwrap().garbles.clear();

    // Copied, and far enough: nothing to say.
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.problems, []);
    let new = rotated.created.unique_identifier;
    let stop = read(&mut client, &new, Tag::ProtectStopDate);
    assert_eq!(stop, [Attribute::ProtectStopDate(far)]);
    // Before its next rotation, in 90 days.
    set(&mut client, &new, Attribute::ProtectStopDate(days_ago(-30)));
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(kinds(&rotated), [RotationProblemKind::Dates]);

    // An Offset moves the dates as far as the Activation Date: what has
    // passed for the old key has not for the new one.
    let id = rotated.created.unique_identifier;
    set(&mut client, &id, Attribute::ActivationDate(days_ago(300)));
    set(&mut client, &id, Attribute::ProtectStopDate(days_ago(100)));
    let options = RotateOptions::default().offset(0);
    let rotated = guard.rotate(&mut client, "dek", "k", options).unwrap();
    assert_eq!(rotated.problems, []);
    let stop = read(
        &mut client,
        &rotated.created.unique_identifier,
        Tag::ProtectStopDate,
    );
    assert!(matches!(stop[..], [Attribute::ProtectStopDate(date)] if date > days_ago(-199)));
}

#[test]
fn the_dates_of_both_keys_of_a_pair_count() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let pair = active(&mut client, &shared, &guard, "signing", "k");
    let public = pair.public_key.unwrap();
    // Re-key Key Pair does not move the Protect Stop Date with an Offset.
    for id in [&pair.unique_identifier, &public] {
        set(&mut client, id, Attribute::ActivationDate(days_ago(300)));
    }
    let stop = Attribute::ProtectStopDate(days_ago(1));
    set(&mut client, &public, stop);
    for options in [
        RotateOptions::default(),
        RotateOptions::default().offset(60),
    ] {
        let rotated = guard.rotate(&mut client, "signing", "k", options);
        assert!(matches!(rotated, Err(KeyError::Expired(why)) if why.contains("public key")));
    }
    // A public key that only verifies goes on doing it.
    let verifies = Attribute::CryptographicUsageMask(kmipkit::spec::CryptographicUsageMask::VERIFY);
    set(&mut client, &public, verifies);
    assert_eq!(rotate(&guard, &mut client, "signing").unwrap().problems, []);
}

#[test]
fn a_new_key_that_cannot_protect_data_is_a_problem() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &shared, &guard, "short", "k").unique_identifier;
    // Someone ends the key between the read and the Re-key.
    let end = move |shared: &Shared, turn| {
        if turn == 2 {
            let mut client = Client::over(shared.clone(), Version::V2_1);
            set(&mut client, &id, Attribute::ProtectStopDate(days_ago(1)));
        }
    };
    let mut client = Client::over(Meanwhile(shared.clone(), 0, end), Version::V2_1);
    let rotated = rotate(&guard, &mut client, "short").unwrap();
    assert_eq!(kinds(&rotated), [RotationProblemKind::Dates]);
    assert!(rotated.problems[0].message.contains("cannot protect data"));
}

#[test]
fn a_server_that_does_not_look_at_the_name_gives_no_key() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "other");
    shared.0.lock().unwrap().locates_names = fake::NameSearch::Ignored;
    let error = guard.key(&mut client, "k").unwrap_err();
    assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
    let error = rotate(&guard, &mut client, "dek").unwrap_err();
    assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
    guard.key(&mut client, "other").unwrap();
    // Nor is a key whose state is not said taken for Active.
    shared.0.lock().unwrap().says_states = false;
    let error = guard.key(&mut client, "other").unwrap_err();
    assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
    assert!(!sent(&shared).contains(&Operation::ReKey));
}

#[test]
fn a_key_of_another_recipe_is_not_rotated_with_this_one() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &shared, &guard, "wrapping", "k").unique_identifier;
    let error = rotate(&guard, &mut client, "data").unwrap_err();
    assert!(
        matches!(&error, KeyError::NotAsRecipe(why) if why.contains("Cryptographic Usage Mask") && why.contains("[Encrypt, Decrypt]")),
        "{error:?}"
    );
    // `dek` says no usage mask: the mark tells.
    let error = rotate(&guard, &mut client, "dek").unwrap_err();
    assert!(
        matches!(&error, KeyError::NotAsRecipe(why) if why.contains("recipe \"wrapping\", not \"dek\"")),
        "{error:?}"
    );
    shared.0.lock().unwrap().hides = vec![Tag::CryptographicUsageMask];
    let error = rotate(&guard, &mut client, "wrapping").unwrap_err();
    assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
    assert!(!sent(&shared).contains(&Operation::ReKey));
    shared.0.lock().unwrap().hides.clear();
    assert_eq!(
        rotate(&guard, &mut client, "wrapping")
            .unwrap()
            .replaced
            .unique_identifier,
        id
    );

    // Without a mark, the attributes are enough.
    guard.set_mode(Mode::Off);
    let made = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("plain")
        .send()
        .unwrap();
    client.activate(&made.unique_identifier).send().unwrap();
    let options = RotateOptions::default();
    let rotated = guard.rotate(&mut client, "dek", "plain", options).unwrap();
    assert_eq!(rotated.problems, []);
}

#[test]
fn the_states_of_both_old_keys_are_looked_at() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let pair = active(&mut client, &shared, &guard, "signing", "k");
    let public = pair.public_key.unwrap();
    // Locate, the two reads, then the Re-key.
    let revoke = move |shared: &Shared, turn| {
        if turn == 3 {
            let mut client = Client::over(shared.clone(), Version::V2_0);
            let code = kmipkit::spec::RevocationReasonCode::CessationOfOperation;
            let reason = kmipkit::protocol::attributes::RevocationReason {
                code: code.into(),
                message: None,
            };
            client.revoke(&public, reason).send().unwrap();
        }
    };
    shared.0.lock().unwrap().versions = vec![Version::V2_1, Version::V2_0];
    let mut slow = Client::over(Meanwhile(shared.clone(), 0, revoke), Version::V2_1);
    let options = RotateOptions::default().offset(3600);
    let rotated = guard.rotate(&mut slow, "signing", "k", options).unwrap();
    assert_eq!(rotated.replaced_state, Some(State::Active));
    assert_eq!(rotated.replaced_public_state, Some(State::Deactivated));
    let kind = RotationProblemKind::ReplacedNotActive;
    assert!(kinds(&rotated).contains(&kind), "{:?}", rotated.problems);

    // Not said.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    let hide = |shared: &Shared, turn| {
        if turn == 4 {
            shared.0.lock().unwrap().says_states = false;
        }
    };
    let mut slow = Client::over(Meanwhile(shared.clone(), 0, hide), Version::V2_1);
    let rotated = rotate(&guard, &mut slow, "dek").unwrap();
    assert_eq!(rotated.replaced_state, None);
    assert_eq!(kinds(&rotated), [RotationProblemKind::Unread]);
}

#[test]
fn a_pair_whose_public_key_is_not_known_is_not_rotated() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "signing", "k");
    shared.0.lock().unwrap().hides = vec![Tag::Link];
    let why = refusal(rotate(&guard, &mut client, "signing"));
    assert!(why.contains("which is the public key"), "{why}");
    assert!(!sent(&shared).contains(&Operation::ReKeyKeyPair));
}

#[test]
fn a_rule_that_requires_an_attribute_is_about_making_not_copying() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "signing", "pair");
    active(&mut client, &shared, &guard, "dek", "k");
    let with = |rule: &str| {
        let rules = format!("format: 1\nname: payments\nrules:\n{rule}");
        guard.set_policy(Policy::from_yaml(&rules).unwrap());
    };
    let mut decide = |rule: &str| {
        with(rule);
        let hook = guard.hook();
        let pair = kmipkit::protocol::operations::ReKeyKeyPairRequest::default();
        let key = kmipkit::protocol::operations::ReKeyRequest::default();
        client.set_request_hook(hook);
        [client.send(&pair).map(drop), client.send(&key).map(drop)]
            .map(|result| matches!(result, Err(Error::Refused(_))))
    };
    let types = "object_types: [Private Key, Public Key, Symmetric Key]";
    let mask = "field: Cryptographic Usage Mask\n    require: true";
    assert_eq!(
        decide(&format!("  - rule: r\n    {types}\n    {mask}\n")),
        [false, false]
    );
    assert_eq!(
        decide(&format!("  - rule: r\n    {mask}\n")),
        [false, false]
    );
    // It names them: it is about what they say.
    let named = "operations: [Create, Re-key, Re-key Key Pair]";
    assert_eq!(
        decide(&format!("  - rule: r\n    {named}\n    {mask}\n")),
        [true, true]
    );
    assert_eq!(
        decide("  - rule: r\n    field: Offset\n    require: true\n"),
        [true, true]
    );
    // What is not an attribute is of the request.
    assert_eq!(
        decide(
            "  - rule: r\n    operations: [Re-key, Re-key Key Pair]\n    field: Offset\n    require: true\n"
        ),
        [true, true]
    );
    // And what a Re-key asks for is still judged.
    let asked = kmipkit::protocol::operations::ReKeyRequest {
        attributes: Some(vec![Attribute::CryptographicLength(128)]),
        ..Default::default()
    };
    for effect in ["allow: 256", "deny: 128"] {
        with(&format!(
            "  - rule: r\n    field: Cryptographic Length\n    {effect}\n"
        ));
        assert!(matches!(client.send(&asked), Err(Error::Refused(_))));
    }
}

/// Nothing was sent: said only of what is refused before the first request.
#[test]
fn a_refusal_after_a_request_does_not_say_that_nothing_was_sent() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    let options = RotateOptions::default();
    let error = guard.rotate(&mut client, "none", "k", options).unwrap_err();
    assert!(
        matches!(&error, KeyError::Client(Error::Refused(_))),
        "{error:?}"
    );
    assert!(Error::from(error).nothing_was_sent());
    assert!(sent(&shared).is_empty());

    // The hook lets it look for the key, and not replace it.
    let refuses = |operation: Operation| {
        move |message: &RequestMessage| match message.batch_items[0].operation == operation {
            true => Verdict::Refuse("not now".into()),
            false => Verdict::Send,
        }
    };
    client.set_request_hook(refuses(Operation::ReKey));
    let error = guard.rotate(&mut client, "dek", "k", options).unwrap_err();
    let KeyError::Client(later @ Error::LaterRequest(_)) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(later.kind(), kmipkit::ErrorKind::Refused);
    assert!(!later.nothing_was_sent() && !sent(&shared).is_empty());
    client.set_request_hook(refuses(Operation::Locate));
    let error = guard.rotate(&mut client, "dek", "k", options).unwrap_err();
    assert!(
        matches!(error, KeyError::Client(Error::Refused(_))),
        "{error:?}"
    );
    client.set_request_hook(refuses(Operation::GetAttributes));
    let error = guard.key(&mut client, "k").unwrap_err();
    assert!(
        matches!(error, KeyError::Client(Error::LaterRequest(_))),
        "{error:?}"
    );

    // What was found of a key, made an error of the library.
    client.set_request_hook(guard.hook());
    let error = Error::from(guard.key(&mut client, "nobody").unwrap_err());
    assert_eq!(error.kind(), kmipkit::ErrorKind::Refused);
    assert!(!error.nothing_was_sent());
}

#[test]
fn the_public_key_has_to_be_what_the_recipe_says_too() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "signing", "k");
    let text = "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
    public_key_attributes: {Cryptographic Usage Mask: [Verify, Encrypt]}
";
    guard.set_policy(Policy::from_yaml(text).unwrap());
    let why = refusal(rotate(&guard, &mut client, "signing"));
    assert!(why.contains("public key"), "{why}");
    assert!(!sent(&shared).contains(&Operation::ReKeyKeyPair));
}

/// The panic would lose the new key: it refuses the request, as any refusal of
/// a hook, and the rotation says what it did not do.
#[test]
fn a_hook_that_panics_after_the_re_key_does_not_lose_the_new_key() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &shared, &guard, "dek", "orders");
    let hook = guard.hook();
    client.set_request_hook(move |message| {
        assert!(!sent(&shared).contains(&Operation::ReKey), "of the hook");
        hook(message)
    });
    let options = RotateOptions::default();
    let rotated = guard.rotate(&mut client, "dek", "orders", options).unwrap();
    assert_ne!(rotated.created.unique_identifier, old.unique_identifier);
    assert!(!rotated.problems.is_empty());
}

/// A recipe that says that its keys stay in the server.
fn kept_in(serial: u64) -> Policy {
    Policy::from_yaml(&format!(
        "format: 1
name: payments
serial: {serial}
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256, Sensitive: true, Extractable: false}}
"
    ))
    .unwrap()
}

/// *Re-key* gives the new key what the old one has: one that may leave the
/// server is not what such a recipe says, and is replaced.
#[test]
fn a_key_that_may_leave_the_server_is_not_what_a_recipe_that_keeps_it_says() {
    for &version in Version::ALL {
        for leaves in [Attribute::Sensitive(false), Attribute::Extractable(true)] {
            let (mut client, shared, guard) = connected(version);
            let old = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
            guard.set_policy(kept_in(2));
            // It is not known: nothing is said of it.
            let new = rotate(&guard, &mut client, "dek").unwrap();
            assert_eq!(new.problems, []);
            let new = new.created.unique_identifier;
            assert_ne!(new, old);

            set(&mut client, &new, leaves.clone());
            shared.0.lock().unwrap().received.clear();
            let why = rotate(&guard, &mut client, "dek").unwrap_err();
            assert!(matches!(why, KeyError::NotAsRecipe(_)), "{why:?}");
            assert!(!sent(&shared).contains(&Operation::ReKey));

            let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
            assert_eq!(migrated.problems, []);
            let new = migrated.created.unique_identifier;
            let says = |client: &mut Client, tag| read(client, &new, tag);
            assert_eq!(
                says(&mut client, Tag::Sensitive),
                [Attribute::Sensitive(true)]
            );
            let kept = [Attribute::Extractable(false)];
            assert_eq!(says(&mut client, Tag::Extractable), kept);
            // One that is kept is rotated.
            rotate(&guard, &mut client, "dek").unwrap();
        }
    }
}

/// What the server calls a key is no line of its own: not in an error, nor in
/// a problem, nor in the log.
#[test]
fn what_a_server_calls_a_key_is_on_one_line() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
    let to = "9\nanother line";
    shared.0.lock().unwrap().renumber(&old.to_string(), to);
    let why = guard.rotate(&mut client, "short", "k", Default::default());
    let why = why.unwrap_err().to_string();
    assert!(why.contains("9\\nanother line"), "{why}");
    assert!(!why.contains('\n'), "{why:?}");
}

/// What keeps a key in the server and cannot be read is not what a server does
/// not say.
#[test]
fn whether_a_key_may_leave_the_server_has_to_be_readable() {
    for tag in [Tag::Sensitive, Tag::Extractable] {
        let (mut client, shared, guard) = connected(Version::V2_1);
        guard.set_policy(kept_in(1));
        active(&mut client, &shared, &guard, "dek", "k");
        shared.0.lock().unwrap().garbles = vec![tag];
        shared.0.lock().unwrap().received.clear();
        let why = rotate(&guard, &mut client, "dek").unwrap_err();
        assert!(matches!(why, KeyError::NotKnown(_)), "{why:?}");
        assert!(!sent(&shared).contains(&Operation::ReKey));
    }
}
