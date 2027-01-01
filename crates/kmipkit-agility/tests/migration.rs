//! A key replaced by one of another kind (decision 0040), against the fake
//! server of the library's tests: what is refused, what a server that does
//! not do what it says leaves, and that a migration that stops anywhere is
//! gone on with, or told.

mod keys;

use keys::{
    Answers, At, Lost, active, after, connected, is_refused, names, over, read, sent, set, turns,
};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Link, Name};
use kmipkit::protocol::operations::{AddAttributeRequest, ReKeyRequest};
use kmipkit::spec::{CryptographicAlgorithm, LinkType, Operation, State, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Guard, KeyError, MIGRATING_SUFFIX, Mode, Policy, Rotated, RotationProblemKind,
};

use RotationProblemKind::{
    Dates, NameNotMoved, NotActive, NotAsRecipe, NotLinked, OtherNames, Unread,
};

fn kinds(migrated: &Rotated) -> Vec<RotationProblemKind> {
    migrated.problems.iter().map(|p| p.kind).collect()
}

fn add(client: &mut Client, id: &Identifier, new_attribute: Attribute) {
    let request = AddAttributeRequest::new(new_attribute)
        .with(|made| made.unique_identifier = Some(id.clone()));
    client.send(&request).unwrap();
}

fn link(kind: LinkType, to: &Identifier) -> Attribute {
    Attribute::Link(Link::new(kind, to.clone()))
}

fn named(name: &str) -> Attribute {
    Attribute::Name(Name::new(name))
}

fn unfinished(error: KeyError, ids: &[&Identifier]) {
    let KeyError::Unfinished(found) = &error else {
        panic!("{error:?}");
    };
    for id in ids {
        assert!(error.to_string().contains(&id.to_string()), "{id}: {error}");
        let data = found.replaced.iter().chain(&found.waiting);
        assert!(data.chain(&found.named).any(|known| known == *id));
    }
    for old in &found.replaced {
        assert!(!found.waiting.contains(old), "{found:?}");
        assert!(
            found
                .message
                .contains(&format!("The data is under {old}: never"))
        );
    }
}

/// What `error` says of each key.
fn parts(error: KeyError) -> (Option<Identifier>, Vec<Identifier>, Vec<Identifier>) {
    match error {
        KeyError::Unfinished(found) => (found.named, found.replaced, found.waiting),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_key_is_replaced_and_keeps_reading_its_data() {
    for &version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let old = active(&mut client, &guard, "dek", "k");
        let id = &old.unique_identifier;
        let encrypted = client.encrypt(id, b"before".to_vec()).send().unwrap().data;
        assert_eq!(guard.migrate(&mut client, "dek", "k").unwrap(), None);
        guard.set_policy(after());
        // A rotation does not do it.
        let rotated = guard.rotate(&mut client, "dek", "k", Default::default());
        assert!(matches!(rotated, Err(KeyError::NotAsRecipe(_))));

        let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
        assert_eq!(migrated.problems, []);
        assert_eq!(migrated.replaced, old);
        assert_eq!(migrated.state, Some(State::Active));
        assert_eq!(migrated.replaced_state, Some(State::Active));
        let new = migrated.created.unique_identifier;
        assert_eq!(guard.key(&mut client, "k").unwrap(), new);
        assert_eq!(names(&mut client, &new), ["k"]);
        assert_eq!(names(&mut client, id), [""; 0]);
        assert_eq!(
            read(&mut client, &new, Tag::CryptographicLength)[0],
            Attribute::CryptographicLength(256)
        );
        let data = encrypted.unwrap().to_vec();
        let read = client.decrypt(id, data).send().unwrap().data.unwrap();
        assert_eq!(read.as_slice(), b"before");
        // Nothing is left to do, and nothing was destroyed or revoked.
        assert_eq!(guard.migrate(&mut client, "dek", "k").unwrap(), None);
        let sent = sent(&shared);
        for never in [Operation::Destroy, Operation::Revoke, Operation::Deactivate] {
            assert!(!sent.contains(&never));
        }
        // The new one rotates, and migrates again later.
        let rotated = guard.rotate(&mut client, "dek", "k", Default::default());
        assert_eq!(rotated.unwrap().problems, []);
        guard.set_policy(keys::before());
        let again = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
        assert_eq!(again.problems, []);
    }
}

#[test]
fn both_keys_of_a_pair_are_replaced() {
    for (version, refers) in keys::servers() {
        let (mut client, shared, guard) = connected(version);
        keys::set_refers(&shared, refers);
        let old = active(&mut client, &guard, "signing", "k");
        guard.set_policy(after());
        let migrated = guard.migrate(&mut client, "signing", "k").unwrap().unwrap();
        assert_eq!(migrated.problems, []);
        assert_eq!(migrated.replaced, old);
        for state in [
            migrated.state,
            migrated.public_state,
            migrated.replaced_state,
            migrated.replaced_public_state,
        ] {
            assert_eq!(state, Some(State::Active));
        }
        let public = migrated.created.public_key.unwrap();
        assert_eq!(guard.key(&mut client, "k-public").unwrap(), public);
        let algorithm = read(&mut client, &public, Tag::CryptographicAlgorithm);
        let ed25519 = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ed25519.into());
        assert_eq!(algorithm, [ed25519]);
    }
}

#[test]
fn what_a_migration_cannot_replace_is_refused_before_anything_is_made() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    active(&mut client, &guard, "signing", "pair");
    guard.set_policy(after());
    let mut refused = |recipe: &str, name: &str| {
        let error = guard.migrate(&mut client, recipe, name).unwrap_err();
        assert_eq!(shared.0.lock().unwrap().stored(), 3, "{error}");
        error
    };
    // Of another recipe in force, of another type, of none, by the public key.
    for (recipe, name) in [("other", "k"), ("signing", "k"), ("signing", "pair-public")] {
        let error = refused(recipe, name);
        assert!(
            matches!(&error, KeyError::NotAsRecipe(why) if why.contains("another key")),
            "{error:?}"
        );
    }
    assert!(matches!(refused("dek", "x"), KeyError::NotFound(_)));
    for recipe in ["token", "nothing"] {
        let error = refused(recipe, "k");
        assert!(matches!(error, KeyError::Client(Error::Refused(_))));
    }
    // What the server does not say is not a reason to make a key.
    for (tag, name, recipe) in [
        (Tag::CryptographicLength, "k", "dek"),
        (Tag::Link, "pair", "signing"),
    ] {
        shared.0.lock().unwrap().hides = vec![tag];
        let error = refused(recipe, name);
        assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
        shared.0.lock().unwrap().hides.clear();
    }
    shared.0.lock().unwrap().garbles = vec![Tag::Link];
    let error = refused("signing", "pair");
    assert!(matches!(error, KeyError::NotKnown(_)), "{error:?}");
}

#[test]
fn a_pair_whose_public_key_has_another_name_is_refused() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let public = active(&mut client, &guard, "signing", "k")
        .public_key
        .unwrap();
    set(&mut client, &public, named("mine"));
    guard.set_policy(after());
    let error = guard.migrate(&mut client, "signing", "k").unwrap_err();
    assert!(matches!(error, KeyError::NotFound(_)), "{error:?}");
    assert_eq!(shared.0.lock().unwrap().stored(), 2);
}

#[test]
fn a_recipe_with_another_name_replaces_the_key_of_the_one_that_is_gone() {
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    let renamed = "format: 1
name: payments
recipes:
  orders:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
";
    guard.set_policy(Policy::from_yaml(renamed).unwrap());
    let migrated = guard.migrate(&mut client, "orders", "k").unwrap().unwrap();
    assert_eq!(migrated.problems, []);
    assert_eq!(guard.migrate(&mut client, "orders", "k").unwrap(), None);
}

#[test]
fn the_rules_are_asked_about_the_name_the_key_will_have() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    let with = |rule: &str| {
        let text = format!(
            "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256}}
rules:
  - rule: about-k
    operations: [Create]
    names: [k]
    {rule}
"
        );
        guard.set_policy(Policy::from_yaml(&text).unwrap());
    };
    with("field: Cryptographic Length\n    deny: 256");
    let error = guard.migrate(&mut client, "dek", "k");
    assert!(is_refused(&error, "about-k"), "{error:?}");
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
    with("field: Comment\n    fill: of k");
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    let new = migrated.created.unique_identifier;
    let comment = read(&mut client, &new, Tag::Comment);
    assert_eq!(comment, [Attribute::Comment("of k".to_string())]);
    assert_eq!(names(&mut client, &new), ["k"]);
}

/// Whatever is lost and wherever, the keys are told, the name leads to one
/// of the two or to none, and calling again ends it or says which keys
/// there are.
#[test]
fn a_connection_lost_anywhere_leaves_a_migration_that_goes_on_or_is_told() {
    for &version in Version::ALL {
        for (recipe, created) in [
            ("dek", Operation::Create),
            ("signing", Operation::CreateKeyPair),
        ] {
            let keys = if recipe == "dek" { 2 } else { 4 };
            let (mut resumed, mut told) = (0, 0);
            for (at, done) in (0..).flat_map(|at| [(at, false), (at, true)]) {
                let (mut client, shared, guard) = connected(version);
                let old = active(&mut client, &guard, recipe, "k");
                guard.set_policy(after());
                shared.0.lock().unwrap().received.clear();
                let lost = Lost {
                    shared: shared.clone(),
                    at,
                    done,
                };
                let first = guard.migrate(&mut over(&guard, lost, version), recipe, "k");
                let made = sent(&shared).contains(&created);
                match &first {
                    Ok(Some(migrated)) if migrated.problems.is_empty() => break,
                    Ok(Some(migrated)) => {
                        assert!(made);
                        assert_eq!(migrated.replaced, old);
                        assert_ne!(migrated.created, old);
                    }
                    // Nothing was made, or its answer was lost.
                    Err(KeyError::Client(error)) => {
                        assert!(error.is_connection_failure());
                        assert!(!made || sent(&shared).last() == Some(&created));
                    }
                    other => panic!("{other:?}"),
                }
                // The name is of one of the two, or of none.
                let in_use = guard.key(&mut client, "k");
                match guard.migrate(&mut client, recipe, "k") {
                    Ok(Some(second)) => {
                        assert_eq!(second.problems, [], "{at} {done}");
                        assert_eq!(second.replaced, old);
                        if let Ok(Some(first)) = &first {
                            assert_eq!(first.created, second.created, "no third key");
                            resumed += 1;
                        }
                    }
                    Ok(None) => {
                        let Ok(Some(first)) = &first else {
                            panic!("{first:?}")
                        };
                        assert_eq!(in_use.unwrap(), first.created.unique_identifier);
                    }
                    Err(error) => {
                        told += 1;
                        assert_eq!(in_use.unwrap(), old.unique_identifier);
                        unfinished(error, &[&old.unique_identifier]);
                        continue;
                    }
                }
                assert_eq!(shared.0.lock().unwrap().stored(), keys);
                let new = guard.key(&mut client, "k").unwrap();
                assert_ne!(new, old.unique_identifier);
                assert_eq!(names(&mut client, &new), ["k"]);
                assert_eq!(guard.migrate(&mut client, recipe, "k").unwrap(), None);
                if let Some(public) = &old.public_key {
                    assert_ne!(guard.key(&mut client, "k-public").unwrap(), *public);
                }
            }
            assert!(resumed >= 6 && told >= 3, "{resumed} {told}");
        }
    }
}

/// Runs a migration of `recipe` that does `what` to the server once the new
/// key is made.
fn once_made(
    recipe: &str,
    mut what: impl FnMut(&keys::fake::Shared) + Send + 'static,
) -> (Client, Guard, Identifier, Rotated) {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, recipe, "k").unique_identifier;
    guard.set_policy(after());
    let mut waiting = true;
    let at = At(shared.clone(), 0, move |shared: &keys::fake::Shared, _| {
        let made = shared.0.lock().unwrap().stored() > if waiting { 1 } else { usize::MAX };
        if made && (recipe_is_made(shared)) {
            waiting = false;
            what(shared);
        }
    });
    let mut client_of = over(&guard, at, Version::V2_1);
    let migrated = guard.migrate(&mut client_of, recipe, "k").unwrap().unwrap();
    client.set_request_hook(guard.hook());
    (client, guard, old, migrated)
}

fn recipe_is_made(shared: &keys::fake::Shared) -> bool {
    let server = shared.0.lock().unwrap();
    server
        .live()
        .iter()
        .any(|key| key.contains(MIGRATING_SUFFIX))
}

#[test]
fn a_new_key_that_is_not_right_does_not_get_the_name() {
    type Change = fn(&mut keys::fake::FakeServer);
    let cases: [(Change, RotationProblemKind); 10] = [
        (|s| s.refuses = vec![Operation::AddAttribute], NotLinked),
        (|s| s.ignores = vec![Operation::AddAttribute], NotLinked),
        (|s| s.refuses = vec![Operation::Activate], NotActive),
        (|s| s.ignores = vec![Operation::Activate], NotActive),
        (|s| s.refuses = vec![Operation::GetAttributes], Unread),
        (|s| s.hides = vec![Tag::CryptographicLength], Unread),
        (|s| s.says_states = false, Unread),
        (|s| s.garbles = vec![Tag::Link], Unread),
        (|s| s.garbles = vec![Tag::Name], Unread),
        (
            |s| s.refuses = vec![Operation::DeleteAttribute, Operation::ModifyAttribute],
            NameNotMoved,
        ),
    ];
    for (index, (change, kind)) in cases.into_iter().enumerate() {
        let shared_of = std::sync::Arc::new(std::sync::Mutex::new(None));
        let keep = shared_of.clone();
        let (mut client, guard, old, migrated) = once_made("dek", move |shared| {
            change(&mut shared.0.lock().unwrap());
            *keep.lock().unwrap() = Some(shared.clone());
        });
        assert_eq!(migrated.problems[0].kind, kind, "{index}");
        assert_eq!(kinds(&migrated).last(), Some(&NameNotMoved), "{index}");
        let new = migrated.created.unique_identifier;
        let says_it = |p: &kmipkit_agility::RotationProblem| p.message.contains(&new.to_string());
        assert!(migrated.problems.iter().any(says_it), "{index}");
        // As it was, once the server is itself again.
        let shared = shared_of.lock().unwrap().take().unwrap();
        let mut server = shared.0.lock().unwrap();
        (server.refuses, server.ignores) = (vec![], vec![]);
        (server.hides, server.garbles) = (vec![], vec![]);
        server.says_states = true;
        drop(server);
        assert_eq!(guard.key(&mut client, "k").unwrap(), old, "{index}");
    }
}

#[test]
fn a_server_that_makes_another_key_than_asked_is_caught() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    guard.set_policy(after());
    shared.0.lock().unwrap().makes_length = Some(128);
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(kinds(&migrated), [NotAsRecipe, NameNotMoved]);
    assert_eq!(guard.key(&mut client, "k").unwrap(), old);
    // Nor is it gone on with: both are told.
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    unfinished(error, &[&old, &migrated.created.unique_identifier]);
    // The answer of Create names the old key.
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    guard.set_policy(after());
    shared.0.lock().unwrap().misnames = Some(Operation::Create);
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(kinds(&migrated), [NotAsRecipe, NameNotMoved]);
    assert_eq!(read(&mut client, &old, Tag::Link), []);
}

#[test]
fn a_new_key_whose_dates_have_passed_does_not_get_the_name() {
    let (_, _, _, migrated) = once_made("dek", |shared| {
        let mut client = Client::over(shared.clone(), Version::V2_1);
        let id = Identifier::from("fake-2");
        set(&mut client, &id, Attribute::ProtectStopDate(1000));
    });
    assert_eq!(kinds(&migrated), [Dates, NameNotMoved]);
}

#[test]
fn a_name_that_cannot_be_given_goes_back() {
    for also in [vec![], vec![Operation::AddAttribute]] {
        let (mut client, shared, guard) = connected(Version::V2_1);
        let old = active(&mut client, &guard, "dek", "k").unique_identifier;
        guard.set_policy(after());
        let goes_back = also.is_empty();
        let refuse = move |shared: &keys::fake::Shared, _| {
            let mut server = shared.0.lock().unwrap();
            let last = server.received.last().map(|m| m.batch_items[0].operation);
            if last == Some(Operation::DeleteAttribute.into()) {
                server.refuses = vec![Operation::ModifyAttribute];
                server.refuses.extend(also.clone());
            }
        };
        let mut at = over(&guard, At(shared.clone(), 0, refuse), Version::V2_1);
        let migrated = guard.migrate(&mut at, "dek", "k").unwrap().unwrap();
        assert_eq!(kinds(&migrated), [NameNotMoved]);
        let in_use = guard.key(&mut client, "k");
        if goes_back {
            assert_eq!(in_use.unwrap(), old);
        } else {
            assert!(matches!(in_use, Err(KeyError::NotFound(_))));
            assert!(
                migrated.problems[0]
                    .message
                    .contains("no key is known to be named")
            );
        }
        // Either way it goes on later.
        shared.0.lock().unwrap().refuses.clear();
        let second = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
        assert_eq!(second.problems, []);
        assert_eq!(second.created, migrated.created);
    }
}

/// A server that answers well and does nothing: the name is always of a key,
/// and the problem says of which.
#[test]
fn a_name_the_server_says_it_moved_is_looked_at() {
    for recipe in ["dek", "signing"] {
        for (ignored, expected) in [
            (
                vec![Operation::DeleteAttribute, Operation::ModifyAttribute],
                "still has it",
            ),
            (vec![Operation::ModifyAttribute], "given back to"),
        ] {
            let (mut client, shared, guard) = connected(Version::V2_1);
            let old = active(&mut client, &guard, recipe, "k");
            guard.set_policy(after());
            shared.0.lock().unwrap().ignores = ignored;
            let migrated = guard.migrate(&mut client, recipe, "k").unwrap().unwrap();
            assert_eq!(kinds(&migrated), [NameNotMoved]);
            let message = &migrated.problems[0].message;
            assert!(message.contains(expected), "{message}");
            assert_eq!(guard.key(&mut client, "k").unwrap(), old.unique_identifier);
            if let Some(public) = &old.public_key {
                assert_eq!(guard.key(&mut client, "k-public").unwrap(), *public);
            }
            shared.0.lock().unwrap().ignores.clear();
            let second = guard.migrate(&mut client, recipe, "k").unwrap().unwrap();
            assert_eq!(second.problems, []);
            assert_eq!(second.created, migrated.created);
        }
    }
    // The private half alone: the second name to move.
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "signing", "k").unique_identifier;
    guard.set_policy(after());
    let ignore = |shared: &keys::fake::Shared, _| {
        let mut server = shared.0.lock().unwrap();
        let moved = server.received.iter().flat_map(|m| &m.batch_items);
        if moved
            .filter(|item| item.operation == Operation::ModifyAttribute)
            .count()
            == 1
        {
            server.ignores = vec![Operation::ModifyAttribute];
        }
    };
    let mut at = over(&guard, At(shared, 0, ignore), Version::V2_1);
    let migrated = guard.migrate(&mut at, "signing", "k").unwrap().unwrap();
    assert_eq!(kinds(&migrated), [NameNotMoved]);
    assert_eq!(guard.key(&mut client, "k").unwrap(), old);
}

/// Utimaco ESKM 8.54.9 refuses *Delete Attribute* with a *Current Attribute*
/// the object has.
#[test]
fn a_server_that_does_not_delete_a_name_changes_it() {
    for &version in Version::ALL {
        for recipe in ["dek", "signing"] {
            for refuses in [true, false] {
                let (mut client, shared, guard) = connected(version);
                let old = active(&mut client, &guard, recipe, "k");
                guard.set_policy(after());
                let mut server = shared.0.lock().unwrap();
                match refuses {
                    true => server.refuses = vec![Operation::DeleteAttribute],
                    false => server.ignores = vec![Operation::DeleteAttribute],
                }
                drop(server);
                let migrated = guard.migrate(&mut client, recipe, "k").unwrap().unwrap();
                assert_eq!(migrated.problems, []);
                let new = migrated.created.unique_identifier;
                assert_eq!(guard.key(&mut client, "k").unwrap(), new);
                let old = old.unique_identifier;
                assert_eq!(names(&mut client, &old), [format!("k-replaced-{old}")]);
                assert_eq!(guard.migrate(&mut client, recipe, "k").unwrap(), None);
                // And again later, when the old name is another key's.
                guard.set_policy(keys::before());
                let again = guard.migrate(&mut client, recipe, "k").unwrap().unwrap();
                assert_eq!(again.problems, []);
            }
        }
    }
    // The new key does not get it: the old one has its own back, not two.
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    guard.set_policy(after());
    let refuse = |shared: &keys::fake::Shared, _| {
        let mut server = shared.0.lock().unwrap();
        let items = server.received.iter().flat_map(|m| &m.batch_items);
        let modified = items.filter(|item| item.operation == Operation::ModifyAttribute);
        server.refuses = match modified.count() {
            1 => vec![Operation::DeleteAttribute, Operation::AddAttribute],
            _ => vec![Operation::DeleteAttribute],
        };
        // Only the one that gives it to the new key does nothing.
        let next = server.received.last().map(|m| m.batch_items[0].operation);
        let first = server
            .received
            .iter()
            .filter(|m| m.batch_items[0].operation == Operation::ModifyAttribute)
            .count();
        server.ignores = match (first, next) {
            (1, _) => vec![Operation::ModifyAttribute],
            _ => vec![],
        };
    };
    let mut at = over(&guard, At(shared, 0, refuse), Version::V2_1);
    let migrated = guard.migrate(&mut at, "dek", "k").unwrap().unwrap();
    assert!(
        migrated.problems[0].message.contains("given back to"),
        "{migrated:?}"
    );
    assert_eq!(names(&mut client, &old), ["k"]);
}

/// It stopped once the old key had the other name: that one is of this
/// library, and no news.
#[test]
fn the_name_a_key_is_left_with_is_no_other_name() {
    for at in turns() {
        let (mut client, shared, guard) = connected(Version::V2_1);
        active(&mut client, &guard, "dek", "k");
        guard.set_policy(after());
        shared.0.lock().unwrap().refuses = vec![Operation::DeleteAttribute];
        let lost = Lost {
            shared: shared.clone(),
            at,
            done: true,
        };
        let _ = guard.migrate(&mut over(&guard, lost, Version::V2_1), "dek", "k");
        if sent(&shared).last() == Some(&Operation::ModifyAttribute) {
            assert!(guard.key(&mut client, "k").is_err());
            let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
            assert_eq!(migrated.problems, []);
            return;
        }
    }
}

#[test]
fn a_name_that_is_said_to_go_back_is_looked_at() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    guard.set_policy(after());
    let ignore = |shared: &keys::fake::Shared, _| {
        let mut server = shared.0.lock().unwrap();
        let last = server.received.last().map(|m| m.batch_items[0].operation);
        if last == Some(Operation::DeleteAttribute.into()) {
            server.ignores = vec![Operation::ModifyAttribute, Operation::AddAttribute];
        }
    };
    let mut at = over(&guard, At(shared.clone(), 0, ignore), Version::V2_1);
    let migrated = guard.migrate(&mut at, "dek", "k").unwrap().unwrap();
    assert_eq!(kinds(&migrated), [NameNotMoved]);
    let message = &migrated.problems[0].message;
    assert!(message.contains("no key is known to be named"), "{message}");
    shared.0.lock().unwrap().ignores.clear();
    let second = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(second.problems, []);
}

/// A migration stopped after the request `last` was done, and its answer
/// lost.
fn stopped_after(recipe: &str, last: Operation) -> (Client, keys::fake::Shared, Guard, Rotated) {
    for at in turns() {
        let (client, shared, guard) = connected(Version::V2_1);
        let mut client = client;
        active(&mut client, &guard, recipe, "k");
        guard.set_policy(after());
        shared.0.lock().unwrap().received.clear();
        let lost = Lost {
            shared: shared.clone(),
            at,
            done: true,
        };
        let stopped = guard.migrate(&mut over(&guard, lost, Version::V2_1), recipe, "k");
        if sent(&shared).last() == Some(&last) {
            return (client, shared, guard, stopped.unwrap().unwrap());
        }
    }
    unreachable!()
}

#[test]
fn the_key_with_the_data_is_told_when_nobody_has_the_name() {
    let (mut client, shared, guard, stopped) = stopped_after("dek", Operation::DeleteAttribute);
    let old = stopped.replaced.unique_identifier;
    let new = stopped.created.unique_identifier;
    guard.set_policy(keys::before());
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    let text = error.to_string();
    assert!(
        text.contains(&format!("under {old}: never destroy it")),
        "{text}"
    );
    assert!(
        text.contains(&format!("give the name back to {old}")),
        "{text}"
    );
    assert_eq!(parts(error), (None, vec![old], vec![new]));
    // With the recipe it was made by, it ends; if the connection is lost before anything
    // is changed, the next time.
    guard.set_policy(after());
    for at in 0.. {
        shared.0.lock().unwrap().received.clear();
        let lost = Lost {
            shared: shared.clone(),
            at,
            done: false,
        };
        let error = guard.migrate(&mut over(&guard, lost, Version::V2_1), "dek", "k");
        if error.is_ok() || writes(&shared) {
            break;
        }
        assert!(matches!(error, Err(KeyError::Client(_))), "{at}: {error:?}");
    }
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(migrated.problems, []);
}

#[test]
fn a_recipe_that_goes_back_is_not_nothing_to_do() {
    // A key waits for the name.
    for recipe in ["dek", "signing"] {
        let (mut client, _, guard, stopped) = stopped_after(recipe, Operation::Activate);
        let old = stopped.replaced.unique_identifier;
        guard.set_policy(keys::before());
        let error = guard.migrate(&mut client, recipe, "k").unwrap_err();
        let new = stopped.created.unique_identifier;
        assert_eq!(parts(error), (Some(old.clone()), vec![old], vec![new]));
        guard.set_policy(after());
        let migrated = guard.migrate(&mut client, recipe, "k").unwrap().unwrap();
        assert_eq!(migrated.problems, []);
    }
    // The public key moved, the private one did not; also if the one that
    // waited has lost its name.
    for renamed in [false, true] {
        let (mut client, _, guard, stopped) = stopped_after("signing", Operation::ModifyAttribute);
        let old = stopped.replaced.unique_identifier;
        let new = stopped.created.unique_identifier;
        let public = stopped.replaced.public_key.unwrap();
        assert_ne!(guard.key(&mut client, "k-public").unwrap(), public);
        if renamed {
            set(&mut client, &new, named("elsewhere"));
        }
        guard.set_policy(keys::before());
        let error = guard.migrate(&mut client, "signing", "k").unwrap_err();
        let text = format!("the name \"k-public\" goes back to {public}");
        assert!(error.to_string().contains(&text), "{error}");
        assert_eq!(parts(error), (Some(old.clone()), vec![old], vec![new]));
    }
}

#[test]
fn a_change_of_the_public_key_alone_is_a_migration() {
    let (mut client, _, guard) = connected(Version::V2_1);
    let pair = |mask: &str| {
        let text = format!(
            "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}
    public_key_attributes: {{Cryptographic Usage Mask: {mask}}}
"
        );
        Policy::from_yaml(&text).unwrap()
    };
    guard.set_policy(pair("[Verify, Encrypt]"));
    active(&mut client, &guard, "signing", "k");
    assert_eq!(guard.migrate(&mut client, "signing", "k").unwrap(), None);
    guard.set_policy(pair("[Verify]"));
    let migrated = guard.migrate(&mut client, "signing", "k").unwrap().unwrap();
    assert_eq!(migrated.problems, []);
    assert_eq!(guard.migrate(&mut client, "signing", "k").unwrap(), None);
}

/// What a recipe says of one key of a pair takes the place of what it says of both.
#[test]
fn what_is_of_one_key_of_a_pair_takes_the_place_of_what_is_of_both() {
    let of_private = "private_key_attributes: {Cryptographic Usage Mask: [Sign], Sensitive: true}";
    let of_public = "public_key_attributes: {Cryptographic Usage Mask: [Verify], Sensitive: false}";
    for (both, own) in [
        ("Cryptographic Usage Mask: [Verify]", of_private),
        (
            "Cryptographic Usage Mask: [Sign], Sensitive: true",
            of_public,
        ),
    ] {
        let (mut client, _, guard) = connected(Version::V2_1);
        let recipe = |both: &str| {
            let text = format!(
                "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: ECDSA, Cryptographic Length: 256, {both}}}
    {own}
"
            );
            Policy::from_yaml(&text).unwrap()
        };
        guard.set_policy(recipe(both));
        active(&mut client, &guard, "signing", "k");
        assert_eq!(guard.migrate(&mut client, "signing", "k").unwrap(), None);
        let options = kmipkit_agility::RotateOptions::default();
        let rotated = guard.rotate(&mut client, "signing", "k", options).unwrap();
        assert_eq!(rotated.problems, []);
        // That of both is still what the other key has to be.
        guard.set_policy(recipe("Cryptographic Usage Mask: [Encrypt]"));
        let migrated = guard.migrate(&mut client, "signing", "k").unwrap();
        assert!(migrated.is_some());
    }
}

#[test]
fn a_name_with_nothing_in_it_is_no_name() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    guard.set_policy(after());
    shared.0.lock().unwrap().empty_names = true;
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(migrated.problems, []);
    // One that cannot be read is something else.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    guard.set_policy(after());
    let garble = |shared: &keys::fake::Shared, _| {
        let mut server = shared.0.lock().unwrap();
        let last = server.received.last().map(|m| m.batch_items[0].operation);
        if last == Some(Operation::ModifyAttribute.into()) {
            server.garbles = vec![Tag::Name];
        }
    };
    let mut at = over(&guard, At(shared, 0, garble), Version::V2_1);
    let migrated = guard.migrate(&mut at, "dek", "k").unwrap().unwrap();
    assert_eq!(kinds(&migrated), [NameNotMoved]);
    assert!(migrated.problems[0].message.contains("is not known"));
}

#[test]
fn the_other_names_of_the_old_key_are_told() {
    let (mut client, _, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    add(&mut client, &old, named("alias"));
    guard.set_policy(after());
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(kinds(&migrated), [OtherNames]);
    assert!(migrated.problems[0].message.contains("[\"alias\"]"));
    assert_eq!(names(&mut client, &old), ["alias"]);
}

/// Another program migrates the key, whole, before each of the requests of
/// this one.
#[test]
fn two_programs_at_once_leave_one_key_with_the_name() {
    for unique in [false, true] {
        for at in turns() {
            let (mut client, shared, guard) = connected(Version::V2_1);
            shared.0.lock().unwrap().repeats_names = !unique;
            let old = active(&mut client, &guard, "dek", "k").unique_identifier;
            guard.set_policy(after());
            let (other, mut ran) = (guard.clone(), false);
            let race = move |shared: &keys::fake::Shared, turn| {
                if turn == at {
                    let mut client = over(&other, shared.clone(), Version::V2_1);
                    let _ = other.migrate(&mut client, "dek", "k");
                    ran = true;
                }
                let _ = ran;
            };
            let mut slow = over(&guard, At(shared.clone(), 0, race), Version::V2_1);
            let mine = guard.migrate(&mut slow, "dek", "k");
            let in_use = match guard.key(&mut client, "k") {
                Ok(in_use) => in_use,
                // Only if both made one: the two are told.
                Err(error) => panic!("{at} {unique}: {error}"),
            };
            match &mine {
                Ok(Some(mine)) if mine.problems.is_empty() => {
                    assert_eq!(mine.created.unique_identifier, in_use, "{at}");
                }
                Ok(Some(mine)) => assert!(kinds(mine).contains(&NameNotMoved), "{at}"),
                Ok(None) => assert_ne!(in_use, old),
                Err(error) => assert!(
                    matches!(
                        error,
                        KeyError::Unfinished(_)
                            | KeyError::NotKnown(_)
                            | KeyError::NotFound(_)
                            | KeyError::Client(Error::Server { .. })
                    ),
                    "{at}: {error:?}"
                ),
            }
            if sent(&shared).len() < at {
                break;
            }
        }
    }
}

#[test]
fn a_key_rotated_meanwhile_is_left_alone() {
    let mut rekeyed = false;
    let (mut client, guard, old, migrated) = once_made("dek", move |shared| {
        if !std::mem::replace(&mut rekeyed, true) {
            let mut client = Client::over(shared.clone(), Version::V2_1);
            let request =
                ReKeyRequest::default().with(|made| made.unique_identifier = Some("fake-1".into()));
            client.send(&request).unwrap();
        }
    });
    assert_eq!(kinds(&migrated), [NotLinked, NameNotMoved]);
    let in_use = guard.key(&mut client, "k").unwrap();
    assert!(in_use != old && in_use != migrated.created.unique_identifier);
}

#[test]
fn only_a_proved_replacement_is_gone_on_with() {
    let k2 = format!("k{MIGRATING_SUFFIX}");
    let half_done = |links: &[LinkType], recipe: &str| {
        let (mut client, shared, guard) = connected(Version::V2_1);
        let old = active(&mut client, &guard, "dek", "k").unique_identifier;
        guard.set_policy(after());
        let new = active(&mut client, &guard, recipe, &k2).unique_identifier;
        for kind in links {
            let (from, to) = match kind {
                LinkType::ReplacementObjectLink => (&old, &new),
                _ => (&new, &old),
            };
            add(&mut client, from, link(*kind, to));
        }
        (client, shared, guard, old, new)
    };
    let (to, back) = (
        LinkType::ReplacementObjectLink,
        LinkType::ReplacedObjectLink,
    );
    for (links, recipe) in [
        (&[][..], "dek"),
        (&[to], "dek"),
        (&[back], "dek"),
        (&[to, back], "other"),
    ] {
        let (mut client, shared, guard, old, new) = half_done(links, recipe);
        let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
        unfinished(error, &[&old, &new]);
        assert_eq!(guard.key(&mut client, "k").unwrap(), old);
        // Nor when the name is nobody's.
        set(&mut client, &old, named("elsewhere"));
        let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
        unfinished(error, &[&new]);
        assert_eq!(shared.0.lock().unwrap().stored(), 2);
    }
    let (mut client, _, guard, _, new) = half_done(&[to, back], "dek");
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(migrated.problems, []);
    assert_eq!(migrated.created.unique_identifier, new);

    // The recipe changed again: what was made for it is not what it says.
    let (mut client, _, guard, old, new) = half_done(&[to, back], "dek");
    let third = "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 192}
";
    guard.set_policy(Policy::from_yaml(third).unwrap());
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    unfinished(error, &[&old, &new]);

    // Two wait for the name; or the old key says another replaces it.
    let (mut client, shared, guard, old, new) = half_done(&[to, back], "dek");
    shared.0.lock().unwrap().repeats_names = true;
    let third = active(&mut client, &guard, "dek", &k2).unique_identifier;
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    unfinished(error, &[&old, &new, &third]);
    let (mut client, shared, guard, old, new) = half_done(&[to], "dek");
    set(&mut client, &new, named("elsewhere"));
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    unfinished(error, &[&old, &new]);
    assert_eq!(shared.0.lock().unwrap().stored(), 2);
}

#[test]
fn a_name_that_waits_on_another_key_is_not_taken() {
    let (mut client, _, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    guard.set_policy(after());
    let waiting = format!("k{MIGRATING_SUFFIX}");
    let new = active(&mut client, &guard, "dek", &waiting).unique_identifier;
    add(
        &mut client,
        &old,
        link(LinkType::ReplacementObjectLink, &new),
    );
    add(&mut client, &new, link(LinkType::ReplacedObjectLink, &old));
    set(&mut client, &old, named("elsewhere"));
    // Pre-Active.
    guard.create_key(&mut client, "dek", "k").unwrap();
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    assert!(matches!(error, KeyError::NotFound(_)), "{error:?}");
    assert_eq!(names(&mut client, &new), [waiting]);
}

/// A server that gave the key its name and did not take the other from it.
#[test]
fn the_key_in_use_does_not_wait_for_its_own_name() {
    let (mut client, _, guard) = connected(Version::V2_1);
    let key = active(&mut client, &guard, "dek", "k").unique_identifier;
    add(&mut client, &key, named(&format!("k{MIGRATING_SUFFIX}")));
    assert_eq!(guard.migrate(&mut client, "dek", "k").unwrap(), None);
}

#[test]
fn the_mark_follows_the_policies_in_force() {
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    guard.set_policy(after());
    guard.set_mode(Mode::Off);
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    let new = migrated.created.unique_identifier;
    let mark = read(&mut client, &new, Tag::ApplicationSpecificInformation);
    let mark = format!("{mark:?}");
    assert!(mark.contains(r#"\"serial\":2"#) && mark.contains(r#"\"recipe\":\"dek\""#));
}

#[test]
fn a_public_key_of_another_recipe_is_not_replaced() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "signing", "k");
    shared.0.lock().unwrap().repeats_names = true;
    let other = active(&mut client, &guard, "dek", "k-public").unique_identifier;
    // The link of the pair leads to a key that is not its public key.
    let link = Attribute::Link(Link::new(LinkType::PublicKeyLink, other));
    set(&mut client, &old.unique_identifier, link);
    guard.set_policy(after());
    shared.0.lock().unwrap().received.clear();
    let error = guard.migrate(&mut client, "signing", "k").unwrap_err();
    assert!(
        matches!(&error, KeyError::NotAsRecipe(why) if why.contains("another key")),
        "{error}"
    );
    assert!(!sent(&shared).contains(&Operation::CreateKeyPair));
}

/// A key of `recipe` in use, named `k`, and the one that waits for its name,
/// linked both ways; the policies are those of after.
fn half_done(
    recipe: &str,
    version: Version,
) -> (
    Client,
    keys::fake::Shared,
    Guard,
    [kmipkit_agility::Created; 2],
) {
    let (mut client, shared, guard) = connected(version);
    let old = active(&mut client, &guard, recipe, "k");
    guard.set_policy(after());
    let new = active(&mut client, &guard, recipe, &format!("k{MIGRATING_SUFFIX}"));
    let (from, to) = (&old.unique_identifier, &new.unique_identifier);
    add(&mut client, from, link(LinkType::ReplacementObjectLink, to));
    add(&mut client, to, link(LinkType::ReplacedObjectLink, from));
    shared.0.lock().unwrap().received.clear();
    (client, shared, guard, [old, new])
}

/// What writes on a key.
fn writes(shared: &keys::fake::Shared) -> bool {
    use Operation::{AddAttribute, Create, CreateKeyPair, DeleteAttribute, ModifyAttribute};
    let writes = [
        AddAttribute,
        Create,
        CreateKeyPair,
        DeleteAttribute,
        ModifyAttribute,
    ];
    sent(shared).iter().any(|sent| writes.contains(sent))
}

#[test]
fn a_migration_goes_on_only_if_the_name_may_have_such_a_key_now() {
    let (mut client, shared, guard, [old, new]) = half_done("dek", Version::V2_1);
    let recipes = "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256, Cryptographic Usage Mask: [Encrypt, Decrypt]}
rules:
  - rule: not-for-k
    names: [k]
    field: Cryptographic Algorithm
    deny: AES
";
    guard.set_policy(Policy::from_yaml(recipes).unwrap());
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    assert!(error.to_string().contains("not-for-k"), "{error}");
    unfinished(error, &[&old.unique_identifier, &new.unique_identifier]);
    assert!(!writes(&shared));
    assert_eq!(guard.key(&mut client, "k").unwrap(), old.unique_identifier);
}

#[test]
fn a_recipe_that_changes_meanwhile_makes_no_key() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    guard.set_policy(after());
    shared.0.lock().unwrap().received.clear();
    let other = guard.clone();
    let change = At(shared.clone(), 0, move |_: &keys::fake::Shared, turn| {
        if turn == 1 {
            let third = "format: 1\nname: payments\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 192}\n";
            other.set_policy(Policy::from_yaml(third).unwrap());
        }
    });
    let mut client = over(&guard, change, Version::V2_1);
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    assert!(error.to_string().contains("changed while"), "{error}");
    assert!(!writes(&shared));
}

#[test]
fn a_key_replaced_already_does_not_get_the_name() {
    let (mut client, shared, guard, [_, new]) = half_done("dek", Version::V2_1);
    let third = active(&mut client, &guard, "dek", "third").unique_identifier;
    add(
        &mut client,
        &new.unique_identifier,
        link(LinkType::ReplacementObjectLink, &third),
    );
    shared.0.lock().unwrap().received.clear();
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    assert!(error.to_string().contains("replaces it already"), "{error}");
    unfinished(error, &[&new.unique_identifier]);
    assert!(!writes(&shared));
}

/// The old key, found by the link of the new one, is of another recipe.
#[test]
fn the_key_a_link_leads_to_is_looked_at_as_one_found_by_name() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "other", "elsewhere").unique_identifier;
    guard.set_policy(after());
    let waiting = format!("k{MIGRATING_SUFFIX}");
    let new = active(&mut client, &guard, "dek", &waiting).unique_identifier;
    add(
        &mut client,
        &old,
        link(LinkType::ReplacementObjectLink, &new),
    );
    add(&mut client, &new, link(LinkType::ReplacedObjectLink, &old));
    shared.0.lock().unwrap().received.clear();
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    assert!(error.to_string().contains("another key"), "{error}");
    assert!(!writes(&shared));
}

#[test]
fn the_keys_of_a_pair_have_to_lead_to_each_other() {
    // The new private key leads to the old public one.
    let (mut client, shared, guard, [old, new]) = half_done("signing", Version::V2_1);
    let (private, public) = (&new.unique_identifier, old.public_key.as_ref().unwrap());
    set(&mut client, private, link(LinkType::PublicKeyLink, public));
    add(
        &mut client,
        private,
        link(LinkType::ReplacedObjectLink, &old.unique_identifier),
    );
    shared.0.lock().unwrap().received.clear();
    let error = guard.migrate(&mut client, "signing", "k").unwrap_err();
    assert!(error.to_string().contains("one pair"), "{error}");
    assert!(!writes(&shared));
}

/// A *Locate* that found more keys than it gives.
#[test]
fn a_key_is_not_chosen_among_those_the_server_does_not_give() {
    for (given, found) in [(1, 2), (0, 1)] {
        let (_, shared, guard, _) = half_done("dek", Version::V2_1);
        let mut waits = 0;
        // Of the searches, the one of the name that waits: the second.
        let fewer = move |_, _, payload: &mut Vec<Ttlv>| {
            if !payload.iter().any(|field| field.tag == Tag::LocatedItems) {
                return;
            }
            waits += 1;
            if waits == 2 {
                payload.retain(|field| field.tag != Tag::LocatedItems);
                payload.truncate(given);
                payload.insert(0, Ttlv::new(Tag::LocatedItems, Value::Integer(found)));
            }
        };
        let mut client = over(&guard, Answers(shared.clone(), fewer), Version::V2_1);
        let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
        assert!(
            matches!(&error, KeyError::Several { .. } | KeyError::NotKnown(_)),
            "{error:?}"
        );
        assert!(!writes(&shared));
    }
}

#[test]
fn the_links_of_kmip_3_0_are_references() {
    let (mut client, shared, guard) = connected(Version::V3_0);
    active(&mut client, &guard, "dek", "k");
    guard.set_policy(after());
    shared.0.lock().unwrap().received.clear();
    guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    let server = shared.0.lock().unwrap();
    let items = server.received.iter().flat_map(|m| &m.batch_items);
    let mut links = 0;
    for item in items.filter(|item| item.operation == Operation::AddAttribute) {
        let mut inside = item.payload.iter().flat_map(|field| match &field.value {
            Value::Structure(fields) => fields.clone(),
            _ => Vec::new(),
        });
        links += usize::from(inside.any(|field| matches!(field.value, Value::Reference(_))));
    }
    assert_eq!(links, 2);
}

/// Of a rotation, which the server makes: what it made is looked at.
#[test]
fn a_rotated_key_that_is_not_right_is_neither_activated_nor_marked() {
    // It says the new key is shorter.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    shared.0.lock().unwrap().rekeyed_state = Some(State::PreActive);
    shared.0.lock().unwrap().received.clear();
    let shorter = |_, _, payload: &mut Vec<Ttlv>| {
        let new = Value::TextString("fake-2".into());
        if payload[0].value != new {
            return;
        }
        for field in payload {
            if let Value::Structure(attributes) = &mut field.value {
                for item in attributes {
                    if item.tag == Tag::CryptographicLength {
                        item.value = Value::Integer(64);
                    }
                }
            }
        }
    };
    let mut wrong = over(&guard, Answers(shared.clone(), shorter), Version::V2_1);
    let rotated = guard.rotate(&mut wrong, "dek", "k", Default::default());
    let rotated = rotated.unwrap();
    assert_eq!(kinds(&rotated)[0], NotAsRecipe, "{:?}", rotated.problems);
    assert_eq!(rotated.state, Some(State::PreActive));
    assert!(!sent(&shared).contains(&Operation::Activate));

    // It answers with the key to replace.
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    shared.0.lock().unwrap().received.clear();
    let mut rekeyed = false;
    let same = move |_, _, payload: &mut Vec<Ttlv>| {
        if !rekeyed && payload.len() == 1 && payload[0].value == Value::TextString("fake-2".into())
        {
            rekeyed = true;
            payload[0].value = Value::TextString(old.to_string());
        }
    };
    let mut wrong = over(&guard, Answers(shared.clone(), same), Version::V2_1);
    let rotated = guard.rotate(&mut wrong, "dek", "k", Default::default());
    assert_eq!(kinds(&rotated.unwrap()), [NotAsRecipe]);
    assert_eq!(sent(&shared).last(), Some(&Operation::ReKey));

    // It says it activated it, and did not.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    let mut server = shared.0.lock().unwrap();
    server.rekeyed_state = Some(State::PreActive);
    server.ignores = vec![Operation::Activate];
    drop(server);
    let rotated = guard.rotate(&mut client, "dek", "k", Default::default());
    let rotated = rotated.unwrap();
    assert_eq!(kinds(&rotated), [NotActive]);
    assert_eq!(rotated.state, Some(State::PreActive));
}

/// The keys of a migration that did not end are given as the server names
/// them, each once, and the text about them is on one line.
#[test]
fn an_unfinished_migration_says_each_key_once_and_on_one_line() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    let to = "9\nanother line";
    shared.0.lock().unwrap().renumber(&old.to_string(), to);
    let old = Identifier::Id(to.to_string());
    for other in ["8", "8", "7"] {
        let to = Identifier::Id(other.to_string());
        add(
            &mut client,
            &old,
            link(LinkType::ReplacementObjectLink, &to),
        );
    }
    guard.set_policy(after());
    let error = guard.migrate(&mut client, "dek", "k").unwrap_err();
    let text = error.to_string();
    assert!(
        text.contains("The data is under 9\\nanother line"),
        "{text}"
    );
    assert!(!text.contains('\n'), "{text:?}");
    let KeyError::Unfinished(unfinished) = error else {
        panic!("{error:?}");
    };
    assert_eq!(unfinished.message, text);
    assert_eq!(unfinished.replaced, [old]);
    let waiting = unfinished.waiting.iter().map(Identifier::to_string);
    assert_eq!(waiting.collect::<Vec<_>>(), ["8", "7"]);
}

/// The new key has the name already, and keeps the one it had until then only if
/// the server does not take it away.
#[test]
fn the_name_of_a_migration_is_taken_away_at_its_end() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    shared.0.lock().unwrap().repeats_names = true;
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    guard.set_policy(after());
    // Not Active: the key in use is the old one.
    let waiting = format!("k{MIGRATING_SUFFIX}");
    let new = guard.create_key(&mut client, "dek", &waiting).unwrap();
    let new = new.unique_identifier;
    add(
        &mut client,
        &old,
        link(LinkType::ReplacementObjectLink, &new),
    );
    add(&mut client, &new, link(LinkType::ReplacedObjectLink, &old));
    add(&mut client, &new, named("k"));
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(migrated.problems, []);
    assert_eq!(migrated.created.unique_identifier, new);
    assert_eq!(names(&mut client, &new), ["k"]);
    assert_eq!(names(&mut client, &old), [] as [&str; 0]);
}

/// Of a pair, the public key that waits is looked at too before anything changes.
#[test]
fn a_public_key_that_is_not_right_is_told_before_anything_changes() {
    for linked in [true, false] {
        let (mut client, shared, guard, [old, new]) = half_done("signing", Version::V2_1);
        if linked {
            // The old one says that another replaces it.
            let other = active(&mut client, &guard, "signing", "other");
            let replaced = link(LinkType::ReplacementObjectLink, &other.public_key.unwrap());
            add(&mut client, old.public_key.as_ref().unwrap(), replaced);
        } else {
            let text = "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify, Encrypt]}
";
            guard.set_policy(Policy::from_yaml(text).unwrap());
        }
        shared.0.lock().unwrap().received.clear();
        let error = guard.migrate(&mut client, "signing", "k").unwrap_err();
        unfinished(error, &[&old.unique_identifier, &new.unique_identifier]);
        assert!(!writes(&shared), "{linked}");
    }
}
