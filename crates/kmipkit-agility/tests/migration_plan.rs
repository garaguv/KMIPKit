//! What a migration would do, told without doing it, and the trial of the new
//! pair before it gets the name (decision 0040), against the fake server of the
//! library's tests.

mod keys;

use keys::fake::Shared;
use keys::{Answers, At, Lost, active, after, connected, names, over, sent, turns};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Link, UsageLimits};
use kmipkit::protocol::operations::AddAttributeRequest;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, LinkType, Mask, Operation, State,
    Tag, UsageLimitsUnit, ValidityIndicator,
};
use kmipkit::ttlv::Value;
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Created, Guard, KeyError, MIGRATING_SUFFIX, MigrateOptions, Mode, Policy, Rotated,
    RotationProblemKind,
};

use RotationProblemKind::{NameNotMoved, NotTried, WrongAnswer};

/// The recipe `signing` of a pair of `algorithm`, with these usages.
fn pair_of(algorithm: &str, private: &str, public: &str) -> Policy {
    Policy::from_yaml(&format!(
        "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: {algorithm}}}
    private_key_attributes: {{Cryptographic Usage Mask: [{private}]}}
    public_key_attributes: {{Cryptographic Usage Mask: [{public}]}}
"
    ))
    .unwrap()
}

fn kinds(migrated: &Rotated) -> Vec<RotationProblemKind> {
    migrated.problems.iter().map(|p| p.kind).collect()
}

/// An ECDSA pair named `k`, and the policies that want Ed25519.
fn to_ed25519(version: Version) -> (Client, Shared, Guard, Created) {
    let (mut client, shared, guard) = connected(version);
    let old = active(&mut client, &guard, "signing", "k");
    guard.set_policy(after());
    shared.0.lock().unwrap().received.clear();
    (client, shared, guard, old)
}

fn migrate(guard: &Guard, client: &mut Client) -> Rotated {
    guard.migrate(client, "signing", "k").unwrap().unwrap()
}

#[test]
fn the_new_pair_is_tried_before_a_name_moves() {
    for &version in Version::ALL {
        let (mut client, shared, guard, _) = to_ed25519(version);
        assert_eq!(migrate(&guard, &mut client).problems, []);
        let mut sent = sent(&shared);
        let at = |what: Operation| sent.iter().position(|sent| *sent == what).unwrap();
        assert!(at(Operation::Activate) < at(Operation::Sign));
        assert!(at(Operation::SignatureVerify) < at(Operation::DeleteAttribute));
        sent.retain(|sent| matches!(sent, Operation::Sign | Operation::SignatureVerify));
        let verify = Operation::SignatureVerify;
        assert_eq!(sent, [Operation::Sign, verify, verify]);
    }
}

#[test]
fn what_cannot_be_tried_is_not() {
    let sign = |shared: &Shared| sent(shared).contains(&Operation::Sign);
    // The program says so, and it may be a server that does not sign.
    let (mut client, shared, guard, _) = to_ed25519(Version::V2_1);
    shared.0.lock().unwrap().refuses = vec![Operation::Sign];
    let options = MigrateOptions::default().trial(false);
    let migrated = guard.migrate_with(&mut client, "signing", "k", options);
    assert_eq!(migrated.unwrap().unwrap().problems, []);
    assert!(!sign(&shared));
    // An algorithm with a hash to choose, one that agrees on keys, one hashed first,
    // and a key that does not sign.
    for (algorithm, private, public) in [
        ("RSA", "Sign", "Verify"),
        ("ML-KEM-768", "Key Agreement", "Key Agreement"),
        ("Hash-ML-DSA-65-with-SHA512", "Sign", "Verify"),
        ("Ed25519", "Certificate Sign", "Verify"),
        ("Ed25519", "Sign", "Certificate Sign"),
    ] {
        let (mut client, shared, guard) = connected(Version::V3_0);
        active(&mut client, &guard, "signing", "k");
        guard.set_policy(pair_of(algorithm, private, public));
        let plan = guard.plan_migration(&mut client, "signing", "k");
        assert_eq!(plan.unwrap().unwrap().trial, Some(false), "{algorithm}");
        assert_eq!(migrate(&guard, &mut client).problems, [], "{algorithm}");
        assert!(!sign(&shared), "{algorithm}");
    }
    for algorithm in ["ML-DSA-87", "SLH-DSA-SHA2-128s", "Ed448"] {
        let (mut client, shared, guard) = connected(Version::V3_0);
        active(&mut client, &guard, "signing", "k");
        guard.set_policy(pair_of(algorithm, "Sign", "Verify"));
        let plan = guard.plan_migration(&mut client, "signing", "k");
        assert_eq!(plan.unwrap().unwrap().trial, Some(true), "{algorithm}");
        assert_eq!(migrate(&guard, &mut client).problems, [], "{algorithm}");
        assert!(sign(&shared), "{algorithm}");
    }
}

/// The server counts the uses of the new key: the trial does not spend one.
#[test]
fn a_key_whose_uses_are_counted_is_not_tried() {
    let (_, shared, guard, _) = to_ed25519(Version::V2_1);
    let count = |shared: &Shared, _| {
        let Some(id) =
            waiting(shared).filter(|_| sent(shared).last() == Some(&Operation::CreateKeyPair))
        else {
            return;
        };
        let limits = UsageLimits {
            total: 5,
            count: Some(5),
            unit: UsageLimitsUnit::Object.into(),
        };
        let request = AddAttributeRequest {
            unique_identifier: Some(id),
            new_attribute: Attribute::UsageLimits(limits),
        };
        let mut client = Client::over(shared.clone(), Version::V2_1);
        client.send(&request).unwrap();
    };
    let mut client = over(&guard, At(shared.clone(), 0, count), Version::V2_1);
    assert_eq!(migrate(&guard, &mut client).problems, []);
    assert!(!sent(&shared).contains(&Operation::Sign));
}

/// The private key that waits for the name `k`.
fn waiting(shared: &Shared) -> Option<Identifier> {
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let received = shared.0.lock().unwrap().received.len();
    let found = client.locate().name(format!("k{MIGRATING_SUFFIX}")).send();
    shared.0.lock().unwrap().received.truncate(received);
    found.unwrap().unique_identifiers.pop()
}

/// The server signs but says always the same, or refuses: no name moves, and
/// once it is well again the same key gets it.
#[test]
fn a_new_pair_that_fails_its_trial_does_not_get_the_name() {
    let says = |to: ValidityIndicator| {
        move |_: usize, _: usize, payload: &mut Vec<kmipkit::ttlv::Ttlv>| {
            for field in payload {
                if field.tag == Tag::ValidityIndicator {
                    field.value = Value::Enumeration(to.value());
                }
            }
        }
    };
    let nothing = |tag: Tag| {
        move |_: usize, _: usize, payload: &mut Vec<kmipkit::ttlv::Ttlv>| {
            payload.retain(|field| field.tag != tag);
        }
    };
    type Change = Box<dyn FnMut(usize, usize, &mut Vec<kmipkit::ttlv::Ttlv>) + Send>;
    let cases: [(Vec<Operation>, Change, RotationProblemKind); 7] = [
        (
            vec![],
            Box::new(says(ValidityIndicator::Valid)),
            WrongAnswer,
        ),
        (
            vec![],
            Box::new(says(ValidityIndicator::Invalid)),
            WrongAnswer,
        ),
        (
            vec![],
            Box::new(says(ValidityIndicator::Unknown)),
            WrongAnswer,
        ),
        (
            vec![],
            Box::new(nothing(Tag::ValidityIndicator)),
            WrongAnswer,
        ),
        (vec![], Box::new(nothing(Tag::SignatureData)), WrongAnswer),
        (vec![Operation::Sign], Box::new(|_, _, _| {}), NotTried),
        (
            vec![Operation::SignatureVerify],
            Box::new(|_, _, _| {}),
            NotTried,
        ),
    ];
    for (index, (refuses, change, kind)) in cases.into_iter().enumerate() {
        let (mut client, shared, guard, old) = to_ed25519(Version::V2_1);
        shared.0.lock().unwrap().refuses = refuses;
        let mut wrong = over(&guard, Answers(shared.clone(), change), Version::V2_1);
        let stopped = migrate(&guard, &mut wrong);
        assert_eq!(kinds(&stopped), [kind, NameNotMoved], "{index}");
        assert_eq!(stopped.state, Some(State::Active));
        let said = &stopped.problems[1].message;
        let (private, public) = (&old.unique_identifier, old.public_key.as_ref().unwrap());
        for (id, name) in [(private, "k"), (public, "k-public")] {
            let has = format!("the old key {id} is named {name:?}");
            assert!(said.contains(&has), "{index}: {said}");
        }
        assert_eq!(guard.key(&mut client, "k").unwrap(), *private);
        shared.0.lock().unwrap().refuses.clear();
        let plan = guard.plan_migration(&mut client, "signing", "k");
        let plan = plan.unwrap().unwrap();
        assert_eq!((plan.goes_on, plan.trial), (true, Some(true)));
        let ended = migrate(&guard, &mut client);
        assert_eq!((ended.problems, ended.created), (vec![], stopped.created));
    }
}

/// Stopping then would leave the name of the public key on one pair and that of the
/// private key on the other.
#[test]
fn a_migration_whose_name_began_to_move_ends_without_a_trial() {
    let mut seen = 0;
    for (at, done) in turns().flat_map(|at| [(at, false), (at, true)]) {
        let (mut client, shared, guard, old) = to_ed25519(Version::V2_1);
        let lost = Lost {
            shared: shared.clone(),
            at,
            done,
        };
        let first = guard.migrate(&mut over(&guard, lost, Version::V2_1), "signing", "k");
        if matches!(&first, Ok(Some(first)) if first.problems.is_empty()) {
            break;
        }
        let public = old.public_key.as_ref().unwrap();
        if names(&mut client, public) == ["k-public"] {
            continue;
        }
        seen += 1;
        shared.0.lock().unwrap().refuses = vec![Operation::Sign, Operation::SignatureVerify];
        match guard.plan_migration(&mut client, "signing", "k").unwrap() {
            Some(plan) => assert_eq!((plan.goes_on, plan.trial), (true, Some(false))),
            None => continue,
        }
        assert_eq!(migrate(&guard, &mut client).problems, [], "{at} {done}");
        assert_ne!(guard.key(&mut client, "k-public").unwrap(), *public);
    }
    assert!(seen > 3, "{seen}");
}

/// Another program ends the migration while this one tries the pair, and the
/// trial of this one fails: what is said of the names is what there is.
#[test]
fn a_migration_that_another_ends_during_the_trial_says_who_has_the_name() {
    let (mut client, shared, guard, _) = to_ed25519(Version::V2_1);
    let (other, mut ran) = (guard.clone(), false);
    let race = move |shared: &Shared, _| {
        let tried = sent(shared)
            .into_iter()
            .filter(|it| *it == Operation::SignatureVerify);
        if tried.count() == 1 && !ran {
            ran = true;
            let mut client = over(&other, shared.clone(), Version::V2_1);
            assert_eq!(migrate(&other, &mut client).problems, []);
            shared.0.lock().unwrap().refuses = vec![Operation::SignatureVerify];
        }
    };
    let mut slow = over(&guard, At(shared.clone(), 0, race), Version::V2_1);
    let mine = migrate(&guard, &mut slow);
    assert_eq!(kinds(&mine), [NotTried, NameNotMoved]);
    let new = mine.created.unique_identifier.clone();
    let has = format!("the new key {new} is named \"k\"");
    assert!(mine.problems[1].message.contains(&has), "{mine:?}");
    assert_eq!(guard.key(&mut client, "k").unwrap(), new);
    assert_eq!(guard.migrate(&mut client, "signing", "k").unwrap(), None);
}

#[test]
fn what_this_version_cannot_write_is_refused_before_anything_is_sent() {
    let (mut client, shared, guard, _) = to_ed25519(Version::V2_1);
    guard.set_policy(pair_of("ML-DSA-65", "Sign", "Verify"));
    let refused = [
        guard.migrate(&mut client, "signing", "k").map(drop),
        guard.plan_migration(&mut client, "signing", "k").map(drop),
        // Whether there is such a key or not.
        guard.migrate(&mut client, "signing", "nobody").map(drop),
    ];
    for error in refused {
        let Err(KeyError::Client(why)) = error else {
            panic!("{error:?}")
        };
        assert!(why.nothing_was_sent(), "{why:?}");
        assert!(matches!(why, Error::InvalidRequest(_)), "{why:?}");
        assert!(why.to_string().contains("ML-DSA-65"), "{why}");
    }
    assert_eq!(sent(&shared), []);
}

#[test]
fn a_plan_says_what_a_migration_then_does_and_changes_nothing() {
    for (version, refers) in keys::servers() {
        let (mut client, shared, guard) = connected(version);
        keys::set_refers(&shared, refers);
        let old = active(&mut client, &guard, "signing", "k");
        let nothing = guard.plan_migration(&mut client, "signing", "k").unwrap();
        assert_eq!(nothing, None);
        guard.set_policy(after());
        shared.0.lock().unwrap().received.clear();

        let plan = guard.plan_migration(&mut client, "signing", "k");
        let plan = plan.unwrap().unwrap();
        let reads = [Operation::Locate, Operation::GetAttributes];
        assert!(sent(&shared).iter().all(|sent| reads.contains(sent)));
        assert_eq!(shared.0.lock().unwrap().stored(), 2);
        assert_eq!((plan.recipe.as_str(), plan.name.as_str()), ("signing", "k"));
        let replaced = &plan.replaced;
        assert_eq!(
            replaced.unique_identifier.as_ref(),
            Some(&old.unique_identifier)
        );
        assert_eq!(
            replaced.algorithm,
            Some(CryptographicAlgorithm::Ecdsa.into())
        );
        assert_eq!(replaced.length, Some(256));
        assert_eq!(replaced.usage, Some(CryptographicUsageMask::SIGN));
        assert_eq!(replaced.state, Some(State::Active));
        let public = plan.replaced_public.as_ref().unwrap();
        assert_eq!(public.unique_identifier, old.public_key);
        assert_eq!(public.usage, Some(CryptographicUsageMask::VERIFY));
        for (key, usage) in [
            (&plan.replacement, CryptographicUsageMask::SIGN),
            (
                plan.replacement_public.as_ref().unwrap(),
                CryptographicUsageMask::VERIFY,
            ),
        ] {
            assert_eq!((&key.unique_identifier, key.state), (&None, None));
            assert_eq!(key.algorithm, Some(CryptographicAlgorithm::Ed25519.into()));
            assert_eq!((key.length, key.usage), (Some(256), Some(usage)));
        }
        assert_eq!((plan.goes_on, plan.trial), (false, Some(true)));
        assert_eq!(plan.certificates, Some(vec![]));
        assert_eq!(plan.other_operation, Some(CryptographicUsageMask::empty()));
        let text = plan.to_string();
        for says in ["ECDSA", "Ed25519", "to be made", "signs a trial"] {
            assert!(text.contains(says), "{text}");
        }

        let migrated = migrate(&guard, &mut client);
        assert_eq!(migrated.problems, []);
        assert_eq!(migrated.replaced, old);
        let done = guard.plan_migration(&mut client, "signing", "k").unwrap();
        assert_eq!(done, None);
    }
}

#[test]
fn a_plan_of_one_key_has_no_public_keys() {
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "dek", "k");
    guard.set_policy(after());
    let plan = guard.plan_migration(&mut client, "dek", "k").unwrap();
    let plan = plan.unwrap();
    assert_eq!(
        (plan.replaced.length, plan.replacement.length),
        (Some(128), Some(256))
    );
    assert_eq!(
        (plan.replaced_public, plan.replacement_public),
        (None, None)
    );
    assert_eq!(plan.trial, Some(false));
}

/// What is lost on the way: another use, which is of the public key, and the
/// certificate.
#[test]
fn a_plan_says_what_the_new_key_does_not_do() {
    let certificate = |version: Version, to: &Identifier| match version {
        Version::V3_0 => Attribute::CertificateLink(Identifier::Reference(to.to_string())),
        _ => Attribute::Link(Link {
            link_type: LinkType::CertificateLink.into(),
            linked_object: to.clone(),
        }),
    };
    for version in [Version::V2_1, Version::V3_0] {
        let (mut client, _, guard) = connected(version);
        // Each may be a usage of its own that a program depends on.
        let uses = "Sign, Decrypt, Certificate Sign, CRL Sign, Key Agreement, Derive Key";
        guard.set_policy(pair_of("RSA", uses, "Verify, Encrypt, Wrap Key"));
        let old = active(&mut client, &guard, "signing", "k");
        guard.set_policy(pair_of("Ed25519", "Sign", "Verify"));
        let public = old.public_key.unwrap();
        // Any object does.
        let request = AddAttributeRequest {
            unique_identifier: Some(public.clone()),
            new_attribute: certificate(version, &old.unique_identifier),
        };
        client.send(&request).unwrap();
        let plan = guard.plan_migration(&mut client, "signing", "k");
        let plan = plan.unwrap().unwrap();
        type Usage = CryptographicUsageMask;
        let lost = Usage::ENCRYPT
            | Usage::WRAP_KEY
            | Usage::DECRYPT
            | Usage::CERTIFICATE_SIGN
            | Usage::CRL_SIGN
            | Usage::KEY_AGREEMENT
            | Usage::DERIVE_KEY;
        assert_eq!(plan.other_operation, Some(lost));
        let certificates = plan.certificates.as_ref().unwrap();
        assert_eq!(certificates.len(), 1);
        assert_eq!(
            certificates[0].to_string(),
            old.unique_identifier.to_string()
        );
        let text = plan.to_string();
        for usage in ["Encrypt", "Wrap Key", "Certificate Sign", "CRL Sign"] {
            let line = text.lines().find(|line| line.contains("cannot do what"));
            assert!(line.unwrap().contains(usage), "{text}");
        }
        assert!(text.contains("needs its own"), "{text}");
    }
}

#[test]
fn a_plan_fails_where_a_migration_would() {
    let (mut client, shared, guard, _) = to_ed25519(Version::V2_1);
    let missing = guard.plan_migration(&mut client, "signing", "nobody");
    assert!(matches!(missing, Err(KeyError::NotFound(_))), "{missing:?}");
    let refuses = "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519}
rules:
  - rule: none
    operations: [Create Key Pair]
    names: [k]
    field: Cryptographic Algorithm
    deny: Ed25519
";
    let strict = Guard::new(Policy::from_yaml(refuses).unwrap(), Mode::Enforce);
    for error in [
        strict.plan_migration(&mut client, "signing", "k").map(drop),
        strict.migrate(&mut client, "signing", "k").map(drop),
    ] {
        assert!(keys::is_refused(&error, "none"), "{error:?}");
    }
    assert_eq!(shared.0.lock().unwrap().stored(), 2);
    // What was not said is not known, and is told so.
    let any = "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519}
";
    let guard = Guard::new(Policy::from_yaml(any).unwrap(), Mode::Enforce);
    let plan = guard.plan_migration(&mut client, "signing", "k").unwrap();
    let plan = plan.unwrap();
    assert_eq!((plan.replacement.usage, plan.other_operation), (None, None));
    assert!(plan.to_string().contains("is not known"), "{plan}");
}

/// The two readings that only the plan makes, refused: it has the rest. Without a
/// connection there is no plan.
#[test]
fn a_reading_that_the_server_refuses_is_told_as_not_known() {
    let refused = |kept: &Shared, guard: &Guard, at: usize| {
        let refuse = move |shared: &Shared, turn: usize| {
            let refuses = match turn == at {
                true => vec![Operation::GetAttributes],
                false => vec![],
            };
            shared.0.lock().unwrap().refuses = refuses;
        };
        let mut client = over(guard, At(kept.clone(), 0, refuse), Version::V2_1);
        let plan = guard.plan_migration(&mut client, "signing", "k");
        kept.0.lock().unwrap().refuses.clear();
        plan.unwrap().unwrap()
    };
    let count = |shared: &Shared, guard: &Guard| {
        shared.0.lock().unwrap().received.clear();
        let mut client = over(guard, shared.clone(), Version::V2_1);
        let plan = guard.plan_migration(&mut client, "signing", "k");
        (plan.unwrap().unwrap(), sent(shared).len())
    };
    let (mut client, shared, guard, _) = to_ed25519(Version::V2_1);
    let (whole, requests) = count(&shared, &guard);
    let plan = refused(&shared, &guard, requests - 1);
    assert_eq!(plan.certificates, None);
    let text = plan.to_string();
    assert!(text.contains("has a certificate is not known"), "{text}");
    assert_eq!((plan.trial, plan.replaced), (Some(true), whole.replaced));

    // One that a migration goes on with: whether its uses are counted is asked for too.
    shared.0.lock().unwrap().refuses = vec![Operation::Sign];
    assert_eq!(
        kinds(&migrate(&guard, &mut client)),
        [NotTried, NameNotMoved]
    );
    shared.0.lock().unwrap().refuses.clear();
    let (whole, requests) = count(&shared, &guard);
    assert_eq!((whole.goes_on, whole.trial), (true, Some(true)));
    let plan = refused(&shared, &guard, requests - 2);

    let text = plan.to_string();
    assert_eq!((plan.trial, plan.certificates), (None, Some(vec![])));
    assert!(text.contains("can be tried is not known"), "{text}");
    for at in [requests - 1, requests - 2] {
        let lost = Lost {
            shared: shared.clone(),
            at,
            done: false,
        };
        let mut client = over(&guard, lost, Version::V2_1);
        let error = guard.plan_migration(&mut client, "signing", "k");
        assert!(
            matches!(&error, Err(KeyError::Client(why)) if why.is_connection_failure()),
            "{error:?}"
        );
    }
}

/// Only who was refused is told to turn the trial off.
#[test]
fn the_advice_to_turn_the_trial_off_is_for_who_was_refused() {
    let advice = "turns the trial off";
    let (mut client, shared, guard, _) = to_ed25519(Version::V2_1);
    shared.0.lock().unwrap().refuses = vec![Operation::Sign];
    let refused = migrate(&guard, &mut client).problems.remove(0);
    assert!(refused.message.contains(advice), "{refused}");
    assert!(!refused.message.contains(".."), "{refused}");
    shared.0.lock().unwrap().refuses.clear();
    let mut told = 0;
    for at in turns() {
        let (_, shared, guard, _) = to_ed25519(Version::V2_1);
        let lost = Lost {
            shared: shared.clone(),
            at,
            done: true,
        };
        let stopped = guard.migrate(&mut over(&guard, lost, Version::V2_1), "signing", "k");
        let Ok(Some(stopped)) = stopped else { continue };
        if stopped.problems.is_empty() {
            break;
        }
        let trial = stopped.problems.iter().find(|it| it.kind == NotTried);
        told += usize::from(trial.is_some());
        assert!(
            trial.is_none_or(|it| !it.message.contains(advice)),
            "{trial:?}"
        );
    }
    // Usage Limits, Sign and the two Signature Verify.
    assert_eq!(told, 4);
}

/// *Object Group* is not in KMIP 3.0: no key is made by that recipe there, and one that
/// is as it says already needs none.
#[test]
fn a_key_that_is_right_needs_nothing_that_this_version_cannot_write() {
    let recipe = |length: i32| {
        let text = format!(
            "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: {length}, Object Group: payments}}
"
        );
        Policy::from_yaml(&text).unwrap()
    };
    let (mut client, shared, guard) = connected(Version::V3_0);
    active(&mut client, &guard, "dek", "k"); // AES-128
    guard.set_policy(recipe(128));
    assert_eq!(guard.migrate(&mut client, "dek", "k").unwrap(), None);
    assert_eq!(guard.plan_migration(&mut client, "dek", "k").unwrap(), None);
    guard.set_policy(recipe(256));
    for error in [
        guard.migrate(&mut client, "dek", "k").map(drop),
        guard.plan_migration(&mut client, "dek", "k").map(drop),
    ] {
        assert!(matches!(error, Err(KeyError::Client(_))), "{error:?}");
    }
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
}

/// The texts of a server do not begin a line of the plan.
#[test]
fn a_plan_has_what_a_server_says_on_its_line() {
    let (mut client, _, guard) = connected(Version::V2_1);
    let name = "k\nreplacement: mine";
    active(&mut client, &guard, "dek", name);
    guard.set_policy(after());
    let plan = guard.plan_migration(&mut client, "dek", name).unwrap();
    let text = plan.unwrap().to_string();
    let lines = text.lines().filter(|line| line.starts_with("replacement:"));
    assert_eq!(lines.count(), 1, "{text}");
}
