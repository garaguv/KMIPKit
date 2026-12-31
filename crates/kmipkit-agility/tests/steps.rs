//! The procedures a request at a time, as the C library runs them
//! (decision 0039): the requests and the result are those of the functions
//! of the guard, and no failure after the *Re-key* loses the new key.

mod keys;

use keys::{fake::Shared, payload, turns};
use kmipkit::client::CallOptions;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Link};
use kmipkit::protocol::operations::{self, KeyPurpose, Payload};
use kmipkit::spec::{BlockCipherMode, LinkType, Operation, State, Tag};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, Secret, Version};
use kmipkit_agility::{
    Asked, Done, Encrypted, Guard, Inventory, InventoryOptions, KeyError, KeySignature,
    MigrateOptions, Mode, Next, OldKey, Policy, ReencryptOptions, RenewOptions, RotateOptions,
    RotationProblemKind, SendAnswer, SendFailure, SignWith, SignatureCheck, Step, Steps,
    StepsError, VerifyOptions, certificates, inventory,
};

const POLICY: &str = "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
";

/// For data of the key `old`: what the server of these tests encrypts has no tag.
fn of(old: &Identifier) -> ReencryptOptions {
    ReencryptOptions::default().old_key(OldKey::new(old.clone()))
}

/// A client, its server and a guard, with an Active key `k` of `recipe`.
fn with_key(recipe: &str, version: Version) -> (Client, Shared, Guard) {
    let guard = Guard::new(Policy::from_yaml(POLICY).unwrap(), Mode::Enforce);
    let shared = Shared::new(&[version]);
    shared.0.lock().unwrap().certifies = true; // answers Create Key Pair
    let mut client = Client::over(shared.clone(), version);
    client.set_request_hook(guard.hook());
    let made = guard.create_key(&mut client, recipe, "k").unwrap();
    for id in std::iter::once(&made.unique_identifier).chain(&made.public_key) {
        client.activate(id).send().unwrap();
    }
    // From here on a rotation uses every operation it has: another version
    // is in force, so the mark is written again, and the new key is left
    // Pre-Active.
    let next = format!("{POLICY}serial: 2\n");
    guard.set_policy(Policy::from_yaml(&next).unwrap());
    let mut server = shared.0.lock().unwrap();
    server.rekeyed_state = Some(State::PreActive);
    server.received.clear();
    drop(server);
    (client, shared, guard)
}

fn rotation(recipe: &str, if_due: bool) -> Asked {
    Asked::Rotate {
        recipe: recipe.to_string(),
        name: "k".to_string(),
        options: RotateOptions::default(),
        if_due,
    }
}

/// Sends `step` as another language does: its typed request, with its client.
fn send(client: &mut Client, step: &Step) -> Result<Vec<u8>, Error> {
    assert!(!step.ephemeral, "only in a batch");
    let version = client.version();
    let fields = payload(step, version);
    macro_rules! send {
        ($($operation:ident: $request:ident),*) => {
            match step.operation {
                $(Operation::$operation => {
                    let request = operations::$request::decode(&fields, version).unwrap();
                    client.send_raw(&request, &CallOptions::default())?
                })*
                other => panic!("{other:?}"),
            }
        };
    }
    let payload = send!(
        Locate: LocateRequest,
        GetAttributes: GetAttributesRequest,
        Activate: ActivateRequest,
        ReKey: ReKeyRequest,
        ReKeyKeyPair: ReKeyKeyPairRequest,
        AddAttribute: AddAttributeRequest,
        ModifyAttribute: ModifyAttributeRequest,
        DeleteAttribute: DeleteAttributeRequest,
        Create: CreateRequest,
        CreateKeyPair: CreateKeyPairRequest,
        Encrypt: EncryptRequest,
        Decrypt: DecryptRequest,
        Sign: SignRequest,
        SignatureVerify: SignatureVerifyRequest,
        Get: GetRequest,
        Certify: CertifyRequest,
        ReCertify: ReCertifyRequest
    );
    Ok(ttlv::encode(&payload).unwrap())
}

/// Sends the pairs of steps of a [`Next::SendTogether`].
fn send_both(client: &mut Client, steps: &[Step]) -> Result<Vec<Vec<u8>>, Error> {
    let version = client.version();
    let mut batch = client.batch();
    let mut added = Vec::new();
    for both in steps.chunks(2) {
        assert!(both[0].ephemeral && !both[1].ephemeral);
        let decrypt = payload(&both[0], version);
        let decrypt = operations::DecryptRequest::decode(&decrypt, version).unwrap();
        let encrypt = payload(&both[1], version);
        let encrypt = operations::EncryptRequest::decode(&encrypt, version).unwrap();
        let first = batch.add(&decrypt).unwrap();
        batch.ephemeral(&first).unwrap();
        added.push((first, batch.add(&encrypt).unwrap()));
    }
    let results = batch.send()?;
    let encoded = |fields| ttlv::encode(&Ttlv::structure(Tag::ResponsePayload, fields)).unwrap();
    let mut answers = Vec::new();
    for (first, second) in &added {
        answers.push(encoded(results.get(first)?.encode(version).unwrap()));
        answers.push(encoded(results.get(second)?.encode(version).unwrap()));
    }
    Ok(answers)
}

/// Runs `asked`, with a failure of the client in place of each request from
/// the number `fails` on.
fn run(
    guard: &Guard,
    client: &mut Client,
    asked: Asked,
    fails: usize,
) -> (Result<Done, StepsError>, Vec<Operation>) {
    run_steps(guard.steps(asked, client.version()), client, fails)
}

fn run_steps(
    mut steps: Steps,
    client: &mut Client,
    fails: usize,
) -> (Result<Done, StepsError>, Vec<Operation>) {
    let next = steps.next(None);
    go_on(steps, next, client, fails)
}

/// The answer was lost on its way.
fn dropped() -> SendFailure {
    let mut why = SendFailure::new("the connection dropped");
    why.connection_lost = true;
    why
}

fn go_on(
    mut steps: Steps,
    mut next: Result<Next, StepsError>,
    client: &mut Client,
    fails: usize,
) -> (Result<Done, StepsError>, Vec<Operation>) {
    let mut sent = Vec::new();
    loop {
        let step = match next {
            Ok(Next::Send(step)) => step,
            Ok(Next::SendTogether(both)) => {
                let answers = if sent.len() < fails {
                    send_both(client, &both).map_err(|error| SendFailure::from(&error))
                } else {
                    Err(dropped())
                };
                sent.extend(both.iter().map(|step| step.operation));
                next = match &answers {
                    Ok(answers) => {
                        let all = answers.iter().map(|answer| SendAnswer::Payload(answer));
                        steps.next(Some(SendAnswer::Together(&all.collect::<Vec<_>>())))
                    }
                    Err(why) => steps.next(Some(SendAnswer::Failed(why))),
                };
                continue;
            }
            Ok(Next::Done(done)) => return (Ok(*done), sent),
            Ok(other) => panic!("{other:?}"),
            Err(error) => return (Err(error), sent),
        };
        // What the server refuses is an answer: the connection is still there.
        let answer = if sent.len() >= fails {
            Err(dropped())
        } else {
            send(client, &step).map_err(|error| SendFailure::from(&error))
        };
        sent.push(step.operation);
        next = steps.next(Some(match &answer {
            Ok(payload) => SendAnswer::Payload(payload),
            Err(why) => SendAnswer::Failed(why),
        }));
    }
}

#[test]
fn common_agility_step_that_is_sent_once() {
    let (mut client, _, guard) = with_key("dek", Version::V2_1);
    let mut steps = guard.steps(rotation("dek", false), Version::V2_1);
    let (mut next, mut rekeys) = (steps.next(None).unwrap(), 0);
    while let Next::Send(step) = next {
        let reads = [Operation::Locate, Operation::GetAttributes].contains(&step.operation);
        assert_eq!(step.send_once, !reads, "{:?}", step.operation);
        rekeys += usize::from(step.operation == Operation::ReKey);
        let answer = send(&mut client, &step).unwrap();
        next = steps.next(Some(SendAnswer::Payload(&answer))).unwrap();
    }
    assert_eq!(rekeys, 1);
}

#[test]
fn common_agility_migration_plan_changes_nothing() {
    let (mut client, _, guard) = keys::connected(Version::V2_1);
    let old = keys::active(&mut client, &guard, "signing", "k");
    guard.set_policy(keys::after());
    let asked = Asked::PlanMigration {
        recipe: "signing".into(),
        name: "k".into(),
    };
    let (done, sent) = run(&guard, &mut client, asked.clone(), usize::MAX);
    let reads = [Operation::Locate, Operation::GetAttributes];
    assert!(sent.iter().all(|sent| reads.contains(sent)), "{sent:?}");
    let read = |json: Option<String>| -> serde_json::Value {
        serde_json::from_str(&json.unwrap()).unwrap()
    };
    let plan = read(done.unwrap().json);
    let mut steps = guard.steps(asked, Version::V2_1);
    let (mut next, mut number) = (steps.next(None).unwrap(), 0);
    let without = loop {
        let step = match next {
            Next::Send(step) => step,
            Next::Done(done) => break read(done.json),
            other => panic!("{other:?}"),
        };
        number += 1;
        next = match number == sent.len() {
            true => {
                let why = SendFailure::new("no object");
                steps.next(Some(SendAnswer::Failed(&why))).unwrap()
            }
            false => {
                let answer = send(&mut client, &step).unwrap();
                steps.next(Some(SendAnswer::Payload(&answer))).unwrap()
            }
        };
    };
    assert_eq!(without["certificates"], serde_json::Value::Null);
    assert_eq!(without["replaced"], plan["replaced"]);
    assert_eq!(without["trial"], true);
    let id = old.unique_identifier.to_string();
    assert_eq!(plan["replaced"]["unique_identifier"], id);
    assert_eq!(plan["replaced"]["state"], 2);
    assert_eq!(plan["replaced"]["algorithm"], 6);
    assert_eq!(plan["replaced"]["length"], 256);
    assert!(plan["replaced_public"].is_object());
    assert!(plan["replacement"]["unique_identifier"].is_null());
    assert_eq!(plan["replacement"]["algorithm"], 0x37);
    assert_eq!(plan["replacement"]["length"], 256);
    assert_eq!(plan["replacement"]["usage"], 1);
    assert_eq!(plan["goes_on"], false);
    assert_eq!(plan["certificates"], serde_json::json!([]));
    assert_eq!(plan["other_operation"], 0);
    assert_eq!(plan["trial"], true);
    assert!(plan["text"].as_str().unwrap().contains("\"k\""));
    assert_eq!(guard.key(&mut client, "k").unwrap(), old.unique_identifier);
    assert!(
        guard
            .migrate(&mut client, "signing", "k")
            .unwrap()
            .is_some()
    );
    let plan = guard.plan_migration(&mut client, "signing", "k").unwrap();
    assert_eq!(plan, None);
}

#[test]
fn common_agility_migration_tries_the_new_pair() {
    let case = "agility_migration_tries_the_new_pair";
    let list = include_str!("../../../tests/common/cases.txt");
    let case = list
        .split("\ncase ")
        .find(|text| text.lines().next() == Some(case))
        .unwrap();
    let rows = case.lines().filter_map(|line| line.strip_prefix("data "));
    let mut seen = 0;
    for row in rows {
        seen += 1;
        let [how, kind, count] = row.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{row}")
        };
        let version = Version::V2_1;
        let (mut client, _, guard) = keys::connected(version);
        let old = keys::active(&mut client, &guard, "signing", "k");
        guard.set_policy(keys::after());
        let asked = Asked::Migrate {
            recipe: "signing".into(),
            name: "k".into(),
            options: MigrateOptions::default().trial(how != "off"),
        };
        let mut steps = guard.steps(asked, version);
        let (mut next, mut tried, mut first) = (steps.next(None).unwrap(), 0, None);
        let done = loop {
            let step = match next {
                Next::Send(step) => step,
                Next::Done(done) => break done,
                other => panic!("{other:?}"),
            };
            let verifies = step.operation == Operation::SignatureVerify;
            tried += usize::from(verifies || step.operation == Operation::Sign);
            if how == "fails" && step.operation == Operation::Sign {
                let why = SendFailure::new("not today");
                next = steps.next(Some(SendAnswer::Failed(&why))).unwrap();
                continue;
            }
            let answer = match &first {
                Some(first) if verifies && how == "same" => Vec::clone(first),
                _ => send(&mut client, &step).unwrap(),
            };
            if verifies {
                first.get_or_insert_with(|| answer.clone());
            }
            next = steps.next(Some(SendAnswer::Payload(&answer))).unwrap();
        };
        assert_eq!(tried.to_string(), count, "{row}");
        let in_use = guard.key(&mut client, "k").unwrap();
        let expected = match kind {
            "none" => None,
            "wrong-answer" => Some(RotationProblemKind::WrongAnswer),
            "not-tried" => Some(RotationProblemKind::NotTried),
            other => panic!("{other}"),
        };
        assert_eq!(done.problems.first(), expected.as_ref(), "{row}");
        assert_eq!(in_use == old.unique_identifier, expected.is_some(), "{row}");
        if expected.is_some() {
            assert_eq!(done.problems[1..], [RotationProblemKind::NameNotMoved]);
        }
    }
    assert_eq!(seen, 4);
}

#[test]
fn common_agility_task_a_request_at_a_time() {
    let version = Version::V2_1;
    let (mut client, shared, guard) = with_key("dek", version);
    shared.0.lock().unwrap().authenticates = true;
    let gcm = CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        tag_length: Some(16),
        random_iv: Some(true),
        ..Default::default()
    };
    let old = guard.key(&mut client, "k").unwrap();
    let request = operations::EncryptRequest {
        unique_identifier: Some(old.clone()),
        data: Some(b"a text".into()),
        cryptographic_parameters: Some(gcm.clone()),
        ..Default::default()
    };
    let kept = Encrypted::try_from(client.send(&request).unwrap()).unwrap();
    let kept = kept.parameters(gcm.clone());

    let mut steps = guard.steps(rotation("dek", false), version);
    let first = match steps.next(None) {
        Ok(Next::Send(first)) => first,
        other => panic!("{other:?}"),
    };
    assert!(matches!(steps.next(None), Err(StepsError::Misused(_))));
    let answer = send(&mut client, &first).unwrap();
    let next = steps.next(Some(SendAnswer::Payload(&answer)));
    let done = go_on(steps, next, &mut client, usize::MAX).0.unwrap();
    assert_eq!(done.problems, []);
    let newer = guard.key(&mut client, "k").unwrap();
    assert_eq!(done.key.unwrap().unique_identifier, newer);
    assert_ne!(newer, old);

    let asked = Asked::Reencrypt {
        recipe: "dek".into(),
        name: "k".into(),
        data: kept.clone(),
        options: ReencryptOptions::default().parameters(gcm),
    };
    let again = run(&guard, &mut client, asked, usize::MAX).0.unwrap();
    let again = again.encrypted.unwrap();
    assert_eq!(again.unique_identifier, newer);
    assert_eq!(again.data.len(), kept.data.len());

    let mut steps = Steps::inventory(InventoryOptions::default(), version);
    let mut next = steps.next(None);
    let not_today = SendFailure::new("not today");
    loop {
        let Ok(Next::Send(step)) = &next else {
            panic!("{next:?}");
        };
        let found = step.operation == Operation::GetAttributes;
        let answer = if found {
            Vec::new()
        } else {
            send(&mut client, step).unwrap()
        };
        next = steps.next(Some(if found {
            SendAnswer::Failed(&not_today)
        } else {
            SendAnswer::Payload(&answer)
        }));
        if found {
            break;
        }
    }
    let listed = go_on(steps, next, &mut client, usize::MAX).0.unwrap();
    let listed: serde_json::Value = serde_json::from_str(&listed.json.unwrap()).unwrap();
    assert_eq!(listed["complete"], true);
    let errors = listed["keys"].as_array().unwrap().iter();
    let errors: Vec<_> = errors.filter_map(|key| key["error"].as_str()).collect();
    assert_eq!(errors, ["not today"]);

    let failed = run(&guard, &mut client, rotation("dek", false), 0).0;
    assert!(matches!(failed, Err(StepsError::Sending)), "{failed:?}");
    assert_eq!(guard.key(&mut client, "k").unwrap(), newer);

    let mut begun = guard.steps(Asked::Key { name: "k".into() }, version);
    drop(guard);
    let next = begun.next(None);
    let found = go_on(begun, next, &mut client, usize::MAX).0.unwrap();
    assert_eq!(found.key.unwrap().unique_identifier, newer);
}

/// A server of KMIP 3.0 may write the identifiers of a *Locate* as references:
/// they go back as they came, as those of the client of Rust.
#[test]
fn a_reference_stays_one() {
    let by_reference = |step: bool| {
        let (mut client, shared, guard) = with_key("dek", Version::V3_0);
        shared.0.lock().unwrap().refers = true;
        if step {
            let asked = Asked::Key { name: "k".into() };
            run(&guard, &mut client, asked, usize::MAX).0.unwrap();
        } else {
            guard.key(&mut client, "k").unwrap();
        }
        let server = shared.0.lock().unwrap();
        let asked = server.received.last().unwrap().batch_items[0].clone();
        assert_eq!(asked.operation, Operation::GetAttributes);
        asked.payload
    };
    let native = by_reference(false);
    let reference = native
        .iter()
        .find(|field| field.tag == Tag::UniqueIdentifier);
    assert!(matches!(reference.unwrap().value, Value::Reference(_)));
    assert_eq!(by_reference(true), native);
}

/// And what a procedure gives says so of each, a request at a time too: in the
/// JSON, as the `KMIP_ID_*` of the C library (1: a reference).
#[test]
fn what_is_given_says_that_it_is_a_reference() {
    let refers = |id: &Identifier| matches!(id, Identifier::Reference(_));
    let (mut client, shared, guard) = with_key("signing", Version::V3_0);
    shared.0.lock().unwrap().refers = true;
    let made = guard.create_key(&mut client, "signing", "other").unwrap();
    assert!(refers(&made.unique_identifier) && refers(&made.public_key.unwrap()));
    assert!(refers(&guard.key(&mut client, "k").unwrap()));
    let found = guard
        .inventory(&mut client, InventoryOptions::default())
        .unwrap();
    assert!(found.keys.iter().all(|key| refers(&key.unique_identifier)));

    // A pair: its public key is found by the link, and named as the pair is.
    let done = run(&guard, &mut client, rotation("signing", false), usize::MAX)
        .0
        .unwrap();
    assert!(refers(done.key.unwrap().public_key.as_ref().unwrap()));
    let json: serde_json::Value = serde_json::from_str(&done.json.unwrap()).unwrap();
    for which in ["created", "replaced"] {
        assert_eq!(json[which]["public_key_kind"], 1, "{json}");
    }
    assert_eq!(json["problems"], serde_json::json!([]));

    let (mut client, shared, guard) = with_key("dek", Version::V3_0);
    shared.0.lock().unwrap().refers = true;
    let done = run(&guard, &mut client, rotation("dek", false), usize::MAX)
        .0
        .unwrap();
    assert!(refers(&done.key.unwrap().unique_identifier));
    let json: serde_json::Value = serde_json::from_str(&done.json.unwrap()).unwrap();
    for which in ["created", "replaced"] {
        assert_eq!(json[which]["unique_identifier_kind"], 1, "{json}");
    }
    assert_eq!(json["problems"], serde_json::json!([]));
    let done = run(
        &guard,
        &mut client,
        Asked::Inventory(Default::default()),
        usize::MAX,
    );
    let json: serde_json::Value = serde_json::from_str(&done.0.unwrap().json.unwrap()).unwrap();
    let keys = json["keys"].as_array().unwrap();
    assert!(!keys.is_empty() && keys.iter().all(|key| key["unique_identifier_kind"] == 1));
}

fn received(shared: &Shared) -> Vec<Operation> {
    let server = shared.0.lock().unwrap();
    let items = server.received.iter().flat_map(|m| &m.batch_items);
    items.map(|item| item.operation.known().unwrap()).collect()
}

#[test]
fn the_steps_are_the_requests_of_the_guard() {
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        for recipe in ["dek", "signing"] {
            let (mut client, shared, guard) = with_key(recipe, version);
            let options = RotateOptions::default();
            let rotated = guard.rotate(&mut client, recipe, "k", options).unwrap();
            let by_itself = received(&shared);

            let (mut client, shared, guard) = with_key(recipe, version);
            let (done, sent) = run(&guard, &mut client, rotation(recipe, false), usize::MAX);
            let done = done.unwrap();
            assert_eq!(sent, by_itself);
            assert!(sent.contains(&Operation::Activate));
            assert!(sent.contains(&Operation::ModifyAttribute));
            assert_eq!(received(&shared), by_itself, "each is sent once");
            assert_eq!(done.key, Some(rotated.created));
            assert_eq!((rotated.problems, done.problems), (vec![], vec![]));

            let key = Asked::Key { name: "k".into() };
            let (found, _) = run(&guard, &mut client, key, usize::MAX);
            assert_eq!(
                found.unwrap().key.unwrap().unique_identifier,
                done.key.unwrap().unique_identifier
            );
            let inventory = Asked::Inventory(InventoryOptions::default());
            let (listed, _) = run(&guard, &mut client, inventory, usize::MAX);
            let json = listed.unwrap().json.unwrap();
            assert!(json.contains(r#""complete":true"#), "{json}");
            assert!(json.contains(r#""made_under":"in force""#), "{json}");
        }
    }
}

#[test]
fn whatever_fails_after_the_re_key_the_new_key_is_told() {
    for (recipe, re_key) in [
        ("dek", Operation::ReKey),
        ("signing", Operation::ReKeyKeyPair),
    ] {
        let mut after = 0;
        for fails in turns() {
            let (mut client, _, guard) = with_key(recipe, Version::V2_1);
            let (done, sent) = run(&guard, &mut client, rotation(recipe, false), fails);
            let made = sent.iter().position(|it| *it == re_key);
            if made.is_none_or(|made| made >= fails) {
                assert!(matches!(done, Err(StepsError::Sending)), "{done:?}");
                assert_eq!(sent.len(), fails + 1, "nothing is asked after it");
                continue;
            }
            let done = done.unwrap();
            assert!(done.key.is_some());
            if sent.len() <= fails {
                assert_eq!(done.problems, []);
                break;
            }
            after += 1;
            assert!(!done.problems.is_empty());
            let json = done.json.unwrap();
            assert!(json.contains("the connection dropped"), "{json}");
            // The caller's words, not those of an error of this library.
            assert!(!json.contains("KMIPKit:"), "{json}");
        }
        assert!(after >= 2, "{after}");
    }
}

#[test]
fn an_inventory_asks_no_more_once_the_connection_is_lost() {
    let (mut client, _, guard) = with_key("signing", Version::V2_1);
    let asked = || Asked::Inventory(InventoryOptions::default());
    let (_, all) = run(&guard, &mut client, asked(), usize::MAX);
    let read = all.iter().filter(|it| **it == Operation::GetAttributes);
    assert_eq!(read.count(), 2);
    let locates = all.iter().position(|it| *it == Operation::GetAttributes);
    let (done, sent) = run(&guard, &mut client, asked(), locates.unwrap());
    assert_eq!(sent.len(), locates.unwrap() + 1);
    let json = done.unwrap().json.unwrap();
    assert_eq!(json.matches("the connection dropped").count(), 2, "{json}");
}

#[test]
fn an_error_of_the_procedure_is_its_own() {
    let (mut client, shared, guard) = with_key("dek", Version::V2_1);
    let key = Asked::Key { name: "x".into() };
    let (done, _) = run(&guard, &mut client, key, usize::MAX);
    assert!(
        matches!(done, Err(StepsError::Key(KeyError::NotFound(_)))),
        "{done:?}"
    );
    let (done, _) = run(&guard, &mut client, rotation("nothing", false), usize::MAX);
    assert!(
        matches!(
            done,
            Err(StepsError::Key(KeyError::Client(Error::Refused(_))))
        ),
        "{done:?}"
    );
    let (done, _) = run(&guard, &mut client, rotation("dek", true), usize::MAX);
    let done = done.unwrap();
    assert_eq!((done.key, done.json), (None, None));
    assert!(!received(&shared).contains(&Operation::ReKey));
}

/// The procedures of decision 0040, against the functions of the guard.
/// What a procedure makes of a failure says what to do, and the failure the
/// caller told does not: it is the error of the functions of the guard.
#[test]
fn what_the_procedure_makes_of_a_failure_is_its_own_error() {
    let version = Version::V2_1;
    let shared = Shared::new(&[version]);
    let mut server = shared.0.lock().unwrap();
    server.issues = true;
    server.stock_certificates(version);
    drop(server);
    let mut client = Client::over(shared.clone(), version);
    let within = std::time::Duration::ZERO;
    let found = certificates(&mut client, within, InventoryOptions::default()).unwrap();
    let web = found.certificates[0].unique_identifier.clone();
    // The new key has a certificate that the server knows nothing of.
    let pair = client
        .create_key_pair(
            kmipkit::spec::CryptographicAlgorithm::Ec,
            256,
            KeyPurpose::Sign,
        )
        .unwrap();
    let public = pair.send().unwrap().public_key_unique_identifier;
    let link = Attribute::Link(Link {
        link_type: LinkType::CertificateLink.into(),
        linked_object: "unknown".into(),
    });
    client
        .send(&operations::AddAttributeRequest {
            unique_identifier: Some(public.clone()),
            new_attribute: link,
        })
        .unwrap();

    let options = RenewOptions::default().public_key(public);
    let own = kmipkit_agility::renew_certificate(&mut client, &web, &options).unwrap_err();
    let steps = Steps::renew_certificate(web, options, version);
    let (done, _) = run_steps(steps, &mut client, usize::MAX);
    let Err(StepsError::Key(why)) = done else {
        panic!("{done:?}")
    };
    assert!(
        matches!(why, KeyError::Client(Error::LaterRequest(_))),
        "{why}"
    );
    assert!(why.to_string().contains("take that link away"), "{why}");
    assert_eq!(why.to_string(), own.to_string());
}

#[test]
fn a_migration_its_data_and_two_signatures_are_run_a_request_at_a_time() {
    let data = b"what is kept";
    for &version in Version::ALL {
        let (mut client, shared, guard) = keys::connected(version);
        let old = keys::active(&mut client, &guard, "dek", "k");
        keys::active(&mut client, &guard, "signing", "one");
        let encrypted = client.encrypt(&old.unique_identifier, data.to_vec());
        let encrypted = Encrypted::try_from(encrypted.send().unwrap()).unwrap();
        guard.set_policy(keys::after());
        let mut done = |asked| run(&guard, &mut client, asked, usize::MAX).0.unwrap();

        for (recipe, name) in [("dek", "k"), ("signing", "one")] {
            let migrate = || Asked::Migrate {
                recipe: recipe.into(),
                name: name.into(),
                options: MigrateOptions::default(),
            };
            let plan = || Asked::PlanMigration {
                recipe: recipe.into(),
                name: name.into(),
            };
            let planned = done(plan());
            assert!(planned.json.unwrap().contains("\"replacement\""));
            assert_eq!(planned.key, None);
            let migrated = done(migrate());
            assert_eq!(migrated.problems, []);
            assert!(migrated.json.unwrap().contains("replaced"));
            assert_ne!(migrated.key.unwrap(), old);
            let again = done(migrate());
            assert_eq!((again.key, again.json), (None, None));
            assert_eq!(done(plan()).json, None);
        }
        for through in [false, true] {
            shared.0.lock().unwrap().received.clear();
            let done = done(Asked::Reencrypt {
                recipe: "dek".into(),
                name: "k".into(),
                data: encrypted.clone(),
                options: of(&old.unique_identifier).through_the_client(through),
            });
            assert!(done.encrypted.is_some());
        }
        let policy = "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  rsa:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
";
        guard.set_policy(Policy::from_yaml(policy).unwrap());
        keys::active(&mut client, &guard, "rsa", "two");
        let keys = [SignWith::new("signing", "one"), SignWith::new("rsa", "two")];
        let mut run = |asked| run(&guard, &mut client, asked, usize::MAX).0;
        let data: Secret<Vec<u8>> = data.to_vec().into();
        let signed = run(Asked::SignDual {
            keys,
            data: data.clone(),
        });
        let signatures = signed.unwrap().signatures.unwrap();
        let verify = |data, signatures| Asked::VerifyDual {
            data,
            signatures,
            options: VerifyOptions::default(),
        };
        let done = run(verify(data, signatures.clone())).unwrap();
        assert_eq!(
            done.checks,
            Some([SignatureCheck::Valid, SignatureCheck::Valid])
        );
        let done = run(verify(b"another".to_vec().into(), signatures));
        assert!(matches!(
            done,
            Err(StepsError::Key(KeyError::NotVerified {
                nothing_was_sent: false,
                ..
            }))
        ));
    }
}

/// What the server refused was sent: the error does not say that nothing was.
#[test]
fn a_request_that_failed_was_sent() {
    let (mut client, _, guard) = keys::connected(Version::V2_1);
    let signature = |id: &str, it| KeySignature::new(Identifier::from(id), vec![it]);
    let asked = Asked::VerifyDual {
        data: b"data".to_vec().into(),
        signatures: [signature("nobody", 1), signature("no-one", 2)],
        options: VerifyOptions::default(),
    };
    let (done, sent) = run(&guard, &mut client, asked, usize::MAX);
    assert_eq!(sent.len(), 2);
    let Err(StepsError::Key(why)) = done else {
        panic!("{done:?}")
    };
    assert!(!Error::from(why).nothing_was_sent());
}

/// A refusal the program was told is still of its kind.
#[test]
fn a_batch_refused_is_told_as_the_plaintext_being_needed() {
    let (mut client, shared, guard) = keys::connected(Version::V2_1);
    let old = keys::active(&mut client, &guard, "dek", "k").unique_identifier;
    let encrypted = client.encrypt(&old, vec![1]).send().unwrap();
    guard.set_policy(keys::after());
    guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    shared.0.lock().unwrap().encrypts_names = true;
    let (done, _) = run(
        &guard,
        &mut client,
        Asked::Reencrypt {
            recipe: "dek".into(),
            name: "k".into(),
            data: Encrypted::try_from(encrypted).unwrap(),
            options: of(&old),
        },
        usize::MAX,
    );
    assert!(matches!(
        done,
        Err(StepsError::Key(KeyError::PlaintextNeeded(_)))
    ));
}

/// As many answers as requests, or none is taken.
#[test]
fn a_wrong_number_of_answers_is_a_misuse() {
    let (mut client, _, guard) = keys::connected(Version::V2_1);
    let old = keys::active(&mut client, &guard, "dek", "k").unique_identifier;
    let encrypted = client.encrypt(&old, vec![1]).send().unwrap();
    guard.set_policy(keys::after());
    guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    let asked = Asked::Reencrypt {
        recipe: "dek".into(),
        name: "k".into(),
        data: Encrypted::try_from(encrypted).unwrap(),
        options: of(&old),
    };
    let mut steps = guard.steps(asked, Version::V2_1);
    let mut next = steps.next(None).unwrap();
    let why = dropped();
    let failed = SendAnswer::Failed(&why);
    let mut batches = 0;
    loop {
        next = match &next {
            Next::Send(step) => {
                for wrong in [&[failed][..], &[failed, failed], &[]] {
                    let error = steps.next(Some(SendAnswer::Together(wrong)));
                    assert!(matches!(error, Err(StepsError::Misused(_))));
                }
                let answer = send(&mut client, step).unwrap();
                steps.next(Some(SendAnswer::Payload(&answer))).unwrap()
            }
            Next::SendTogether(all) => {
                batches += 1;
                let answers = send_both(&mut client, all).unwrap();
                let answers: Vec<_> = answers.iter().map(|a| SendAnswer::Payload(a)).collect();
                let nested = vec![SendAnswer::Together(&answers); all.len()];
                for wrong in [
                    SendAnswer::Together(&answers[1..]),
                    SendAnswer::Together(&[&answers[..], &[failed]].concat()),
                    SendAnswer::Together(&nested),
                    answers[0],
                ] {
                    let error = steps.next(Some(wrong));
                    assert!(matches!(error, Err(StepsError::Misused(_))));
                }
                steps.next(Some(SendAnswer::Together(&answers))).unwrap()
            }
            Next::Done(done) => {
                assert!(done.encrypted.is_some());
                break;
            }
            other => panic!("{other:?}"),
        };
    }
    assert_eq!(batches, 3);
}

/// What a request says to a log is not what it has inside.
#[test]
fn a_step_does_not_show_its_fields() {
    let (mut client, _, guard) = keys::connected(Version::V2_1);
    keys::active(&mut client, &guard, "dek", "k");
    let other = keys::active(&mut client, &guard, "dek", "other").unique_identifier;
    let asked = Asked::Reencrypt {
        recipe: "dek".into(),
        name: "k".into(),
        data: Encrypted::new(other.clone(), b"hush".to_vec()),
        options: of(&other).through_the_client(true),
    };
    let mut steps = guard.steps(asked, Version::V2_1);
    let mut next = steps.next(None).unwrap();
    while let Next::Send(step) = &next {
        if step.operation == Operation::Decrypt {
            let shown = format!("{step:?}");
            assert!(shown.contains("Data"), "{shown}");
            assert!(!shown.contains("104"), "{shown}");
            let together = [SendAnswer::Payload(b"hush")];
            let shown = format!("{:?}", SendAnswer::Together(&together));
            assert_eq!(shown, "Together([Payload(4 bytes)])");
            return;
        }
        let answer = send(&mut client, step).unwrap();
        next = steps.next(Some(SendAnswer::Payload(&answer))).unwrap();
    }
    panic!("no Decrypt");
}

#[test]
fn an_answer_that_is_not_a_payload_is_an_error_not_a_panic() {
    let (_, _, guard) = with_key("dek", Version::V2_1);
    for bytes in [
        &b""[..],
        b"junk",
        b"\x42\x00\x7c\x02\0\0\0\x04\0\0\0\x01\0\0\0\0",
    ] {
        let mut steps = guard.steps(Asked::Key { name: "k".into() }, Version::V2_1);
        assert!(matches!(steps.next(None), Ok(Next::Send(_))));
        // Without its answer it still waits.
        assert!(matches!(steps.next(None), Err(StepsError::Misused(_))));
        let error = steps.next(Some(SendAnswer::Payload(bytes))).unwrap_err();
        assert!(matches!(error, StepsError::Key(KeyError::Client(_))));
        assert!(matches!(steps.next(None), Err(StepsError::Misused(_))));
    }
    let mut steps = guard.steps(rotation("dek", false), Version::V2_1);
    let early = steps.next(Some(SendAnswer::Payload(b"")));
    assert!(matches!(early, Err(StepsError::Misused(_))));
}

/// The tasks of certificates have no guard; the JSON is what every language
/// reads.
#[test]
fn a_certificate_is_renewed_step_by_step() {
    for &version in Version::ALL {
        let shared = Shared::new(&[version]);
        let mut server = shared.0.lock().unwrap();
        server.issues = true;
        server.stock_certificates(version);
        drop(server);
        let mut client = Client::over(shared.clone(), version);
        let within = std::time::Duration::from_secs(30 * 86_400);
        let steps = Steps::certificates(within, InventoryOptions::default(), version);
        let (done, _) = run_steps(steps, &mut client, usize::MAX);
        let json = done.unwrap().json.unwrap();
        let read: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(read["complete"], true);
        let web = &read["certificates"][0];
        assert_eq!(web["names"][0], "web");
        assert_eq!(web["expiring"], true);
        assert_eq!(web["subject"], "CN=web.example.com, O=Example");
        assert!(web["not_after"].is_i64() && web["replaced_by"].is_null());
        assert_eq!(read["certificates"][1]["expiring"], false);
        assert!(read["certificates"][2]["expiring"].is_null());
        assert!(read["certificates"][2]["error"].is_string());
        for (field, value) in [
            ("signature_algorithm", "ecdsa-with-SHA256"),
            ("key_algorithm", "EC"),
        ] {
            assert_eq!(web[field], value);
        }
        assert_eq!(web["key_length"], 256);

        // The keys without policies: their JSON says nothing of them, and
        // with that of the certificates it is the same CBOM.
        let options = InventoryOptions::default();
        let (done, _) = run_steps(Steps::inventory(options, version), &mut client, usize::MAX);
        let keys = done.unwrap().json.unwrap();
        for absent in ["made_under", "policies", "recipe", "today", "due"] {
            assert!(!keys.contains(&format!("\"{absent}\"")), "{keys}");
        }
        let found = certificates(&mut client, within, options).unwrap();
        let typed = inventory(&mut client, options).unwrap().cbom_with(&found);
        assert_eq!(Inventory::cbom_json(&keys, &json).unwrap(), typed);
        let why = Inventory::cbom_json(&json, &json).unwrap_err();
        assert!(why.starts_with("inventory is not"), "{why}");
        let why = Inventory::cbom_json(&keys, &keys).unwrap_err();
        assert!(why.starts_with("certificates is not"), "{why}");

        let id = web["unique_identifier"].as_str().unwrap();
        shared.0.lock().unwrap().received.clear();
        let steps = Steps::renew_certificate(id, RenewOptions::default(), version);
        let (done, sent) = run_steps(steps, &mut client, usize::MAX);
        let done = done.unwrap();
        assert_eq!(received(&shared), sent);
        assert!(sent.contains(&Operation::ReCertify));
        assert_eq!(done.problems, []);
        let key = done.key.unwrap();
        assert!(key.public_key.is_some());
        let read: serde_json::Value = serde_json::from_str(&done.json.unwrap()).unwrap();
        let created = &read["created"];
        assert_eq!(created["names"][0], "web");
        let new = key.unique_identifier.to_string();
        assert_eq!(created["unique_identifier"], new.as_str());
        assert_eq!(read["replaced"]["replaced_by"], new.as_str());

        // Of a new key: a Certify, whose attributes are in the fields.
        shared.0.lock().unwrap().issued_days = 500;
        let pair = client
            .create_key_pair(
                kmipkit::spec::CryptographicAlgorithm::Ec,
                256,
                KeyPurpose::Sign,
            )
            .unwrap();
        let public = pair.send().unwrap().public_key_unique_identifier;
        let options = RenewOptions::default().public_key(public);
        let steps = Steps::renew_certificate(new, options, version);
        let (done, sent) = run_steps(steps, &mut client, usize::MAX);
        assert_eq!(done.unwrap().problems, []);
        assert!(sent.contains(&Operation::Certify));
    }
}
