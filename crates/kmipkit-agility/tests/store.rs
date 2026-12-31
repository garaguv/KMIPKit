//! The store: policies read from a folder and from a KMIP server, kept up
//! to date, under a local floor, and what happens when one cannot be had.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
mod common;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::sync::mpsc;
use std::time::Duration;

use certificates::Certificates;
use common::{folder, write};
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::protocol::operations::{DestroyRequest, Payload};
use kmipkit::spec::{
    CryptographicAlgorithm, Enumeration, ObjectType, Operation, ResultReason, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Version};
use kmipkit_agility::{
    ChangeKind, FindingKind, Guard, Mode, Policy, SHORTEST_INTERVAL, Source, Store, WhenUnavailable,
};

fn policy(deny: &str) -> String {
    common::policy("payments", deny, "AES")
}

/// A Create of a key of `algorithm`.
fn create(algorithm: CryptographicAlgorithm) -> RequestMessage {
    RequestMessage::new(
        Version::V2_1,
        vec![RequestBatchItem::new(
            Operation::Create,
            vec![
                Ttlv::new(
                    Tag::ObjectType,
                    Value::Enumeration(ObjectType::SymmetricKey.value()),
                ),
                Ttlv::structure(
                    Tag::Attributes,
                    vec![Ttlv::new(
                        Tag::CryptographicAlgorithm,
                        Value::Enumeration(algorithm.value()),
                    )],
                ),
            ],
        )],
    )
}

fn refused(guard: &Guard, algorithm: CryptographicAlgorithm) -> bool {
    matches!(guard.decide(&create(algorithm)), Verdict::Refuse(_))
}

fn kinds(store: &Store) -> Vec<ChangeKind> {
    store
        .refresh()
        .into_iter()
        .map(|change| change.kind)
        .collect()
}

#[test]
fn a_policy_from_a_folder_is_put_in_force_when_it_changes() {
    let folder = folder("changes");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let warned = store.guard(Mode::Warn).unwrap();
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert!(!refused(&guard, CryptographicAlgorithm::TripleDes));

    assert_eq!(kinds(&store), []);
    write(&folder, "payments", &policy("DES, 3DES"));
    assert_eq!(kinds(&store), [ChangeKind::Applied]);
    assert!(refused(&guard, CryptographicAlgorithm::TripleDes));
    // Every guard of the policy follows it, each in its own mode.
    assert_eq!(warned.mode(), Mode::Warn);
    assert!(format!("{:?}", warned.policies()[0].recipe("payments-dek")).contains("payments-dek"));
    assert!(!refused(&warned, CryptographicAlgorithm::TripleDes));
    assert_eq!(kinds(&store), []);
}

#[test]
fn an_invalid_version_leaves_the_previous_one_and_is_reported_once() {
    let folder = folder("invalid");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    write(&folder, "payments", &policy("Des"));
    let changes = store.refresh();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Invalid);
    assert!(
        changes[0].message.contains("\"Des\" is not a value"),
        "{}",
        changes[0].message
    );
    assert!(
        changes[0]
            .message
            .contains("the previous one stays in force")
    );
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert_eq!(kinds(&store), []);
}

#[test]
fn a_policy_that_cannot_be_had_keeps_the_last_by_default() {
    let folder = folder("keep");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    std::fs::remove_file(folder.join("payments.yaml")).unwrap();
    assert_eq!(kinds(&store), [ChangeKind::Unavailable]);
    // Reported when it starts, not at every refresh.
    assert_eq!(kinds(&store), []);
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert!(!refused(&guard, CryptographicAlgorithm::Aes));
    write(&folder, "payments", &policy("DES"));
    assert_eq!(kinds(&store), [ChangeKind::Available]);
}

#[test]
fn a_store_told_to_refuse_refuses_everything_until_the_policy_is_back() {
    let folder = folder("refuse");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder))
        .when_unavailable(WhenUnavailable::Refuse)
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let findings = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = std::sync::Arc::clone(&findings);
    guard.on_finding(move |finding| kept.lock().unwrap().push(finding.kind));

    std::fs::remove_file(folder.join("payments.yaml")).unwrap();
    let changes = store.refresh();
    assert!(
        changes[0].message.contains("refuse every request"),
        "{}",
        changes[0].message
    );
    let Verdict::Refuse(why) = guard.decide(&create(CryptographicAlgorithm::Aes)) else {
        panic!("sent without a policy");
    };
    assert!(why.contains("the policies cannot be had"), "{why}");
    assert_eq!(*findings.lock().unwrap(), [FindingKind::Unavailable]);
    // A guard asked for meanwhile refuses too.
    let late = store.guard(Mode::Enforce).unwrap();
    assert!(refused(&late, CryptographicAlgorithm::Aes));

    write(&folder, "payments", &policy("DES"));
    assert_eq!(kinds(&store), [ChangeKind::Available]);
    assert!(!refused(&guard, CryptographicAlgorithm::Aes));
    assert!(!refused(&late, CryptographicAlgorithm::Aes));
}

#[test]
fn a_policy_is_the_file_that_says_its_name_whatever_it_is_called() {
    let folder = folder("first");
    let store = Store::builder(Source::folder(&folder)).build();
    let error = store.guard(Mode::Enforce).unwrap_err();
    assert!(error.to_string().contains("holds no policy"), "{error}");

    // The file is called orders.yaml; the policy inside, payments.
    write(&folder, "orders", &policy("DES"));
    let guard = store.guard(Mode::Enforce).unwrap();
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert_eq!(guard.policies()[0].name(), "payments");

    // A second file with the same name: neither is read, and the version
    // in force stays.
    std::fs::write(folder.join("copy.yml"), policy("AES")).unwrap();
    assert_eq!(kinds(&store), [ChangeKind::Invalid]);
    assert_eq!(kinds(&store), []);
    let error = Store::builder(Source::folder(&folder))
        .build()
        .guard(Mode::Enforce)
        .unwrap_err();
    assert!(error.to_string().contains("neither is read"), "{error}");
    assert!(refused(&guard, CryptographicAlgorithm::Des));
}

#[test]
fn no_policy_from_outside_can_lower_the_local_floor() {
    let folder = folder("floor");
    let floor = Policy::from_yaml(
        "format: 1\nname: floor\nrules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [DES]\n",
    )
    .unwrap();
    // The policy from outside says nothing of DES.
    write(&folder, "payments", &policy("RC4"));
    let store = Store::builder(Source::folder(&folder)).floor(floor).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let Verdict::Refuse(why) = guard.decide(&create(CryptographicAlgorithm::Des)) else {
        panic!("DES went out");
    };
    assert!(why.contains("rule \"floor/no-des\""), "{why}");
    assert!(refused(&guard, CryptographicAlgorithm::Rc4));

    // A recipe below the floor makes the version invalid.
    write(&folder, "payments", &policy("RC4").replace("AES", "DES"));
    let changes = store.refresh();
    assert_eq!(changes[0].kind, ChangeKind::Invalid);
    assert!(
        changes[0]
            .message
            .contains("below the local floor \"floor\""),
        "{}",
        changes[0].message
    );
}

#[test]
fn a_store_with_an_interval_goes_on_while_a_guard_uses_it_until_closed() {
    let folder = folder("interval");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder))
        .every(Duration::from_millis(20))
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let (told, changes) = mpsc::channel();
    store.on_change(move |change| {
        let _ = told.send(change.kind);
    });
    write(&folder, "payments", &policy("DES, 3DES"));
    assert_eq!(
        changes.recv_timeout(Duration::from_secs(5)).unwrap(),
        ChangeKind::Applied
    );
    assert!(refused(&guard, CryptographicAlgorithm::TripleDes));
    // Its hook uses it as much as the guard.
    let hook = guard.hook();
    drop((store, guard));
    write(&folder, "payments", &policy("DES, 3DES, RC4"));
    assert_eq!(
        changes.recv_timeout(Duration::from_secs(5)).unwrap(),
        ChangeKind::Applied
    );
    drop(hook);
    // The last that used it is gone, and with it the listener.
    let ended = changes.recv_timeout(Duration::from_secs(5));
    assert_eq!(ended, Err(mpsc::RecvTimeoutError::Disconnected));
}

#[test]
fn a_store_closed_leaves_its_guards_the_policies_they_have() {
    let folder = folder("closed");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder))
        .every(Duration::from_millis(10))
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    store.close();
    write(&folder, "payments", &policy("3DES"));
    std::thread::sleep(Duration::from_millis(100));
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert!(!refused(&guard, CryptographicAlgorithm::TripleDes));
}

/// What was being read when the store was closed is not put in force.
#[test]
fn a_store_closed_while_it_reads_puts_nothing_in_force() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let port = server.port;
    let tls = certificates.config();
    let builder = move || {
        Client::builder("localhost")
            .port(port)
            .tls(tls.clone())
            .version(Version::V2_1)
    };
    let mut admin = builder().connect().unwrap();
    let mut put = |deny: &str| {
        let made = admin.register(opaque(&policy(deny))).name("payments");
        made.send().unwrap().unique_identifier
    };
    let first = put("DES");
    let (stops, met) = (Arc::new(AtomicBool::new(false)), Arc::new(Barrier::new(2)));
    let (stop, meets) = (Arc::clone(&stops), Arc::clone(&met));
    let connect = move || {
        let (stop, meets) = (Arc::clone(&stop), Arc::clone(&meets));
        let hook = move |_: &RequestMessage| {
            if stop.swap(false, Ordering::SeqCst) {
                meets.wait();
                meets.wait();
            }
            Verdict::Send
        };
        builder().request_hook(hook).connect()
    };
    let store = Store::builder(Source::kmip(connect, ["payments"]))
        .every(Duration::from_millis(10))
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    stops.store(true, Ordering::SeqCst);
    met.wait();
    server.state.lock().unwrap().repeats_names = true;
    put("DES, 3DES");
    admin.destroy(&first).send().unwrap();
    let closing = std::thread::spawn(move || store.close());
    std::thread::sleep(Duration::from_millis(100));
    met.wait();
    closing.join().unwrap();
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert!(!refused(&guard, CryptographicAlgorithm::TripleDes));
}

#[test]
fn an_option_at_zero_is_one_not_given() {
    let made = |builder: kmipkit_agility::StoreBuilder| format!("{builder:?}");
    let builder = || Store::builder(Source::folder("policies"));
    let (zero, short) = (Duration::ZERO, Duration::from_micros(1));
    assert_eq!(made(builder().every(zero)), made(builder()));
    assert_eq!(
        made(builder().reconnect_between(zero, zero)),
        made(builder())
    );
    // Too short, and not zero: the shortest there is.
    assert_eq!(
        made(builder().every(short).reconnect_between(short, short)),
        made(
            builder()
                .every(SHORTEST_INTERVAL)
                .reconnect_between(SHORTEST_INTERVAL, SHORTEST_INTERVAL)
        )
    );
}

fn opaque(text: &str) -> ManagedObject {
    ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: 0x8000_0001,
        opaque_data_value: text.as_bytes().to_vec().into(),
    })
}

#[test]
fn a_policy_from_a_kmip_server_is_an_opaque_object_found_by_name() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let connect = {
        let port = server.port;
        let tls = certificates.config();
        move || {
            Client::builder("localhost")
                .port(port)
                .tls(tls.clone())
                .version(Version::V2_1)
                .connect()
        }
    };
    let mut admin = connect().unwrap();
    let first = admin
        .register(opaque(&policy("DES")))
        .name("payments")
        .send()
        .unwrap()
        .unique_identifier;

    let store = Store::builder(Source::kmip(connect, ["payments"])).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert_eq!(kinds(&store), []);

    // A second object of the same name, which a server that is not strict lets
    // there be: which one is meant is unknown.
    server.state.lock().unwrap().repeats_names = true;
    let second = admin
        .register(opaque(&policy("DES, 3DES")))
        .name("payments")
        .send()
        .unwrap()
        .unique_identifier;
    let changes = store.refresh();
    assert_eq!(changes[0].kind, ChangeKind::Unavailable);
    assert!(
        changes[0].message.contains("2 objects are named"),
        "{}",
        changes[0].message
    );
    assert!(!refused(&guard, CryptographicAlgorithm::TripleDes));

    admin.destroy(&first).send().unwrap();
    assert_eq!(kinds(&store), [ChangeKind::Applied]);
    assert!(refused(&guard, CryptographicAlgorithm::TripleDes));
    assert_eq!(kinds(&store), []);

    // The same text in another object: a new fingerprint, not a new version.
    admin.destroy(&second).send().unwrap();
    let second = admin
        .register(opaque(&policy("DES, 3DES")))
        .name("payments")
        .send()
        .unwrap()
        .unique_identifier;
    assert_eq!(kinds(&store), []);

    admin.destroy(&second).send().unwrap();
    let changes = store.refresh();
    assert!(
        changes[0].message.contains("no object is named"),
        "{}",
        changes[0].message
    );
}

#[test]
fn a_listener_that_panics_stops_nothing() {
    let folder = folder("panics");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder))
        .every(Duration::from_millis(20))
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    store.on_change(|_| panic!("a listener with a bug"));
    write(&folder, "payments", &policy("Des"));
    std::thread::sleep(Duration::from_millis(200));
    write(&folder, "payments", &policy("DES, 3DES"));
    let applied = (0..250).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        refused(&guard, CryptographicAlgorithm::TripleDes)
    });
    assert!(applied, "the thread stopped refreshing");
}

#[test]
fn coming_back_with_a_rejected_version_is_reported() {
    let folder = folder("back-rejected");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder))
        .when_unavailable(WhenUnavailable::Refuse)
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    write(&folder, "payments", &policy("Des"));
    assert_eq!(kinds(&store), [ChangeKind::Invalid]);
    std::fs::remove_file(folder.join("payments.yaml")).unwrap();
    assert_eq!(kinds(&store), [ChangeKind::Unavailable]);
    write(&folder, "payments", &policy("Des"));
    assert_eq!(kinds(&store), [ChangeKind::Available]);
    assert!(!refused(&guard, CryptographicAlgorithm::Aes));
    assert!(refused(&guard, CryptographicAlgorithm::Des));
}

#[test]
fn an_invalid_version_is_reported_again_after_the_good_one_came_back() {
    let folder = folder("again");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder)).build();
    let _guard = store.guard(Mode::Enforce).unwrap();
    write(&folder, "payments", &policy("Des"));
    assert_eq!(kinds(&store), [ChangeKind::Invalid]);
    write(&folder, "payments", &policy("DES"));
    assert_eq!(kinds(&store), []);
    write(&folder, "payments", &policy("Des"));
    assert_eq!(kinds(&store), [ChangeKind::Invalid]);
}

#[test]
fn a_new_guard_has_the_version_in_force_not_what_another_guard_was_set() {
    let folder = folder("in-force");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder)).build();
    let first = store.guard(Mode::Enforce).unwrap();
    first.set_policy(Policy::from_yaml("format: 1\nname: payments\n").unwrap());
    assert!(!refused(&first, CryptographicAlgorithm::Des));
    let second = store.guard(Mode::Enforce).unwrap();
    assert!(refused(&second, CryptographicAlgorithm::Des));
    // Guards the program dropped are let go; the others still follow.
    for _ in 0..100 {
        drop(store.guard(Mode::Enforce).unwrap());
    }
    write(&folder, "payments", &policy("DES, 3DES"));
    assert_eq!(kinds(&store), [ChangeKind::Applied]);
    assert!(refused(&first, CryptographicAlgorithm::TripleDes));
    assert!(refused(&second, CryptographicAlgorithm::TripleDes));
}

#[test]
fn without_a_policy_warn_mode_sends_and_reports_and_a_set_policy_lifts_the_refusal() {
    let folder = folder("warn-unavailable");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder))
        .when_unavailable(WhenUnavailable::Refuse)
        .build();
    let warned = store.guard(Mode::Warn).unwrap();
    let enforced = store.guard(Mode::Enforce).unwrap();
    let findings = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = std::sync::Arc::clone(&findings);
    warned.on_finding(move |finding| kept.lock().unwrap().push((finding.kind, finding.enforced)));
    std::fs::remove_file(folder.join("payments.yaml")).unwrap();
    store.refresh();
    assert_eq!(
        warned.decide(&create(CryptographicAlgorithm::Aes)),
        Verdict::Send
    );
    assert_eq!(
        *findings.lock().unwrap(),
        [(FindingKind::Unavailable, false)]
    );
    assert!(refused(&enforced, CryptographicAlgorithm::Aes));
    enforced.set_policy(Policy::from_yaml(&policy("DES")).unwrap());
    assert!(!refused(&enforced, CryptographicAlgorithm::Aes));
}

#[test]
fn a_folder_reads_any_name_and_only_small_texts() {
    let folder = folder("limits");
    let store = Store::builder(Source::folder(&folder)).build();
    // A name is never a path: any text is a name.
    std::fs::write(folder.join("odd.yaml"), "format: 1\nname: \"../a b\"\n").unwrap();
    let guard = store.guard(Mode::Enforce).unwrap();
    assert_eq!(guard.policies()[0].name(), "../a b");
    // A file that cannot be read: a program does not start without it,
    // and one running takes nothing away for it.
    std::fs::write(folder.join("big.yaml"), vec![b'#'; 256 * 1024 + 1]).unwrap();
    std::fs::write(folder.join("binary.yaml"), [0xff, 0xfe, 0x00]).unwrap();
    let error = Store::builder(Source::folder(&folder))
        .build()
        .guard(Mode::Enforce)
        .unwrap_err();
    assert!(error.to_string().contains("over 262144 bytes"), "{error}");
    assert!(error.to_string().contains("not UTF-8"), "{error}");
    std::fs::remove_file(folder.join("odd.yaml")).unwrap();
    let changes = store.refresh();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].kind, ChangeKind::Invalid);
    assert!(changes[0].message.contains("not read"), "{changes:?}");
    assert_eq!(guard.policies().len(), 1);
}

#[test]
fn a_policy_from_outside_cannot_pass_its_rules_off_as_the_floor() {
    let folder = folder("floor-names");
    let floor = Policy::from_yaml("format: 1\nname: floor\n").unwrap();
    write(
        &folder,
        "payments",
        "format: 1\nname: payments\nrules:\n  - rule: floor/no-des\n    field: Cryptographic Algorithm\n    deny: DES\n",
    );
    let store = Store::builder(Source::folder(&folder)).floor(floor).build();
    let error = store.guard(Mode::Enforce).unwrap_err();
    assert!(error.to_string().contains("are the floor's"), "{error}");
}

#[test]
fn a_store_closed_by_its_own_listener_ends_quietly() {
    let folder = folder("own-listener");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder))
        .every(Duration::from_millis(20))
        .build();
    let _guard = store.guard(Mode::Enforce).unwrap();
    let held = std::sync::Arc::new(std::sync::Mutex::new(Some(store)));
    let (told, done) = mpsc::channel();
    let inside = std::sync::Arc::clone(&held);
    held.lock().unwrap().as_ref().unwrap().on_change(move |_| {
        if let Some(store) = inside.lock().unwrap().take() {
            store.close();
        }
        let _ = told.send(());
    });
    write(&folder, "payments", &policy("DES, 3DES"));
    write(
        &folder,
        "other",
        &common::policy("other", "DES, 3DES", "AES"),
    );
    done.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(held.lock().unwrap().is_none());
}

/// Of the changes of one refresh, the listener that closes the store at the
/// first is not told the second.
#[test]
fn a_listener_that_closes_its_store_is_told_nothing_more() {
    let folder = folder("closes-at-the-first");
    for name in ["a", "b", "first"] {
        write(&folder, name, &common::policy(name, "DES", "AES"));
    }
    let store = Store::builder(Source::folder(&folder))
        .every(Duration::from_millis(20))
        .build();
    let _guard = store.guard(Mode::Enforce).unwrap();
    let held = std::sync::Arc::new(std::sync::Mutex::new(Some(store)));
    let (told, heard) = mpsc::channel();
    let (inside, both) = (std::sync::Arc::clone(&held), folder.clone());
    held.lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .on_change(move |change| {
            told.send(change.policy.clone()).unwrap();
            if change.policy == "first" {
                // On the store's thread, whose next refresh finds the two.
                for name in ["a", "b"] {
                    write(&both, name, &common::policy(name, "DES, 3DES", "AES"));
                }
            } else if let Some(store) = inside.lock().unwrap().take() {
                store.close();
            }
        });
    write(
        &folder,
        "first",
        &common::policy("first", "DES, 3DES", "AES"),
    );
    let wait = Duration::from_secs(5);
    let heard: Vec<String> = std::iter::from_fn(|| heard.recv_timeout(wait).ok()).collect();
    assert_eq!(heard, ["first", "a"]);
}

#[test]
fn a_store_told_to_refuse_refuses_while_one_policy_of_a_folder_cannot_be_had() {
    let folder = folder("refuse-one");
    write(&folder, "a", &common::policy("a", "DES", "AES"));
    write(&folder, "b", &common::policy("b", "RC4", "AES"));
    let store = Store::builder(Source::folder(&folder))
        .when_unavailable(WhenUnavailable::Refuse)
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let aes = |guard: &Guard| refused(guard, CryptographicAlgorithm::Aes);
    assert!(!aes(&guard));

    // Its file gone.
    std::fs::remove_file(folder.join("a.yaml")).unwrap();
    let changes = kinds(&store);
    assert!(changes.contains(&ChangeKind::Unavailable), "{changes:?}");
    assert!(aes(&guard));
    write(&folder, "a", &common::policy("a", "DES", "AES"));
    store.refresh();
    assert!(!aes(&guard));

    // Two files of its name.
    write(&folder, "a2", &common::policy("a", "DES", "AES"));
    store.refresh();
    assert!(aes(&guard));
    std::fs::remove_file(folder.join("a2.yaml")).unwrap();
    store.refresh();
    assert!(!aes(&guard));

    // A file that cannot be read in its place, and none of the others: no
    // policy read, so the refusal is not lifted by it.
    std::fs::remove_file(folder.join("a.yaml")).unwrap();
    std::fs::remove_file(folder.join("b.yaml")).unwrap();
    store.refresh();
    assert!(aes(&guard));
    write(&folder, "a", ":::");
    store.refresh();
    assert!(aes(&guard));
}

#[test]
fn a_kms_source_names_its_policies() {
    let connect = || -> Result<Client, kmipkit::Error> { unreachable!("nothing is read") };
    let error = Store::builder(Source::kmip(connect, Vec::<String>::new()))
        .build()
        .guard(Mode::Enforce)
        .unwrap_err();
    assert!(error.to_string().contains("names no policy"), "{error}");
}

/// Where a connection is made: the store's own thread, which listens to the server,
/// waits here. It would read too, and tell the changes before the test asks for them.
fn not_on_the_stores_thread() {
    while std::thread::current().name() == Some("kmipkit-agility-central") {
        std::thread::park();
    }
}

/// A central server with the policies `names`, that does `after` to the
/// fake server after the *Locate* number `at`. Every connection is to the
/// same one, and the store reads it only when the test says.
fn central(
    names: &[&str],
    at: usize,
    after: impl Fn(&mut fake::FakeServer) + Send + Sync + 'static,
) -> Source {
    #[derive(Clone)]
    struct Changing {
        shared: fake::Shared,
        located: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        at: usize,
        after: std::sync::Arc<dyn Fn(&mut fake::FakeServer) + Send + Sync>,
    }
    impl kmipkit::transport::Transport for Changing {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
            let answer = self.shared.exchange(request)?;
            let message = RequestMessage::decode(&kmipkit::ttlv::decode(request).unwrap()).unwrap();
            if message.batch_items[0].operation == Operation::Locate
                && self
                    .located
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1
                    == self.at
            {
                (self.after)(&mut self.shared.0.lock().unwrap());
            }
            Ok(answer)
        }
    }
    let shared = fake::Shared::new(&[Version::V2_1]);
    shared.0.lock().unwrap().sends_unreadable_attribute = false;
    let mut admin = Client::over(shared.clone(), Version::V2_1);
    for name in names {
        let text = common::policy(name, "DES", "AES");
        admin.register(opaque(&text)).name(*name).send().unwrap();
    }
    let transport = Changing {
        shared,
        located: Default::default(),
        at,
        after: std::sync::Arc::new(after),
    };
    Source::central(move || {
        not_on_the_stores_thread();
        Ok(Client::over(transport.clone(), Version::V2_1))
    })
}

/// Takes the last object made away from the fake server.
fn take_last(server: &mut fake::FakeServer) {
    let last = server.live().pop().unwrap();
    let id = last.split(':').next().unwrap();
    let destroy = DestroyRequest {
        unique_identifier: Some(id.into()),
    };
    let payload = destroy.encode(Version::V2_1).unwrap();
    let item = RequestBatchItem::new(Operation::Destroy, payload);
    let message = RequestMessage::new(Version::V2_1, vec![item]);
    server.handle(&kmipkit::ttlv::encode(&message.encode().unwrap()).unwrap());
}

#[test]
fn a_new_file_that_cannot_be_read_is_said_once() {
    let folder = folder("new-unread");
    write(&folder, "payments", &policy("DES"));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    for _ in 0..2 {
        // Somebody adds a policy, and its file has a mistake before the name.
        write(&folder, "pqc", "format: 1\nnam: pqc\n");
        let changes = store.refresh();
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(changes[0].kind, ChangeKind::Invalid);
        assert_eq!(changes[0].policy, "");
        assert!(changes[0].message.contains("pqc.yaml"), "{changes:?}");
        assert!(store.refresh().is_empty());
        assert!(refused(&guard, CryptographicAlgorithm::Des));
        // Taken away, and put back: said again.
        std::fs::remove_file(folder.join("pqc.yaml")).unwrap();
        assert!(store.refresh().is_empty());
    }
}

#[test]
fn a_policy_taken_away_while_the_list_is_read_is_not_an_error() {
    // The list, then each policy by its name: "b" goes after the list.
    let source = central(&["a", "b"], 1, take_last);
    let store = Store::builder(source).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    assert_eq!(guard.policies().len(), 1);
}

/// KMIP has three reasons for an object that is not there: a policy that goes between its
/// search and its *Get* is read again with any of them.
#[test]
fn a_policy_that_goes_while_it_is_read_is_not_an_error_with_any_reason() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    /// Answers the first *Get* with this reason.
    #[derive(Clone)]
    struct Gone(fake::Shared, ResultReason, Arc<AtomicBool>);
    impl kmipkit::transport::Transport for Gone {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
            let answer = self.0.exchange(request)?;
            let asked = RequestMessage::decode(&kmipkit::ttlv::decode(request).unwrap()).unwrap();
            let asked = &asked.batch_items[0];
            if asked.operation != Operation::Get || self.2.swap(true, Ordering::SeqCst) {
                return Ok(answer);
            }
            let mut answer =
                ResponseMessage::decode(&kmipkit::ttlv::decode(&answer).unwrap()).unwrap();
            let gone = fake::failure(Some(Operation::Get), (self.1, "no such object".into()));
            answer.batch_items = vec![gone];
            Ok(kmipkit::ttlv::encode(&answer.encode().unwrap()).unwrap())
        }
    }
    for reason in [
        ResultReason::ItemNotFound,
        ResultReason::ObjectNotFound,
        ResultReason::ObjectDestroyed,
    ] {
        let shared = fake::Shared::new(&[Version::V2_1]);
        shared.0.lock().unwrap().sends_unreadable_attribute = false;
        let mut admin = Client::over(shared.clone(), Version::V2_1);
        let policy = opaque(&policy("DES"));
        admin.register(policy).name("payments").send().unwrap();
        let transport = Gone(shared, reason, Arc::default());
        let said = Arc::clone(&transport.2);
        let source = Source::central(move || {
            not_on_the_stores_thread();
            Ok(Client::over(transport.clone(), Version::V2_1))
        });
        let store = Store::builder(source).build();
        let guard = store.guard(Mode::Enforce);
        assert!(said.load(Ordering::SeqCst));
        assert_eq!(guard.expect("read again").policies().len(), 1, "{reason:?}");
    }
}

#[test]
fn a_list_in_pages_is_read_whole() {
    let source = central(&["a", "b"], 1, |server| {
        (server.longest_page, server.says_located_items) = (1, false);
    });
    let store = Store::builder(source).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    assert!(store.refresh().is_empty());
    assert_eq!(guard.policies().len(), 2);
}

#[test]
fn a_list_the_server_cuts_short_takes_no_policy_away() {
    // The first read has three searches; the next list gives one of two.
    let source = central(&["a", "b"], 3, |server| server.furthest = 1);
    let store = Store::builder(source).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let changes = store.refresh();
    assert_eq!(changes[0].kind, ChangeKind::Unavailable, "{changes:?}");
    assert!(changes[0].message.contains("says it has 2"), "{changes:?}");
    assert_eq!(guard.policies().len(), 2);
}

/// The object named as the policy, which cannot be it: each is said, and
/// nothing is put in force.
#[test]
fn an_object_of_a_kms_that_is_not_the_policy_is_said() {
    let shared = fake::Shared::new(&[Version::V2_1]);
    let mut admin = Client::over(shared.clone(), Version::V2_1);
    let long = format!("{}#{}", policy("DES"), "a".repeat(256 * 1024));
    let value = |bytes: &[u8]| {
        ManagedObject::OpaqueObject(OpaqueObject {
            opaque_data_type: 0x8000_0001,
            opaque_data_value: bytes.to_vec().into(),
        })
    };
    for (object, says) in [
        (value(b"format: 1\nname: \xff\n"), "is not UTF-8 text"),
        (value(long.as_bytes()), "is over 262144 bytes"),
        (
            opaque("format: 1\nname: other\n"),
            "is named \"other\" inside",
        ),
        (opaque("format: 2\n"), "this library reads format 1"),
    ] {
        let id = admin
            .register(object)
            .name("payments")
            .send()
            .unwrap()
            .unique_identifier;
        let client = shared.clone();
        let connect = move || Ok(Client::over(client.clone(), Version::V2_1));
        let error = Store::builder(Source::kmip(connect, ["payments"]))
            .build()
            .guard(Mode::Enforce)
            .unwrap_err();
        assert!(error.to_string().contains(says), "{error}");
        admin.destroy(&id).send().unwrap();
    }
}

#[test]
fn a_connection_to_the_kms_that_was_lost_is_opened_again() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    /// Connection `number`; those up to `lost` do not answer.
    struct Numbered {
        shared: fake::Shared,
        number: usize,
        lost: Arc<AtomicUsize>,
    }
    impl kmipkit::transport::Transport for Numbered {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
            if self.number <= self.lost.load(Ordering::SeqCst) {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
            }
            self.shared.exchange(request)
        }
    }
    let shared = fake::Shared::new(&[Version::V2_1]);
    let mut admin = Client::over(shared.clone(), Version::V2_1);
    let first = admin
        .register(opaque(&policy("DES")))
        .name("payments")
        .send()
        .unwrap()
        .unique_identifier;
    let (opened, lost) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let connect = {
        let (opened, lost) = (Arc::clone(&opened), Arc::clone(&lost));
        move || {
            let transport = Numbered {
                shared: shared.clone(),
                number: opened.fetch_add(1, Ordering::SeqCst) + 1,
                lost: Arc::clone(&lost),
            };
            Ok(Client::over(transport, Version::V2_1))
        }
    };
    let store = Store::builder(Source::kmip(connect, ["payments"])).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    assert_eq!(kinds(&store), []);
    assert_eq!(opened.load(Ordering::SeqCst), 1, "one connection is kept");

    // Lost between two reads: another is opened, and nobody notices.
    lost.store(1, Ordering::SeqCst);
    admin.destroy(&first).send().unwrap();
    admin
        .register(opaque(&policy("DES, 3DES")))
        .name("payments")
        .send()
        .unwrap();
    assert_eq!(kinds(&store), [ChangeKind::Applied]);
    assert!(refused(&guard, CryptographicAlgorithm::TripleDes));
    assert_eq!(opened.load(Ordering::SeqCst), 2);

    // The new one fails too: said, and tried again at the next refresh.
    lost.store(3, Ordering::SeqCst);
    assert_eq!(kinds(&store), [ChangeKind::Unavailable]);
    assert_eq!(opened.load(Ordering::SeqCst), 3);
    assert_eq!(kinds(&store), [ChangeKind::Available]);
    assert_eq!(opened.load(Ordering::SeqCst), 4);
}

#[test]
fn an_error_of_a_store_has_its_cause() {
    use std::error::Error as _;
    let folder = folder("cause");
    write(&folder, "payments", "format: 2\nname: payments\n");
    let store = || Store::builder(Source::folder(&folder)).build();
    let error = store().guard(Mode::Enforce).unwrap_err();
    assert!(
        error
            .source()
            .is_some_and(|it| it.to_string().contains("format")),
        "{error:?}"
    );
    std::fs::remove_dir_all(&folder).unwrap();
    let error = store().guard(Mode::Enforce).unwrap_err();
    assert!(
        matches!(error, kmipkit_agility::StoreError::Unavailable(_)),
        "{error:?}"
    );
    assert!(error.source().is_none());
}

/// A central server that gives too many policies, or one with a name that is
/// none of a policy, is not read on and on.
#[test]
fn a_server_gives_so_many_policies_and_no_more() {
    let shared = fake::Shared::new(&[Version::V2_1]);
    shared.0.lock().unwrap().sends_unreadable_attribute = false;
    let mut admin = Client::over(shared.clone(), Version::V2_1);
    let read = |shared: &fake::Shared| {
        shared.0.lock().unwrap().received.clear();
        let client = shared.clone();
        let source = Source::central(move || Ok(Client::over(client.clone(), Version::V2_1)));
        let store = Store::builder(source).build();
        let error = store.guard(Mode::Enforce).unwrap_err().to_string();
        (error, shared.0.lock().unwrap().received.len())
    };
    let long = "n".repeat(1025);
    let id = admin.register(opaque("x")).name(&*long).send().unwrap();
    let (error, _) = read(&shared);
    assert!(error.contains("a Name of 1025 bytes"), "{error}");
    admin.destroy(&id.unique_identifier).send().unwrap();

    for number in 0..1025 {
        let name = format!("p{number}");
        admin.register(opaque("x")).name(&*name).send().unwrap();
    }
    let (error, requests) = read(&shared);
    assert!(error.contains("gave 1025 objects"), "{error}");
    assert_eq!(requests, 1, "only the list was asked for");
}

/// What the server calls an object is no line of its own, in the error nor in
/// what is told of a change.
#[test]
fn what_a_server_calls_an_object_is_on_one_line() {
    let shared = fake::Shared::new(&[Version::V2_1]);
    shared.0.lock().unwrap().sends_unreadable_attribute = false;
    let mut admin = Client::over(shared.clone(), Version::V2_1);
    let client = shared.clone();
    let source = Source::central(move || {
        not_on_the_stores_thread();
        Ok(Client::over(client.clone(), Version::V2_1))
    });
    let store = Store::builder(source).build();
    let register = |admin: &mut Client, text: &str, name: Option<&str>, to: &str| {
        let call = admin.register(opaque(text));
        let call = match name {
            Some(name) => call.name(name),
            None => call,
        };
        let id = call.send().unwrap().unique_identifier;
        shared.0.lock().unwrap().renumber(&id.to_string(), to);
    };
    let text = policy("DES");
    register(&mut admin, &text, Some("payments"), "1\nanother line");
    let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = std::sync::Arc::clone(&told);
    store.on_change(move |change| sink.lock().unwrap().push(change.message.clone()));
    let _guard = store.guard(Mode::Enforce).unwrap();
    register(&mut admin, "x", None, "2\nanother line");
    let changes = store.refresh();
    assert_eq!(changes[0].kind, ChangeKind::Unavailable);
    assert!(
        changes[0].message.contains("2\\nanother line has no Name"),
        "{changes:?}"
    );
    let told = told.lock().unwrap();
    assert_eq!(told.len(), 2);
    assert!(told[0].contains("1\\nanother line"), "{told:?}");
    assert!(told.iter().all(|line| !line.contains('\n')), "{told:?}");
    // The fingerprint is as it is.
    assert!(store.policies()[0].fingerprint.contains("1\nanother line"));

    let client = shared.clone();
    let source = Source::central(move || Ok(Client::over(client.clone(), Version::V2_1)));
    let error = Store::builder(source).build().guard(Mode::Enforce);
    let error = error.unwrap_err().to_string();
    assert!(error.contains("2\\nanother line"), "{error}");
    assert!(!error.contains('\n'), "{error:?}");
}

/// A folder is read into memory: so many policies, and so many bytes of them
/// all.
#[test]
fn a_folder_has_so_many_policies_and_so_many_bytes() {
    let many = folder("very-many");
    for number in 0..1025 {
        std::fs::write(many.join(format!("{number}.yaml")), "x").unwrap();
    }
    let large = folder("very-large");
    let text = large.join("text");
    std::fs::write(&text, vec![b'#'; 256 * 1024]).unwrap();
    for number in 0..65 {
        std::fs::hard_link(&text, large.join(format!("{number}.yaml"))).unwrap();
    }
    for (folder, says) in [
        (many, "it holds over 1024 policies"),
        (large, "over 16777216 bytes together"),
    ] {
        let store = Store::builder(Source::folder(&folder)).build();
        let error = store.guard(Mode::Enforce).unwrap_err().to_string();
        assert!(error.contains(says), "{error}");
        std::fs::remove_dir_all(folder).unwrap();
    }
}

/// The file of serials that a 1.x left (`fixtures/older/made.py` says how; 1.5.1 did
/// not write who signed) still keeps an older version out, and says the last. So for
/// ever: the files are not to be changed.
#[test]
fn the_serials_of_an_older_version_are_remembered() {
    for version in ["1.5.1", "1.6.1"] {
        let older = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let older = older.join("tests/fixtures/older").join(version);
        let folder = folder(&format!("older-serials-{version}"));
        let serials = folder.with_extension("json");
        std::fs::copy(older.join("serials.json"), &serials).unwrap();
        let key = std::fs::read(older.join("public.pem")).unwrap();
        let taken = |file: &str| {
            let text = std::fs::read_to_string(older.join(file)).unwrap();
            write(&folder, "orders", &text);
            let store = Store::builder(Source::folder(&folder))
                .remember_serials(&serials)
                .signed_by(kmipkit_agility::TrustedKey::from_pem(&key).unwrap())
                .build();
            store.guard(Mode::Enforce).map(drop)
        };
        let refused = taken("before.yaml").unwrap_err().to_string();
        assert!(refused.contains("older than the version"), "{refused}");
        taken("after.yaml").unwrap();
    }
}
