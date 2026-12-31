//! The central server of policies: what it publishes, what it pushes to the
//! stores that listen, and what it knows of their answers.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
mod common;
mod serving;

use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use certificates::Certificates;
use common::{folder, policy, write};
use kmipkit::client::CallOptions;
use kmipkit::protocol::message::{
    MessageExtension, RequestBatchItem, RequestMessage, ResponseMessage,
};
use kmipkit::protocol::operations::{Payload, QueryRequest, QueryResponse};
use kmipkit::spec::{Operation, ResultReason};
use kmipkit::transport::Transport;
use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsTransport;
use kmipkit::{Client, Version, ttlv};
use kmipkit_agility::{
    Answer, CentralServer, ChangeKind, ClientReport, Policy, Source, Store, StoreError,
    WhenUnavailable,
};
use serving::{builder, eventually, store, store_as};

/// Gives every program the policies `names`, unless `clients.yaml` says
/// otherwise already.
fn everyone(folder: &Path, names: &[&str]) {
    assign(
        folder,
        &format!("  - cn: \"*\"\n    policies: [{}]\n", names.join(", ")),
    );
}

/// Writes `clients.yaml` with `lines` under `clients:`, whole.
fn assign(folder: &Path, lines: &str) {
    let temporary = folder.join(".clients.yaml.new");
    std::fs::write(&temporary, format!("format: 1\nclients:\n{lines}")).unwrap();
    common::replace(&temporary, &folder.join("clients.yaml"));
}

/// A server of `folder` on a port of its own, asking every 200 ms. Without
/// a `clients.yaml`, one that gives every program the policies of the
/// files there, each named as its file.
fn server(certificates: &Certificates, folder: &Path) -> CentralServer {
    if !folder.join("clients.yaml").exists() {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                let file = entry.file_type().unwrap().is_file();
                name.strip_suffix(".yaml")
                    .filter(|_| file)
                    .map(ToString::to_string)
            })
            .collect();
        names.sort();
        everyone(
            folder,
            &names.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }
    builder(certificates, folder).start().unwrap()
}

/// The answer the client that listens gave for the version `object`.
fn answered(server: &CentralServer, object: &str) -> Option<(ClientReport, Answer)> {
    server.clients().into_iter().find_map(|client| {
        let answer = client
            .deliveries
            .iter()
            .find(|delivery| delivery.object == object)?
            .answer
            .clone();
        Some((client, answer))
    })
}

/// The changes of `store` from now on, one with each call. What `refresh`
/// returns is not all: the thread of a store that listens reads its policies
/// too, and the change is of whichever reads it first.
fn changes_of(store: &Store) -> impl Fn() -> (String, ChangeKind) {
    let (told, changes) = mpsc::channel();
    store.on_change(move |change| told.send((change.policy.clone(), change.kind)).unwrap());
    move || changes.recv_timeout(Duration::from_secs(10)).unwrap()
}

fn version_of(server: &CentralServer, name: &str) -> String {
    server
        .policies()
        .into_iter()
        .find(|(policy, _)| policy == name)
        .map(|(_, id)| id)
        .unwrap()
}

#[test]
fn each_new_version_is_pushed_and_put_in_force() {
    let certificates = Certificates::new();
    let folder = folder("pushed");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let (told, changes) = mpsc::channel();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    store.on_change(move |change| told.send(change.clone()).unwrap());
    eventually("the store listens", || {
        server
            .clients()
            .iter()
            .any(|client| client.listening)
            .then_some(())
    });

    write(&folder, "payments", &policy("payments", "DES, RC4", "AES"));
    assert_eq!(server.refresh(), ["payments"]);
    let id = version_of(&server, "payments");
    let change = changes.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(change.kind, ChangeKind::Applied, "{change:?}");
    assert!(change.message.contains(&id), "{}", change.message);
    assert!(guard_refuses_rc4(&guard));
    let (client, answer) = eventually("the answer", || answered(&server, &id));
    assert_eq!(answer, Answer::Applied);
    // The version pushed is the one a refresh reads: nothing new.
    assert!(store.refresh().is_empty());
    assert!(client.identity.contains("CN=client"), "{}", client.identity);
    assert!(client.connected);
}

fn guard_refuses_rc4(guard: &kmipkit_agility::Guard) -> bool {
    use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
    use kmipkit::spec::{CryptographicAlgorithm, Enumeration, ObjectType, Operation, Tag};
    use kmipkit::ttlv::{Ttlv, Value};
    let message = RequestMessage::new(
        kmipkit::Version::V2_1,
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
                        Value::Enumeration(CryptographicAlgorithm::Rc4.value()),
                    )],
                ),
            ],
        )],
    );
    matches!(guard.decide(&message), kmipkit::client::Verdict::Refuse(_))
}

#[test]
fn a_version_the_store_refuses_is_reported_with_why() {
    let certificates = Certificates::new();
    let folder = folder("refused");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let floor = Policy::from_yaml(
        "format: 1
name: floor
rules:
  - rule: no-des
    field: Cryptographic Algorithm
    deny: [DES]
",
    )
    .unwrap();
    let store = store(&certificates, &server).floor(floor).build();
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    eventually("the store listens", || {
        server
            .clients()
            .iter()
            .any(|client| client.listening)
            .then_some(())
    });

    // A recipe of DES keys: below the program's floor.
    write(&folder, "payments", &policy("payments", "RC4", "DES"));
    server.refresh();
    let id = version_of(&server, "payments");
    let (_, answer) = eventually("the answer", || answered(&server, &id));
    let Answer::Refused(why) = answer else {
        panic!("{answer:?}")
    };
    assert!(why.contains("floor/no-des"), "{why}");
}

#[test]
fn a_version_refused_goes_in_when_the_other_policy_changes() {
    let certificates = Certificates::new();
    let folder = folder("refused-then-in");
    write(&folder, "a", &policy("a", "DES", "AES"));
    write(&folder, "b", &policy("b", "DES", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    for name in ["a", "b"] {
        let version = version_of(&server, name);
        eventually("the answer", || answered(&server, &version));
    }

    // The recipe of "b" moves to "a", which comes first.
    let moved = policy("a", "DES, RC4", "AES").replace("a-dek:", "b-dek:");
    write(&folder, "a", &moved);
    server.refresh();
    let version = version_of(&server, "a");
    let (_, answer) = eventually("the refusal", || answered(&server, &version));
    assert!(matches!(answer, Answer::Refused(_)), "{answer:?}");
    assert!(!guard_refuses_rc4(&guard));

    let without = policy("b", "DES", "AES").replace("b-dek:", "other:");
    write(&folder, "b", &without);
    server.refresh();
    eventually("the server knows it is in force", || {
        answered(&server, &version).filter(|(_, answer)| *answer == Answer::Applied)
    });
    assert!(guard_refuses_rc4(&guard));
}

#[test]
fn every_policy_given_is_applied_and_a_new_one_reaches_the_store() {
    let certificates = Certificates::new();
    let folder = folder("every-policy");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "DES", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    assert_eq!(guard.policies().len(), 2);
    for name in ["payments", "billing"] {
        let version = version_of(&server, name);
        let (_, answer) = eventually("the answer", || answered(&server, &version));
        assert_eq!(answer, Answer::Applied);
    }
    // A new policy in the server's folder, given to every program: pushed,
    // and in force.
    write(&folder, "orders", &policy("orders", "RC4", "AES"));
    everyone(&folder, &["billing", "orders", "payments"]);
    assert_eq!(server.refresh(), ["orders"]);
    eventually("the new policy in force", || {
        (guard.policies().len() == 3).then_some(())
    });
    assert!(guard_refuses_rc4(&guard));
}

#[test]
fn a_policy_no_longer_assigned_is_withdrawn_or_with_signatures_kept() {
    let certificates = Certificates::new();
    let folder = folder("withdrawn");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "RC4", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let (sender, changes) = mpsc::channel();
    store.on_change(move |change| {
        let _ = sender.send((change.policy.clone(), change.kind));
    });
    // Each was sent to it once: what changes from here on is told apart.
    for name in ["billing", "payments"] {
        let version = version_of(&server, name);
        eventually("the answer", || answered(&server, &version));
    }
    // No longer given to it: told (Notify), and it reads its set again.
    everyone(&folder, &["payments"]);
    server.refresh();
    assert_eq!(
        changes.recv_timeout(Duration::from_secs(10)).unwrap(),
        ("billing".to_string(), ChangeKind::Withdrawn)
    );
    assert_eq!(guard.policies().len(), 1);
    assert!(!guard_refuses_rc4(&guard));
    // Given again: pushed.
    everyone(&folder, &["billing", "payments"]);
    server.refresh();
    eventually("billing in force again", || {
        (guard.policies().len() == 2).then_some(())
    });

    // With signatures, the store keeps it.
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let signing =
        kmipkit_agility::SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let trusted = kmipkit_agility::TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap();
    let folder = self::folder("kept");
    write(
        &folder,
        "payments",
        &signing.sign(&policy("payments", "DES", "AES")).unwrap(),
    );
    write(
        &folder,
        "billing",
        &signing.sign(&policy("billing", "RC4", "AES")).unwrap(),
    );
    let server = self::server(&certificates, &folder);
    let store = self::store(&certificates, &server)
        .signed_by(trusted)
        .build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let next = changes_of(&store);
    everyone(&folder, &["payments"]);
    server.refresh();
    store.refresh();
    assert_eq!(next(), ("billing".to_string(), ChangeKind::Kept));
    assert!(store.refresh().is_empty(), "reported once");
    assert!(guard_refuses_rc4(&guard));
}

#[test]
fn each_program_is_given_what_the_first_line_of_its_name_says() {
    let certificates = Certificates::new();
    let folder = folder("targeting");
    write(&folder, "base", &policy("base", "RC4", "AES"));
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    assign(
        &folder,
        "  - cn: pay-07\n    policies: [base, payments]\n  - cn: pay-*\n    policies: [payments]\n  - cn: \"*\"\n    policies: [base]\n",
    );
    let server = server(&certificates, &folder);
    let names = |cn: &str| -> Vec<String> {
        let store = store_as(&certificates, &server, cn).build();
        let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
        guard
            .policies()
            .iter()
            .map(|policy| policy.name().to_string())
            .collect()
    };
    assert_eq!(names("pay-07"), ["base", "payments"]);
    assert_eq!(names("pay-08"), ["payments"]);
    assert_eq!(names("client"), ["base"]);
    // What the server knows of each.
    let reports = server.clients();
    assert!(
        reports
            .iter()
            .any(|client| client.policies.as_deref() == Some(&["payments".to_string()][..]))
    );
}

#[test]
fn a_program_without_a_line_is_refused_and_told_why() {
    let certificates = Certificates::new();
    let folder = folder("no-line");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    assign(&folder, "  - cn: pay-*\n    policies: [payments]\n");
    let server = server(&certificates, &folder);
    let error = store(&certificates, &server)
        .build()
        .guard(kmipkit_agility::Mode::Enforce)
        .unwrap_err();
    assert!(error.to_string().contains("has no line"), "{error}");
    eventually("the refusal known", || {
        server
            .clients()
            .iter()
            .any(|client| client.policies.is_none() && !client.connected)
            .then_some(())
    });
}

#[test]
fn a_file_removed_while_assigned_takes_nothing_away() {
    let certificates = Certificates::new();
    let folder = folder("removed");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "RC4", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    std::fs::remove_file(folder.join("billing.yaml")).unwrap();
    server.refresh();
    // The assignments name it: the version published stays.
    assert_eq!(server.policies().len(), 2);
    assert!(store.refresh().is_empty());
    assert!(guard_refuses_rc4(&guard));
    // Assignments that name a policy no file says are not put in force:
    // had these been, payments would be taken from the program.
    everyone(&folder, &["billing", "orders"]);
    server.refresh();
    assert_eq!(server.policies().len(), 2);
    let problems = server.status().problems;
    assert!(
        problems.iter().any(|problem| problem.contains("orders")),
        "{problems:?}"
    );
    // The same with one whose file cannot be published.
    write(&folder, "orders", &policy("orders", "ECD", "AES"));
    everyone(&folder, &["orders"]);
    server.refresh();
    assert!(store.refresh().is_empty());
    assert_eq!(guard.policies().len(), 2);
    let given = server
        .clients()
        .into_iter()
        .find_map(|client| client.policies);
    assert_eq!(
        given,
        Some(vec!["billing".to_string(), "payments".to_string()])
    );
}

#[test]
fn a_server_without_valid_assignments_does_not_start() {
    let certificates = Certificates::new();
    let folder = folder("no-clients");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let error = builder(&certificates, &folder).start().unwrap_err();
    let text = error.to_string();
    assert!(text.contains("clients.yaml"), "{text}");
    assert!(text.contains("policies: [payments]"), "{text}");
    everyone(&folder, &["payments", "billing"]);
    let error = builder(&certificates, &folder).start().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("names policies no valid file says: billing"),
        "{error}"
    );
    // Nor with a file that is there and wrong: it is said.
    write(&folder, "billing", &policy("billing", "ECD", "AES"));
    let error = builder(&certificates, &folder).start().unwrap_err();
    let text = error.to_string();
    assert!(text.contains("no valid file says: billing"), "{text}");
    assert!(text.contains("\"ECD\" is not a value"), "{text}");
    std::fs::remove_file(folder.join("billing.yaml")).unwrap();
    // Nor one whose port is taken. None of them published anything.
    everyone(&folder, &["payments"]);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    builder(&certificates, &folder)
        .address(&address)
        .start()
        .unwrap_err();
    let state = folder.join(".state");
    assert!(!state.join("history").join("payments").exists());
    let journal = std::fs::read_to_string(state.join("journal.jsonl")).unwrap_or_default();
    assert_eq!(journal, "");
    builder(&certificates, &folder).start().unwrap();
}

#[test]
fn handshakes_have_a_deadline_and_a_cap_per_address() {
    use std::io::Read;
    let certificates = Certificates::new();
    let folder = folder("handshakes");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let server = builder(&certificates, &folder)
        .handshakes_per_address(1)
        .handshake_timeout(Duration::from_millis(1500))
        .start()
        .unwrap();
    let address = server.local_addr();
    let silent = std::net::TcpStream::connect(address).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    // A second one from the same address: closed at once.
    let mut second = std::net::TcpStream::connect(address).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let started = Instant::now();
    let read = second.read(&mut [0u8; 1]);
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "{:?}",
        started.elapsed()
    );
    // The silent one: closed at the deadline (1.5 s from its connection),
    // not left to the read's own 5 s.
    let mut silent = silent;
    silent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let read = silent.read(&mut [0u8; 1]);
    let waited = started.elapsed();
    assert!(
        matches!(&read, Ok(0))
            || matches!(&read, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "{read:?}"
    );
    assert!(waited < Duration::from_secs(3), "{waited:?}");
    // Then a program connects.
    let store = store(&certificates, &server).build();
    store.guard(kmipkit_agility::Mode::Enforce).unwrap();
}

#[test]
fn an_invalid_file_is_not_published() {
    let certificates = Certificates::new();
    let folder = folder("invalid");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let before = version_of(&server, "payments");
    write(&folder, "payments", &policy("payments", "Rc4", "AES"));
    assert!(server.refresh().is_empty());
    assert_eq!(version_of(&server, "payments"), before);
    // A second file that says the same name: neither is published.
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "copy", &policy("payments", "DES, RC4", "AES"));
    assert!(server.refresh().is_empty());
    assert_eq!(version_of(&server, "payments"), before);
    // The file's own name does not matter: the name inside does.
    std::fs::remove_file(folder.join("payments.yaml")).unwrap();
    assert_eq!(server.refresh(), ["payments"]);
    assert_eq!(server.policies().len(), 1);
}

#[test]
fn a_store_read_without_listening_is_served_too() {
    let certificates = Certificates::new();
    let folder = folder("kmip");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let config = certificates.config();
    let port = server.local_addr().port();
    let store = Store::builder(Source::kmip(
        move || {
            Client::builder("localhost")
                .port(port)
                .tls(config.clone())
                .connect()
        },
        ["payments"],
    ))
    .build();
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    assert!(store.refresh().is_empty());
    write(&folder, "payments", &policy("payments", "DES, RC4", "AES"));
    server.refresh();
    let changes = store.refresh();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Applied);
    assert!(server.clients().iter().all(|client| !client.listening));
}

#[test]
fn a_closed_store_closes_its_connection() {
    let certificates = Certificates::new();
    let folder = folder("closed-store");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let number = eventually("the store listens", || {
        server
            .clients()
            .iter()
            .find(|client| client.listening)
            .map(|client| client.number)
    });
    store.close();
    eventually("the connection ends", || {
        server
            .clients()
            .iter()
            .any(|client| client.number == number && !client.connected)
            .then_some(())
    });
    // And no other is opened.
    std::thread::sleep(Duration::from_millis(500));
    assert!(server.clients().iter().all(|client| !client.connected));
}

/// A store whose server can be changed for another: the port it connects to.
fn movable(certificates: &Certificates, when: WhenUnavailable) -> (Store, Arc<AtomicU16>) {
    let port = Arc::new(AtomicU16::new(0));
    let (config, to) = (certificates.config(), Arc::clone(&port));
    let source = Source::central(move || {
        Client::builder("localhost")
            .port(to.load(Ordering::SeqCst))
            .tls(config.clone())
            .connect()
    });
    let store = Store::builder(source)
        .reconnect_between(Duration::from_millis(50), Duration::from_millis(200))
        .when_unavailable(when)
        .build();
    (store, port)
}

fn listening(server: &CentralServer) -> Option<()> {
    let clients = server.clients();
    clients.iter().any(|client| client.listening).then_some(())
}

/// The store has no `every`: only its connection says the server is gone.
#[test]
fn a_central_server_that_is_lost_is_said_once_and_so_is_its_return() {
    let certificates = Certificates::new();
    for when in [WhenUnavailable::Refuse, WhenUnavailable::KeepLast] {
        let folders = [folder("gone"), folder("back")];
        for folder in &folders {
            write(folder, "payments", &policy("payments", "DES", "AES"));
        }
        let mut first = server(&certificates, &folders[0]);
        let (store, port) = movable(&certificates, when);
        port.store(first.local_addr().port(), Ordering::SeqCst);
        let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
        let (told, changes) = mpsc::channel();
        store.on_change(move |change| told.send(change.clone()).unwrap());
        eventually("the store listens", || listening(&first));
        assert!(!guard_refuses_rc4(&guard));

        // Windows takes seconds to say that nobody listens on a port.
        first.stop();
        let change = changes.recv_timeout(Duration::from_secs(60)).unwrap();
        assert_eq!(change.kind, ChangeKind::Unavailable, "{change:?}");
        // It tries again a few times, and says no more.
        let more = changes.recv_timeout(Duration::from_secs(1));
        assert!(more.is_err(), "{more:?}");
        assert_eq!(guard_refuses_rc4(&guard), when == WhenUnavailable::Refuse);

        let second = server(&certificates, &folders[1]);
        port.store(second.local_addr().port(), Ordering::SeqCst);
        let change = changes.recv_timeout(Duration::from_secs(60)).unwrap();
        assert_eq!(change.kind, ChangeKind::Available, "{change:?}");
        assert!(!guard_refuses_rc4(&guard));
    }
}

#[test]
fn a_connection_opened_again_at_once_refuses_nothing() {
    let certificates = Certificates::new();
    let folders = [folder("restarted"), folder("restarted-2")];
    for folder in &folders {
        write(folder, "payments", &policy("payments", "DES", "AES"));
    }
    let mut first = server(&certificates, &folders[0]);
    let second = server(&certificates, &folders[1]);
    let (store, port) = movable(&certificates, WhenUnavailable::Refuse);
    port.store(first.local_addr().port(), Ordering::SeqCst);
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let (told, changes) = mpsc::channel();
    store.on_change(move |change| told.send(change.clone()).unwrap());
    eventually("the store listens", || listening(&first));
    port.store(second.local_addr().port(), Ordering::SeqCst);
    first.stop();
    eventually("the store listens to the other", || {
        assert!(!guard_refuses_rc4(&guard));
        listening(&second)
    });
    let told = changes.recv_timeout(Duration::from_millis(500));
    assert!(told.is_err(), "{told:?}");
}

/// A client of the server, as a program's.
fn client_of(certificates: &Certificates, server: &CentralServer) -> Client {
    Client::builder("localhost")
        .port(server.local_addr().port())
        .tls(certificates.config())
        .connect()
        .unwrap()
}

#[test]
fn a_store_listens_only_after_its_first_read() {
    let certificates = Certificates::new();
    let folder = folder("listens-after");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let version = version_of(&server, "payments");
    let store = store(&certificates, &server).build();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(answered(&server, &version).is_none());
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let (_, answer) = eventually("the answer", || answered(&server, &version));
    assert_eq!(answer, Answer::Applied);
}

#[test]
fn a_version_just_replaced_is_still_read_and_batches_use_the_placeholder() {
    use kmipkit::protocol::Identifier;
    use kmipkit::protocol::objects::ManagedObject;
    let certificates = Certificates::new();
    let folder = folder("replaced");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let mut client = client_of(&certificates, &server);
    let located = client
        .locate()
        .name("payments")
        .send()
        .unwrap()
        .unique_identifiers;
    assert_eq!(located.len(), 1);
    write(&folder, "payments", &policy("payments", "DES, RC4", "AES"));
    server.refresh();
    // Located before the new version, read after it.
    let old = client.get(located[0].clone()).send().unwrap();
    assert!(matches!(old.object, ManagedObject::OpaqueObject(_)));

    // Locate, then Get of what it found, in one message.
    let locate = client.locate().name("payments").into_request();
    let get = client.get(Identifier::placeholder()).into_request();
    let mut batch = client.batch();
    let _ = batch.add(&locate).unwrap();
    let got = batch.add(&get).unwrap();
    let results = batch.send().unwrap();
    assert_eq!(
        results.get(&got).unwrap().unique_identifier.to_string(),
        version_of(&server, "payments")
    );

    // A failure stops the batch, unless told to go on.
    let missing = client.get("no-such-version").into_request();
    let mut batch = client.batch();
    let _ = batch.add(&missing).unwrap();
    let after = batch.add(&locate).unwrap();
    assert!(matches!(
        batch.send().unwrap().get(&after),
        Err(kmipkit::Error::NotPerformed)
    ));
}

#[test]
fn stopping_ends_the_connections_that_read_too() {
    let certificates = Certificates::new();
    let folder = folder("stopped");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let mut server = server(&certificates, &folder);
    let config = certificates.config();
    let port = server.local_addr().port();
    let store = Store::builder(Source::kmip(
        move || {
            Client::builder("localhost")
                .port(port)
                .tls(config.clone())
                .connect()
        },
        ["payments"],
    ))
    .build();
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    server.stop();
    let changes = store.refresh();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].kind, ChangeKind::Unavailable);
}

#[test]
fn what_is_not_a_file_is_left_out() {
    let certificates = Certificates::new();
    let folder = folder("not-files");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    std::fs::create_dir(folder.join("billing.yaml")).unwrap();
    #[cfg(unix)]
    {
        let made = std::process::Command::new("mkfifo")
            .arg(folder.join("pipe.yaml"))
            .status()
            .unwrap();
        assert!(made.success());
    }
    // A pipe read would block for ever: it is not read.
    let server = server(&certificates, &folder);
    assert_eq!(server.policies().len(), 1);
    assert!(server.refresh().is_empty());
}

#[test]
fn a_listener_that_accepts_anyone_is_refused() {
    let certificates = Certificates::new();
    let folder = folder("anyone");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let listener = kmipkit::transport::listener::ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .insecure_accept_anyone();
    let error = CentralServer::builder(&folder, listener)
        .address("127.0.0.1:0")
        .start()
        .unwrap_err();
    assert!(
        error.to_string().contains("insecure_accept_anyone"),
        "{error}"
    );
}

/// Sends `message` on `transport`, each item numbered, and reads the
/// answer.
fn exchange(
    transport: &mut kmipkit::transport::tls::TlsTransport,
    message: &kmipkit::protocol::message::RequestMessage,
) -> kmipkit::protocol::message::ResponseMessage {
    use kmipkit::transport::Transport;
    let mut message = message.clone();
    let several = message.batch_items.len() > 1; // KMIP 3.0 has no such number
    for (number, item) in message.batch_items.iter_mut().enumerate() {
        item.unique_batch_item_id = several.then(|| vec![u8::try_from(number).unwrap()]);
    }
    let bytes = kmipkit::ttlv::encode(&message.encode().unwrap()).unwrap();
    let answer = transport.exchange(&bytes).unwrap();
    kmipkit::protocol::message::ResponseMessage::decode(&kmipkit::ttlv::decode(&answer).unwrap())
        .unwrap()
}

#[test]
fn batches_are_answered_as_kmip_says() {
    use kmipkit::Version;
    use kmipkit::protocol::Identifier;
    use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
    use kmipkit::protocol::operations::Payload;
    use kmipkit::spec::{EndpointRole, Operation, ResultReason, ResultStatus};
    let certificates = Certificates::new();
    let folder = folder("as-kmip-says");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let mut client = client_of(&certificates, &server);
    let mut transport = kmipkit::transport::tls::TlsTransport::connect(
        "localhost",
        server.local_addr().port(),
        &certificates.config(),
    )
    .unwrap();
    let item =
        |operation, payload: Vec<kmipkit::ttlv::Ttlv>| RequestBatchItem::new(operation, payload);
    let locate = |client: &mut Client, name: &str, offset: Option<i32>| {
        let mut call = client.locate().name(name);
        if let Some(offset) = offset {
            call = call.offset_items(offset);
        }
        item(
            Operation::Locate,
            call.into_request().encode(Version::V2_1).unwrap(),
        )
    };
    let get = item(
        Operation::Get,
        client
            .get(Identifier::placeholder())
            .into_request()
            .encode(Version::V2_1)
            .unwrap(),
    );
    let failed = |response: &kmipkit::protocol::message::ResponseMessage, index: usize| {
        let item = &response.batch_items[index];
        assert_eq!(
            item.result_status.known(),
            Some(ResultStatus::OperationFailed)
        );
        item.result_reason
            .as_ref()
            .and_then(|reason| reason.known())
    };

    // A Locate that finds nothing empties the ID Placeholder.
    let mut message = RequestMessage::new(
        Version::V2_1,
        vec![
            locate(&mut client, "payments", None),
            locate(&mut client, "missing", None),
            get.clone(),
        ],
    );
    message.header.client_correlation_value = Some("corr-1".into());
    let response = exchange(&mut transport, &message);
    assert_eq!(failed(&response, 2), Some(ResultReason::ItemNotFound));
    // The Client Correlation Value comes back.
    assert_eq!(
        response.header.client_correlation_value.as_deref(),
        Some("corr-1")
    );
    // So does one that returns nothing, past an offset.
    let message = RequestMessage::new(
        Version::V2_1,
        vec![locate(&mut client, "payments", Some(1)), get],
    );
    let response = exchange(&mut transport, &message);
    assert_eq!(failed(&response, 1), Some(ResultReason::ItemNotFound));
    let message = RequestMessage::new(
        Version::V2_1,
        vec![locate(&mut client, "payments", Some(-1))],
    );
    let response = exchange(&mut transport, &message);
    assert_eq!(failed(&response, 0), Some(ResultReason::InvalidField));

    // What cannot be undone is not begun, and is refused whole.
    let find = locate(&mut client, "payments", None);
    let mut message = RequestMessage::new(Version::V2_1, vec![find.clone(), find]);
    message.header.batch_error_continuation_option =
        Some(kmipkit::spec::BatchErrorContinuationOption::Undo.into());
    let response = exchange(&mut transport, &message);
    assert_eq!(response.batch_items.len(), 2);
    for index in 0..2 {
        let reason = failed(&response, index);
        assert_eq!(reason, Some(ResultReason::FeatureNotSupported));
    }

    // Server then Client: the roles stay; the connection still answers.
    let role = |client: &mut Client, role| {
        item(
            Operation::SetEndpointRole,
            client
                .set_endpoint_role(role)
                .into_request()
                .encode(Version::V2_1)
                .unwrap(),
        )
    };
    let message = RequestMessage::new(
        Version::V2_1,
        vec![
            role(&mut client, EndpointRole::Server),
            role(&mut client, EndpointRole::Client),
        ],
    );
    exchange(&mut transport, &message);
    let message = RequestMessage::new(Version::V2_1, vec![locate(&mut client, "payments", None)]);
    let response = exchange(&mut transport, &message);
    assert_eq!(
        response.batch_items[0].result_status.known(),
        Some(ResultStatus::Success)
    );
}

#[test]
fn a_policy_withdrawn_before_the_store_listens_is_withdrawn() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let certificates = Certificates::new();
    let folder = folder("withdrawn-early");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "RC4", "AES"));
    let server = server(&certificates, &folder);
    // The second connection, the one the store listens on, waits for `go`.
    let (go, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let calls = AtomicUsize::new(0);
    let (port, config) = (server.local_addr().port(), certificates.config());
    let store = Store::builder(Source::central(move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            let _ = wait.lock().unwrap().recv();
        }
        Client::builder("localhost")
            .port(port)
            .tls(config.clone())
            .connect()
    }))
    .build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    assert_eq!(guard.policies().len(), 2);
    // Withdrawn between the first read and the listening: no one to tell.
    everyone(&folder, &["payments"]);
    server.refresh();
    go.send(()).unwrap();
    eventually("withdrawn", || (guard.policies().len() == 1).then_some(()));
}

#[test]
fn a_critical_extension_of_a_client_rejects_the_whole_message() {
    let certificates = Certificates::new();
    let folder = folder("critical");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let mut transport = TlsTransport::connect(
        "localhost",
        server.local_addr().port(),
        &certificates.config(),
    )
    .unwrap();
    let version = Version::V2_1;
    let mut ask = |critical| {
        let query = QueryRequest::default().encode(version).unwrap();
        let mut items = vec![RequestBatchItem::new(Operation::Query, query); 2];
        for (number, item) in (1u8..).zip(&mut items) {
            item.unique_batch_item_id = Some(vec![number]);
        }
        items[1].message_extensions.push(MessageExtension {
            vendor_identification: "other".into(),
            criticality_indicator: critical,
            vendor_extension: Vec::new(),
        });
        let request = RequestMessage::new(version, items).encode().unwrap();
        let reply = transport
            .exchange(&ttlv::encode(&request).unwrap())
            .unwrap();
        ResponseMessage::decode(&ttlv::decode(&reply).unwrap())
            .unwrap()
            .batch_items
    };
    let answers = ask(true);
    assert_eq!(answers.len(), 2);
    for (number, answer) in (1u8..).zip(&answers) {
        let reason = Some(ResultReason::UnknownMessageExtension.into());
        assert_eq!(answer.result_reason, reason);
        assert_eq!(answer.unique_batch_item_id, Some(vec![number]));
    }
    // Not critical: as if it were not there.
    assert!(ask(false).iter().all(|answer| answer.is_success()));
}

/// `a` fills in what `b` requires of the key of `c`.
#[test]
fn a_policy_the_others_need_is_kept_until_they_go_too() {
    let certificates = Certificates::new();
    let folder = folder("needed");
    let rule = |name: &str, rule: &str| {
        let text = format!(
            "format: 1\nname: {name}\nrules:\n  - rule: r\n    operations: [Create]\n    field: Object Group\n    {rule}\n"
        );
        write(&folder, name, &text);
    };
    rule("a", "fill: payments");
    rule("b", "require: true");
    write(
        &folder,
        "c",
        "format: 1\nname: c\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES}\n",
    );
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let next = changes_of(&store);
    let in_force = || -> Vec<String> {
        let policies = guard.policies();
        policies.iter().map(|it| it.name().to_string()).collect()
    };
    everyone(&folder, &["b", "c"]);
    server.refresh();
    store.refresh();
    assert_eq!(next(), ("a".to_string(), ChangeKind::Kept));
    assert!(store.refresh().is_empty(), "reported once");
    assert_eq!(in_force(), ["a", "b", "c"]);
    everyone(&folder, &["c"]);
    server.refresh();
    store.refresh();
    for name in ["a", "b"] {
        assert_eq!(next(), (name.to_string(), ChangeKind::Withdrawn));
    }
    assert_eq!(in_force(), ["c"]);
}

#[test]
fn a_response_is_not_larger_than_it_may_be() {
    use kmipkit::spec::ResultStatus;
    let certificates = Certificates::new();
    let folder = folder("too-large");
    let padding = "#".repeat(200 * 1024);
    let text = policy("payments", "DES", "AES");
    write(&folder, "payments", &format!("{text}{padding}\n"));
    let server = server(&certificates, &folder);
    let mut transport = TlsTransport::connect(
        "localhost",
        server.local_addr().port(),
        &certificates.config(),
    )
    .unwrap();
    let get = kmipkit::protocol::operations::GetRequest {
        unique_identifier: Some(version_of(&server, "payments").into()),
        ..Default::default()
    };
    let get = get.encode(Version::V2_1).unwrap();
    let many = vec![RequestBatchItem::new(Operation::Get, get); 200];
    // What the server takes itself: 16 MiB.
    let answer = exchange(
        &mut transport,
        &RequestMessage::new(Version::V2_1, many.clone()),
    );
    let last = answer.batch_items.last().unwrap();
    assert!((2..100).contains(&answer.batch_items.len()));
    assert_eq!(last.result_status, ResultStatus::OperationFailed);
    assert_eq!(
        last.result_reason.unwrap().known(),
        Some(ResultReason::ResponseTooLarge)
    );
    // What the client says it takes.
    let mut message = RequestMessage::new(Version::V2_1, many[..1].to_vec());
    for (most, fits) in [(1000, false), (300 * 1024, true), (-1, false)] {
        message.header.maximum_response_size = Some(most);
        let answer = exchange(&mut transport, &message);
        assert_eq!(answer.batch_items[0].is_success(), fits);
    }
}

/// A batch of `first` and of thirty small requests, whose answers are not
/// small.
fn talkative(first: Vec<RequestBatchItem>) -> RequestMessage {
    use kmipkit::protocol::operations::DiscoverVersionsRequest;
    let versions = DiscoverVersionsRequest {
        protocol_versions: Vec::new(),
    };
    let versions = versions.encode(Version::V2_1).unwrap();
    let item = RequestBatchItem::new(Operation::DiscoverVersions, versions);
    let items = first.into_iter().chain(vec![item; 30]).collect();
    RequestMessage::new(Version::V2_1, items)
}

fn too_large(answer: &ResponseMessage) -> bool {
    let reason = answer.batch_items[0].result_reason;
    answer.batch_items.len() == 1
        && reason.and_then(|reason| reason.known()) == Some(ResultReason::ResponseTooLarge)
}

/// An operation of a later version is refused by its number, and the rest of the
/// batch is answered.
#[test]
fn an_operation_that_the_version_does_not_have_is_refused_alone() {
    use kmipkit::spec::Enumeration as _;
    let certificates = Certificates::new();
    let folder = folder("later-operation");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let port = server.local_addr().port();
    let mut transport = TlsTransport::connect("localhost", port, &certificates.config()).unwrap();
    // It is of KMIP 3.0, and the message of 2.1: written by its number.
    let later = Operation::Obliterate.value();
    let mut item = RequestBatchItem::new(Operation::Obliterate, Vec::new());
    item.operation = kmipkit::protocol::Enumerated::Unknown(later);
    let mut message = talkative(vec![item]);
    message.header.batch_error_continuation_option =
        Some(kmipkit::spec::BatchErrorContinuationOption::Continue.into());
    let answer = exchange(&mut transport, &message);
    assert_eq!(answer.batch_items.len(), 31);
    let refused = &answer.batch_items[0];
    assert_eq!(
        refused.operation.map(|operation| operation.value()),
        Some(later)
    );
    assert!(!refused.is_success());
    assert!(answer.batch_items[1..].iter().all(|item| item.is_success()));
}

#[test]
fn the_limit_of_the_server_is_for_the_whole_response() {
    use kmipkit::transport::listener::ListenerConfig;
    let certificates = Certificates::new();
    let folder = folder("too-large-whole");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let mut limits = ttlv::Limits::default();
    limits.max_message_size = 4096;
    let listener = ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .ca_pem(certificates.authority.certificate_pem())
        .limits(limits);
    let server = CentralServer::builder(&folder, listener)
        .address("127.0.0.1:0")
        .start()
        .unwrap();
    let port = server.local_addr().port();
    let mut transport = TlsTransport::connect("localhost", port, &certificates.config()).unwrap();
    let mut message = talkative(Vec::new());
    assert!(too_large(&exchange(&mut transport, &message)));
    // Nor does a client that takes more raise it.
    message.header.maximum_response_size = Some(1 << 20);
    assert!(too_large(&exchange(&mut transport, &message)));
}

#[test]
fn common_agility_listener_with_times_of_zero() {
    let certificates = Certificates::new();
    let folder = folder("times-of-zero");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let zero = Some(Duration::ZERO);
    let listener = ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .ca_pem(certificates.authority.certificate_pem())
        .timeout(zero)
        .message_timeout(zero)
        .accept_timeout(zero);
    let server = CentralServer::builder(&folder, listener)
        .address("127.0.0.1:0")
        .start()
        .unwrap();
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    assert_eq!(guard.policies().len(), 1);
}

/// The client was not told that the roles changed, so they did not.
#[test]
fn a_change_of_roles_whose_answer_is_too_large_is_not_made() {
    use kmipkit::protocol::operations::SetEndpointRoleRequest;
    use kmipkit::spec::EndpointRole;
    let certificates = Certificates::new();
    let folder = folder("too-large-role");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let port = server.local_addr().port();
    let mut transport = TlsTransport::connect("localhost", port, &certificates.config()).unwrap();
    let role = SetEndpointRoleRequest {
        endpoint_role: EndpointRole::Server.into(),
    };
    let role = role.encode(Version::V2_1).unwrap();
    let role = RequestBatchItem::new(Operation::SetEndpointRole, role);
    let mut message = talkative(vec![role]);
    message.header.maximum_response_size = Some(1000);
    assert!(too_large(&exchange(&mut transport, &message)));
    // It still answers.
    let answer = exchange(&mut transport, &talkative(Vec::new()));
    assert_eq!(answer.batch_items.len(), 30);
    assert!(server.clients().iter().all(|client| !client.listening));
}

#[test]
fn a_search_of_archived_or_system_objects_finds_no_policy() {
    use kmipkit::protocol::operations::LocateRequest;
    use kmipkit::spec::{ObjectClassMask, StorageStatusMask};
    let certificates = Certificates::new();
    let folder = folder("masks");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let mut client = client_of(&certificates, &server);
    let mut found = |storage_status_mask, object_class_mask| {
        let request = LocateRequest {
            maximum_items: None,
            offset_items: None,
            storage_status_mask,
            object_group_member: None,
            object_class_mask,
            attributes: Vec::new(),
        };
        client.send(&request).unwrap().unique_identifiers.len()
    };
    let (online, archived) = (
        StorageStatusMask::ON_LINE_STORAGE,
        StorageStatusMask::ARCHIVAL_STORAGE,
    );
    assert_eq!(found(Some(archived), None), 0);
    assert_eq!(found(Some(online | archived), None), 1);
    assert_eq!(found(None, Some(ObjectClassMask::SYSTEM)), 0);
    assert_eq!(found(None, Some(ObjectClassMask::USER)), 1);
}

#[test]
fn a_server_given_a_key_publishes_only_what_it_signed() {
    let certificates = Certificates::new();
    let folder = folder("signed-only");
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let signing =
        kmipkit_agility::SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let trusted = kmipkit_agility::TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap();
    let signed = signing.sign(&policy("payments", "DES", "AES")).unwrap();
    write(&folder, "payments", &signed);
    write(&folder, "billing", &policy("billing", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let server = builder(&certificates, &folder)
        .signed_by(trusted)
        .start()
        .unwrap();
    let names: Vec<String> = server
        .policies()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(names, ["payments"]);
    let problems = server.status().problems;
    assert!(
        problems.len() == 1 && problems[0].contains("billing") && problems[0].contains("sign"),
        "{problems:?}"
    );
}

#[test]
fn the_assignments_and_the_state_may_be_outside_the_folder() {
    let certificates = Certificates::new();
    let (folder, own) = (folder("read-only"), folder("read-only-own"));
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "DES", "AES"));
    everyone(&own, &["payments"]);
    let server = builder(&certificates, &folder)
        .clients(own.join("clients.yaml"))
        .state(own.join("kept"))
        .start()
        .unwrap();
    let given = || {
        let guard = store(&certificates, &server)
            .build()
            .guard(kmipkit_agility::Mode::Enforce)
            .unwrap();
        guard.policies().len()
    };
    assert_eq!(given(), 1);
    everyone(&own, &["billing", "payments"]);
    server.refresh();
    assert_eq!(given(), 2);
    assert!(own.join("kept").join("journal.jsonl").exists());
    // The folder of the policies is only read.
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);
}

/// The journal and the history that a central server of before left
/// (`fixtures/older/made.py` says how; 1.5.1 did not write who signed) are gone on
/// with: the version that was published, which only they have, is published, and not
/// the one before it. So for ever: the files are not to be changed.
#[test]
fn the_state_of_an_older_version_is_gone_on_with() {
    let certificates = Certificates::new();
    for (version, last) in [
        ("1.5.1", "orders-a9777b36a7929712"),
        ("1.6.1", "orders-2e1855ea15526bcd"),
    ] {
        let older = Path::new(env!("CARGO_MANIFEST_DIR"));
        let older = older.join("tests/fixtures/older").join(version);
        let folder = folder(&format!("older-{version}"));
        let kept = folder.join("kept/history/orders");
        std::fs::create_dir_all(&kept).unwrap();
        let file = format!("{}.yaml", last.replace("orders-", "0002-"));
        for file in [
            "journal.jsonl",
            "status.json",
            &format!("history/orders/{file}"),
        ] {
            let to = folder.join("kept").join(file);
            std::fs::copy(older.join("state").join(file), to).unwrap();
        }
        let now = |file: &str| {
            let text = std::fs::read_to_string(older.join(file)).unwrap();
            write(&folder, "orders", &text);
        };
        now("before.yaml");
        everyone(&folder, &["orders"]);
        let key = std::fs::read(older.join("public.pem")).unwrap();
        let server = builder(&certificates, &folder)
            .signed_by(kmipkit_agility::TrustedKey::from_pem(&key).unwrap())
            .state(folder.join("kept"))
            .start()
            .unwrap();
        assert_eq!(version_of(&server, "orders"), last);
        now("after.yaml");
        server.refresh();
        assert_ne!(version_of(&server, "orders"), last);
    }
}

#[test]
fn an_option_at_zero_is_one_not_given() {
    let made = |builder: kmipkit_agility::CentralBuilder| format!("{builder:?}");
    let builder = || CentralServer::builder("policies", ListenerConfig::new());
    let (zero, short) = (Duration::ZERO, Duration::from_micros(1));
    let zeros = builder()
        .every(zero)
        .ping_every(zero)
        .handshakes(0)
        .handshakes_per_address(0)
        .handshake_timeout(zero)
        .max_connections(0)
        .max_connections_per_client(0);
    assert_eq!(made(zeros), made(builder()));
    // Too short, and not zero: the shortest there is.
    let shortest = kmipkit_agility::SHORTEST_INTERVAL;
    assert_eq!(
        made(builder().every(short).ping_every(short)),
        made(builder().every(shortest).ping_every(shortest))
    );
}

/// The listener's own times and limits are the server's.
#[test]
fn the_limits_of_its_listener_are_kept() {
    let certificates = Certificates::new();
    let folder = folder("listener-limits");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let mut limits = kmipkit::ttlv::Limits::default();
    limits.max_message_size = 32;
    let listener = ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .ca_pem(certificates.authority.certificate_pem())
        .limits(limits);
    let server = CentralServer::builder(&folder, listener)
        .address("127.0.0.1:0")
        .start()
        .unwrap();
    let connected = Client::builder("localhost")
        .port(server.local_addr().port())
        .tls(certificates.config())
        .connect();
    assert!(connected.is_err(), "a message past the limit was answered");
}

#[test]
fn past_the_cap_of_connections_the_next_waits() {
    let certificates = Certificates::new();
    let folder = folder("max-connections");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let server = builder(&certificates, &folder)
        .max_connections(1)
        .start()
        .unwrap();
    let first = client_of(&certificates, &server);
    let (connected, waits) = mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut client = client_of(&certificates, &server);
            connected
                .send(client.locate().send().unwrap().unique_identifiers.len())
                .unwrap();
        });
        waits
            .recv_timeout(Duration::from_millis(500))
            .expect_err("served past the cap");
        drop(first);
        assert_eq!(waits.recv_timeout(Duration::from_secs(10)).unwrap(), 1);
    });
}

#[test]
fn past_the_cap_of_handshakes_a_connection_is_closed() {
    use std::io::Read;
    let certificates = Certificates::new();
    let folder = folder("max-handshakes");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let server = builder(&certificates, &folder)
        .handshakes(1)
        .start()
        .unwrap();
    let silent = std::net::TcpStream::connect(server.local_addr()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let mut second = std::net::TcpStream::connect(server.local_addr()).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let read = second.read(&mut [0u8; 1]);
    let timed_out = |error: &std::io::Error| {
        [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut].contains(&error.kind())
    };
    assert!(
        match &read {
            Ok(bytes) => *bytes == 0,
            Err(error) => !timed_out(error),
        },
        "{read:?}"
    );
    drop(silent);
    eventually("a place for a program", || {
        Client::builder("localhost")
            .port(server.local_addr().port())
            .tls(certificates.config())
            .connect()
            .ok()
    });
}

#[test]
fn the_server_says_what_it_does_and_refuses_the_rest() {
    use kmipkit::protocol::Identifier;
    use kmipkit::spec::{ObjectType, QueryFunction, Tag};
    use kmipkit::ttlv::{Ttlv, Value};
    let certificates = Certificates::new();
    let folder = folder("refuses");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let server = builder(&certificates, &folder).start().unwrap();
    let mut client = client_of(&certificates, &server);
    let said = client
        .query([
            QueryFunction::QueryOperations,
            QueryFunction::QueryObjects,
            QueryFunction::QueryServerInformation,
        ])
        .send()
        .unwrap();
    assert!(said.operations.contains(&Operation::Locate.into()));
    assert!(!said.operations.contains(&Operation::Create.into()));
    assert_eq!(said.object_types, [ObjectType::OpaqueObject]);
    assert!(said.vendor_identification.unwrap().contains("KMIPKit"));

    let mut transport = TlsTransport::connect(
        "localhost",
        server.local_addr().port(),
        &certificates.config(),
    )
    .unwrap();
    let mut ask = |version, operation, payload| {
        let item = RequestBatchItem::new(operation, payload);
        let mut answer = exchange(&mut transport, &RequestMessage::new(version, vec![item]));
        let item = answer.batch_items.remove(0);
        match item.result_reason {
            None => Ok(item.payload.unwrap()),
            Some(reason) => Err((reason.known().unwrap(), item.result_message.unwrap())),
        }
    };
    let version = Version::V2_1;
    let (reason, why) = ask(version, Operation::Create, Vec::new()).unwrap_err();
    assert_eq!(reason, ResultReason::OperationNotSupported);
    assert!(why.contains("does not perform Create"), "{why}");
    let role = Ttlv::new(Tag::EndpointRole, Value::Enumeration(0x8000_0001));
    let (reason, _) = ask(version, Operation::SetEndpointRole, vec![role]).unwrap_err();
    assert_eq!(reason, ResultReason::InvalidField);
    let id = version_of(&server, "payments");
    let wrapped = vec![
        Ttlv::new(Tag::UniqueIdentifier, Value::TextString(id.clone())),
        Ttlv::structure(
            Tag::KeyWrappingSpecification,
            vec![Ttlv::new(Tag::WrappingMethod, Value::Enumeration(1))],
        ),
    ];
    let (reason, why) = ask(version, Operation::Get, wrapped).unwrap_err();
    assert_eq!(reason, ResultReason::FeatureNotSupported, "{why}");
    // Not a Locate: what cannot be read is the message's fault.
    let odd = vec![Ttlv::new(Tag::MaximumItems, Value::Boolean(true))];
    let (reason, _) = ask(version, Operation::Locate, odd).unwrap_err();
    assert_eq!(reason, ResultReason::InvalidMessage);

    // KMIP 3.0 asks for an object by its Name too: the version in force,
    // and only of a policy given to the program.
    let mut by_name = |name: &str| {
        let request = kmipkit::protocol::operations::GetRequest {
            unique_identifier: Some(Identifier::Name(name.into())),
            ..Default::default()
        };
        let payload = request.encode(Version::V3_0).unwrap();
        ask(Version::V3_0, Operation::Get, payload)
    };
    let answer = format!("{:?}", by_name("payments").unwrap());
    assert!(answer.contains(&id), "{answer}");
    for name in ["billing", "nothing"] {
        assert_eq!(by_name(name).unwrap_err().0, ResultReason::ItemNotFound);
    }
}

#[test]
fn a_message_that_is_not_one_is_answered_as_invalid() {
    use kmipkit::spec::Tag;
    let certificates = Certificates::new();
    let folder = folder("not-a-message");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let mut transport = TlsTransport::connect(
        "localhost",
        server.local_addr().port(),
        &certificates.config(),
    )
    .unwrap();
    // A request without its header.
    let bytes = ttlv::encode(&ttlv::Ttlv::structure(Tag::RequestMessage, Vec::new())).unwrap();
    let answer = transport.exchange(&bytes).unwrap();
    let answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
    assert_eq!(
        answer.batch_items[0].result_reason,
        Some(ResultReason::InvalidMessage.into())
    );
}

/// A connection to the server as the program `cn`, over TLS alone.
fn connection_as(
    certificates: &Certificates,
    server: &CentralServer,
    cn: &str,
) -> Result<TlsTransport, kmipkit::transport::Error> {
    let program = certificates::identity(cn, Some(&certificates.authority), None);
    let config = kmipkit::transport::tls::TlsConfig::new()
        .ca_pem(certificates.authority.certificate_pem())
        .identity_pem(program.certificate_pem(), program.key_pem())
        .timeout(Some(Duration::from_secs(10)));
    TlsTransport::connect("localhost", server.local_addr().port(), &config)
}

/// What the server answers to *Discover Versions* on `transport`, if it does.
fn versions(transport: &mut TlsTransport) -> Option<ResponseMessage> {
    let mut message = talkative(Vec::new());
    message.batch_items.truncate(1);
    let request = ttlv::encode(&message.encode().unwrap()).unwrap();
    let answer = transport.exchange(&request).ok()?;
    Some(ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap())
}

#[test]
fn one_client_does_not_take_the_connections_of_the_others() {
    let certificates = Certificates::new();
    let folder = folder("per-client");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let server = builder(&certificates, &folder)
        .max_connections_per_client(2)
        .start()
        .unwrap();
    let connect = |cn: &str| connection_as(&certificates, &server, cn).unwrap();
    let mut open = [connect("pay"), connect("pay")];
    for transport in &mut open {
        assert!(versions(transport).is_some());
    }
    assert!(versions(&mut connect("pay")).is_none(), "a third one");
    assert!(versions(&mut connect("bill")).is_some(), "another client");
    // It is not among the connections there were, and one that ends leaves room.
    assert_eq!(server.clients().len(), 3);
    drop(open);
    eventually("a place for it", || versions(&mut connect("pay")));
}

#[test]
fn clients_without_a_line_have_a_few_connections_and_short_messages() {
    use kmipkit::spec::Tag;
    let certificates = Certificates::new();
    let folder = folder("few-without-line");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    assign(&folder, "  - cn: pay\n    policies: [payments]\n");
    let server = server(&certificates, &folder);
    let connect = |cn: &str| connection_as(&certificates, &server, cn).unwrap();
    // Each of another name: they are counted together.
    let mut open: Vec<TlsTransport> = (0..32).map(|at| connect(&format!("no-{at}"))).collect();
    for transport in &mut open {
        assert!(versions(transport).is_some());
    }
    assert!(versions(&mut connect("no-more")).is_none());
    assert!(versions(&mut connect("pay")).is_some());

    // What is no request is not read if it is long: it is told why, and closed.
    let long = |bytes: usize| {
        let filling = ttlv::Ttlv::new(Tag::Comment, ttlv::Value::ByteString(vec![0; bytes]));
        ttlv::encode(&ttlv::Ttlv::structure(Tag::RequestMessage, vec![filling])).unwrap()
    };
    let said = |transport: &mut TlsTransport, bytes: usize| {
        let answer = transport.exchange(&long(bytes)).unwrap();
        let answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
        let item = &answer.batch_items[0];
        (
            item.result_reason.unwrap().known().unwrap(),
            item.result_message.clone().unwrap(),
        )
    };
    for (at, bytes) in [100, 8000].into_iter().enumerate() {
        let (reason, why) = said(&mut open[at], bytes);
        assert_eq!(reason, ResultReason::PermissionDenied);
        assert!(why.contains("has no line"), "{why}");
        assert!(versions(&mut open[at]).is_none(), "closed");
    }

    // One with a line may send more, but not more than any request takes.
    let mut pay = connect("pay");
    let answer = pay.exchange(&long(8000)).unwrap();
    let answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
    let reason = answer.batch_items[0].result_reason.unwrap();
    assert_eq!(reason.known(), Some(ResultReason::InvalidMessage));
    assert!(pay.exchange(&long(70_000)).is_err());
}

/// What a client says to a policy, or when it is asked whether it is there, is
/// short; one that says more is not read.
#[test]
fn a_client_whose_answer_is_too_long_is_closed() {
    use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
    use kmipkit::s2c::{Handler, Refusal};
    struct Says(usize);
    impl Handler for Says {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            let why = "a".repeat(self.0);
            Err(Refusal::new(ResultReason::InvalidField, why))
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            Ok(())
        }
    }
    let certificates = Certificates::new();
    let folder = folder("long-answer");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let version = version_of(&server, "payments");
    let mut answers = Vec::new();
    for length in [1000, 70_000] {
        let mut client = client_of(&certificates, &server);
        std::thread::spawn(move || client.serve(&mut Says(length)));
        let (report, answer) = eventually("the answer", || {
            let told = |(report, _): &(ClientReport, Answer)| {
                !answers.iter().any(|(number, _)| *number == report.number)
            };
            server
                .clients()
                .into_iter()
                .filter_map(|client| {
                    let delivery = client.deliveries.first()?.clone();
                    (delivery.object == version).then_some((client, delivery.answer))
                })
                .find(told)
        });
        answers.push((report.number, answer));
    }
    assert_eq!(answers[0].1, Answer::Refused("a".repeat(500)));
    let Answer::Failed(why) = &answers[1].1 else {
        panic!("{:?}", answers[1].1)
    };
    assert!(why.contains("over 65536 bytes"), "{why}");
}

#[test]
fn a_connection_ends_with_the_certificate_of_its_client() {
    let certificates = Certificates::new();
    let folder = folder("certificate-ends");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let program = certificates::ending_in("brief", &certificates.authority, 10);
    let config = kmipkit::transport::tls::TlsConfig::new()
        .ca_pem(certificates.authority.certificate_pem())
        .identity_pem(program.certificate_pem(), program.key_pem())
        .timeout(Some(Duration::from_secs(10)));
    let port = server.local_addr().port();
    let store = Store::builder(Source::central(move || {
        Client::builder("localhost")
            .port(port)
            .tls(config.clone())
            .connect()
    }))
    .build();
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let find = |listening: bool| {
        let clients = server.clients();
        clients
            .into_iter()
            .find(|client| client.identity.contains("CN=brief") && client.listening == listening)
    };
    let number = eventually("the store listens", || find(true)).number;
    eventually("it is closed", || {
        let clients = server.clients();
        clients
            .iter()
            .any(|client| client.number == number && !client.connected)
            .then_some(())
    });
    // Nor is there another.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(find(true).is_none());
}

/// A pipe in the place of a version of the history: nobody writes in it.
#[cfg(unix)]
#[test]
fn a_version_kept_that_is_not_a_file_is_not_waited_for() {
    let certificates = Certificates::new();
    let folder = folder("history-pipe");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "DES", "AES"));
    let server = server(&certificates, &folder);
    // No longer given, nor there: only the history has it.
    everyone(&folder, &["payments"]);
    std::fs::remove_file(folder.join("billing.yaml")).unwrap();
    server.refresh();
    server.refresh();
    assert_eq!(server.policies().len(), 1);
    let kept = folder.join(".state/history/billing");
    let version = std::fs::read_dir(&kept).unwrap().next().unwrap().unwrap();
    std::fs::remove_file(version.path()).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(version.path())
        .status();
    assert!(made.unwrap().success());
    write(&folder, "billing", &policy("billing", "ECD", "AES"));
    let (told, done) = mpsc::channel();
    let server = Arc::new(server);
    let refreshing = Arc::clone(&server);
    std::thread::spawn(move || told.send(refreshing.refresh()).unwrap());
    let changed = done.recv_timeout(Duration::from_secs(20));
    assert!(changed.expect("it waits for the pipe").is_empty());
    // And it goes on publishing.
    write(&folder, "payments", &policy("payments", "RC4", "AES"));
    assert_eq!(server.refresh(), ["payments"]);
}

/// A server that opens the connection and says nothing on it is as one that
/// cannot be connected to: a store that refuses without its policies does.
#[test]
fn a_connection_lost_before_the_server_speaks_is_said() {
    use std::sync::atomic::AtomicBool;
    /// Of a server that is not there any more.
    struct Dead;
    impl Transport for Dead {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into())
        }
    }
    let certificates = Certificates::new();
    let folder = folder("silent");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let mut server = server(&certificates, &folder);
    let (port, config) = (server.local_addr().port(), certificates.config());
    let silent = Arc::new(AtomicBool::new(false));
    let dead = Arc::clone(&silent);
    let store = Store::builder(Source::central(move || {
        if dead.load(Ordering::SeqCst) {
            return Ok(Client::over(Dead, Version::V2_1));
        }
        Client::builder("localhost")
            .port(port)
            .tls(config.clone())
            .connect()
    }))
    .reconnect_between(Duration::from_millis(50), Duration::from_millis(200))
    .when_unavailable(WhenUnavailable::Refuse)
    .build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let next = changes_of(&store);
    eventually("the store listens", || listening(&server));
    assert!(!guard_refuses_rc4(&guard));
    silent.store(true, Ordering::SeqCst);
    server.stop();
    assert_eq!(next().1, ChangeKind::Unavailable);
    assert!(guard_refuses_rc4(&guard));
}

/// The journal keeps the serials of each key, as the file of a store does: a key
/// that is trusted no more does not count, and counts again once it is.
#[test]
fn the_journal_has_the_serials_of_each_key() {
    let certificates = Certificates::new();
    let folder = folder("journal-of-each-key");
    let pair = || {
        let key = openssl::pkey::PKey::generate_ed25519().unwrap();
        let pem = key.private_key_to_pem_pkcs8().unwrap();
        (
            kmipkit_agility::SigningKey::from_pem(&pem).unwrap(),
            kmipkit_agility::TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap(),
        )
    };
    let ((old, old_trusted), (new, new_trusted)) = (pair(), pair());
    let publish = |signing: &kmipkit_agility::SigningKey, serial: u64| {
        let text = policy("payments", "DES", "AES");
        let text = text.replace("rules:", &format!("serial: {serial}\nrules:"));
        write(&folder, "payments", &signing.sign(&text).unwrap());
    };
    everyone(&folder, &["payments"]);
    let start = |keys: &[&kmipkit_agility::TrustedKey]| {
        let builder = builder(&certificates, &folder);
        let builder = keys
            .iter()
            .fold(builder, |builder, key| builder.signed_by((*key).clone()));
        builder.start().unwrap()
    };
    let serial = |server: &CentralServer| server.status().policies[0].serial;
    let state = folder.join(".state");
    let mistakes = |keys: &[&kmipkit_agility::TrustedKey]| {
        let keys: Vec<_> = keys.iter().map(|key| (*key).clone()).collect();
        kmipkit_agility::validate(&folder, None, &keys, Some(&state))
    };
    let (both, only) = ([&old_trusted, &new_trusted], [&new_trusted]);

    publish(&new, 2);
    let server = start(&both);
    publish(&old, 900);
    assert_eq!(server.refresh(), ["payments"]);
    assert_eq!(serial(&server), 900);
    drop(server);

    // The file of the first key is not published, and the last of the second is
    // given again.
    let server = start(&only);
    assert_eq!(serial(&server), 2);
    // Which is now the last line: what `deprecate` starts from.
    let lines = std::fs::read_to_string(state.join("journal.jsonl")).unwrap();
    assert!(
        lines.lines().last().unwrap().contains("\"serial\":2,"),
        "{lines}"
    );
    publish(&new, 1);
    assert!(
        mistakes(&only)[0].contains("serial 1 is not above 2"),
        "{:?}",
        mistakes(&only)
    );
    assert_eq!(server.refresh(), [""; 0]);
    publish(&new, 3);
    assert_eq!(mistakes(&only), [""; 0]);
    assert_eq!(server.refresh(), ["payments"]);
    assert_eq!(serial(&server), 3);
    drop(server);

    // Put back, its serial counts again.
    assert!(mistakes(&both)[0].contains("serial 3 is not above 900"));
    let server = start(&both);
    assert_eq!(serial(&server), 900);
    publish(&old, 899);
    assert_eq!(server.refresh(), [""; 0]);
    drop(server);

    // The lines of a version before 1.6.0 do not say the key: they count always.
    let journal = state.join("journal.jsonl");
    let lines = std::fs::read_to_string(&journal).unwrap();
    let old_lines: String = lines
        .lines()
        .map(|line| {
            let mut line: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(line.as_object_mut().unwrap().remove("key").is_some());
            format!("{line}\n")
        })
        .take(2)
        .collect();
    std::fs::write(&journal, old_lines).unwrap();
    publish(&new, 4);
    assert!(mistakes(&only)[0].contains("serial 4 is not above 900"));
    publish(&new, 901);
    let server = start(&only);
    assert_eq!(serial(&server), 901);
    let lines = std::fs::read_to_string(&journal).unwrap();
    assert_eq!(lines.lines().count(), 3);
    assert!(
        lines.lines().last().unwrap().contains("\"key\":\""),
        "{lines}"
    );
}

/// Whatever a client without a line asks for in a message, but who the server is,
/// it is told that it has none, in the version of its message, and the connection
/// is closed.
#[test]
fn a_client_without_a_line_is_answered_in_its_version_and_closed() {
    use kmipkit::spec::{BatchErrorContinuationOption, Tag};
    let certificates = Certificates::new();
    let folder = folder("answered-without-line");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    assign(&folder, "  - cn: pay\n    policies: [payments]\n");
    let server = server(&certificates, &folder);
    let connect = |cn: &str| connection_as(&certificates, &server, cn).unwrap();
    let ask = |transport: &mut TlsTransport, request: &ttlv::Ttlv| {
        let answer = transport.exchange(&ttlv::encode(request).unwrap()).unwrap();
        let answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
        let reason = answer.batch_items[0].result_reason.unwrap();
        (answer.header.version, reason.known().unwrap())
    };
    for &version in Version::ALL {
        let message = |undo: bool, more: usize| {
            let filling = ttlv::Ttlv::new(Tag::Comment, ttlv::Value::ByteString(vec![0; more]));
            let payload = if more > 0 { vec![filling] } else { Vec::new() };
            let item = RequestBatchItem::new(Operation::Locate, payload);
            let mut message = RequestMessage::new(version, vec![item]);
            message.header.batch_error_continuation_option =
                undo.then(|| BatchErrorContinuationOption::Undo.into());
            message.encode().unwrap()
        };
        // Without its batch items: a header that can be read, and no request.
        let mut cut = message(false, 0);
        let ttlv::Value::Structure(parts) = &mut cut.value else {
            unreachable!()
        };
        parts.truncate(1);
        for request in [message(true, 0), message(false, 5000), cut.clone()] {
            let mut transport = connect("nobody");
            let denied = (version, ResultReason::PermissionDenied);
            assert_eq!(ask(&mut transport, &request), denied);
            assert!(versions(&mut transport).is_none(), "closed");
        }
        // With a line, what is wrong is said, in the same version.
        let mut transport = connect("pay");
        let invalid = (version, ResultReason::InvalidMessage);
        assert_eq!(ask(&mut transport, &cut), invalid);
        let undo = (version, ResultReason::FeatureNotSupported);
        assert_eq!(ask(&mut transport, &message(true, 0)), undo);
    }
}

/// Once the certificate of a client that listens has ended, nothing more is asked
/// of it: the server wakes up then to close the connection.
#[test]
fn nothing_is_sent_once_the_certificate_has_ended() {
    use kmipkit::protocol::operations::{NotifyRequest, PutRequest, QueryRequest, QueryResponse};
    use kmipkit::s2c::{Handler, Refusal};
    struct Counts(Arc<std::sync::atomic::AtomicUsize>);
    impl Handler for Counts {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_query(&mut self, _: QueryRequest, _: Version) -> Result<QueryResponse, Refusal> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(QueryResponse::default())
        }
    }
    let certificates = Certificates::new();
    let folder = folder("asked-after-the-end");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    // It would ask in an hour: whatever it asks before is for the certificate.
    let server = builder(&certificates, &folder)
        .ping_every(Duration::from_secs(3600))
        .start()
        .unwrap();
    let program = certificates::ending_in("brief", &certificates.authority, 10);
    let config = kmipkit::transport::tls::TlsConfig::new()
        .ca_pem(certificates.authority.certificate_pem())
        .identity_pem(program.certificate_pem(), program.key_pem())
        .timeout(Some(Duration::from_secs(60)));
    let mut client = Client::builder("localhost")
        .port(server.local_addr().port())
        .tls(config)
        .connect()
        .unwrap();
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut counts = Counts(Arc::clone(&asked));
    let serving = std::thread::spawn(move || client.serve(&mut counts).map(drop));
    eventually("the policy is taken", || {
        let clients = server.clients();
        clients
            .iter()
            .any(|one| !one.deliveries.is_empty())
            .then_some(())
    });
    eventually("it is closed", || {
        server
            .clients()
            .iter()
            .all(|one| !one.connected)
            .then_some(())
    });
    let _ = serving.join().unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// Without limits of its own a central server answers with 2 MiB at most, and with
/// those that its program says, what they say.
#[test]
fn a_central_server_that_is_told_no_limit_has_that_of_every_language() {
    use kmipkit::protocol::Identifier;
    use kmipkit::protocol::operations::GetRequest;
    use kmipkit_agility::DEFAULT_MAX_MESSAGE_SIZE;
    let certificates = Certificates::new();
    let folder = folder("two-mebibytes");
    let mut large = policy("payments", "DES", "AES");
    large.push_str(&format!("# {}\n", "x".repeat(1000)).repeat(200));
    write(&folder, "payments", &large);
    everyone(&folder, &["payments"]);
    assert!(20 * large.len() > DEFAULT_MAX_MESSAGE_SIZE);
    for (limits, answered) in [(None, false), (Some(ttlv::Limits::default()), true)] {
        let mut listener = ListenerConfig::new()
            .identity_pem(
                certificates.server.certificate_pem(),
                certificates.server.key_pem(),
            )
            .ca_pem(certificates.authority.certificate_pem());
        if let Some(limits) = limits {
            listener = listener.limits(limits);
        }
        let server = CentralServer::builder(&folder, listener);
        let server = server.address("127.0.0.1:0").start().unwrap();
        let get = GetRequest {
            unique_identifier: Some(Identifier::from(version_of(&server, "payments"))),
            ..GetRequest::default()
        };
        let get = RequestBatchItem::new(Operation::Get, get.encode(Version::V2_1).unwrap());
        let message = RequestMessage::new(Version::V2_1, vec![get; 20]);
        let port = server.local_addr().port();
        let mut transport =
            TlsTransport::connect("localhost", port, &certificates.config()).unwrap();
        let answer = exchange(&mut transport, &message);
        let whole = answer.batch_items.len() == 20;
        assert_eq!(whole, answered, "{:?}", answer.batch_items.last());
    }
}

#[test]
fn common_agility_central_that_looks_at_who_comes() {
    let certificates = Certificates::new();
    let folder = folder("who-comes");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    assign(&folder, "  - cn: client\n    policies: [payments]\n");
    let list = |revoked: &[_]| certificates.authority.revocation_list(revoked, 7);
    let (none, with_client) = (list(&[]), list(&[&certificates.client]));
    let file = |name: &str, list: &[u8]| {
        let path = folder.join(name);
        std::fs::write(&path, list).unwrap();
        path
    };
    let (none_file, client_file) = (file("ca.crl", &none), file("revoked.crl", &with_client));
    let mut two = ttlv::Limits::default();
    two.max_message_items = 2;
    let new = || {
        ListenerConfig::new()
            .identity_pem(
                certificates.server.certificate_pem(),
                certificates.server.key_pem(),
            )
            .ca_pem(certificates.authority.certificate_pem())
    };
    let elsewhere = || new().server_name("kms.example.com");
    for (listener, let_in) in [
        (
            elsewhere()
                .server_name("client")
                .allow_common_name()
                .crl_file(none_file),
            true,
        ),
        (new().server_name("client"), false),
        (elsewhere(), false),
        (new().crl_file(client_file), false),
        (new().crl_pem(none), true),
        (new().crl_pem(with_client), false),
        (new().limits(two), false),
    ] {
        let server = CentralServer::builder(&folder, listener);
        let server = server.address("localhost:0").start().unwrap();
        let store = store(&certificates, &server).build();
        let guard = store.guard(kmipkit_agility::Mode::Enforce);
        assert_eq!(guard.is_ok(), let_in);
        if let Err(error) = guard {
            assert!(matches!(error, StoreError::Unavailable(_)), "{error}");
        }
    }
}

/// There is one list of vendors in Rust, that of the library.
#[test]
fn common_agility_vendor_of_the_program() {
    let certificates = Certificates::new();
    let folder = folder("vendor");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vendors/example.yaml");
    let acme = kmipkit::vendors::load_file(path).unwrap();
    let (port, config) = (server.local_addr().port(), certificates.config());
    let store = Store::builder(Source::central(move || {
        let builder = Client::builder("localhost").port(port);
        builder.tls(config.clone()).vendor(acme).connect()
    }));
    let guard = store.build().guard(kmipkit_agility::Mode::Enforce).unwrap();
    assert_eq!(guard.policies().len(), 1);
    let refused = kmipkit::vendors::load_str("product: Acme KMS\n").unwrap_err();
    assert!(!refused.to_string().is_empty());

    kmipkit::profiles::load_str(
        "format: 1\nproduct: Cosmian KMS\nidentifies:\n  vendor_identification: acme\n  version_from: server_version\nversions: [9.9.9]\nsource: by hand\nsettings: []\n",
    )
    .unwrap();
    let answer = QueryResponse {
        vendor_identification: Some("acme".into()),
        ..QueryResponse::default()
    };
    let orders = Policy::from_yaml("format: 1\nname: orders\n").unwrap();
    let measured = orders.check_answer(&answer, Version::V2_1).measured;
    assert_eq!(measured.unwrap().product, "Cosmian KMS");
}

/// A transport of the program: another client carries its messages.
struct Through(Client);

impl Transport for Through {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
        let answer = self.0.exchange_message(request, &CallOptions::new());
        let answer = answer.map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(answer.to_vec())
    }
}

#[test]
fn common_agility_store_with_a_client_of_the_program() {
    use kmipkit::client::{Event, Verdict};
    let certificates = Certificates::new();
    let folder = folder("own-client");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let (port, config) = (server.local_addr().port(), certificates.config());
    let plain = move || {
        Client::builder("localhost")
            .port(port)
            .tls(config.clone())
            .connect()
    };
    let (gets, asked) = (Arc::new(AtomicU16::new(0)), Arc::new(AtomicU16::new(0)));
    let connect = {
        let (gets, asked, plain) = (Arc::clone(&gets), Arc::clone(&asked), plain.clone());
        move || {
            let (gets, asked) = (Arc::clone(&gets), Arc::clone(&asked));
            let mut client = plain()?;
            client.set_trace(move |event| {
                if matches!(event, Event::Call { operation, .. } if operation == "Get") {
                    gets.fetch_add(1, Ordering::SeqCst);
                }
            });
            client.set_request_hook(move |_| {
                asked.fetch_add(1, Ordering::SeqCst);
                Verdict::Send
            });
            Ok(client)
        }
    };
    let store = Store::builder(Source::central(connect)).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    assert_eq!(gets.load(Ordering::SeqCst), 1);
    assert!(asked.load(Ordering::SeqCst) > 1);
    eventually("the store listens", || listening(&server));
    write(&folder, "payments", &policy("payments", "DES, RC4", "AES"));
    server.refresh();
    eventually("the change", || guard_refuses_rc4(&guard).then_some(()));

    for refuses in [false, true] {
        let plain = plain.clone();
        let over = move || {
            let under = plain()?;
            let version = under.version();
            let mut client = Client::over(Through(under), version);
            if refuses {
                client.set_request_hook(|message| match message.batch_items[0].operation.known() {
                    Some(Operation::Get) => Verdict::Refuse("no Get today".into()),
                    _ => Verdict::Send,
                });
            }
            Ok(client)
        };
        let store = Store::builder(Source::kmip(over, ["payments"])).build();
        match store.guard(kmipkit_agility::Mode::Enforce) {
            Ok(guard) => assert!(!refuses && guard.policies().len() == 1),
            Err(error) => assert!(refuses && error.to_string().contains("no Get today")),
        }
    }
}
