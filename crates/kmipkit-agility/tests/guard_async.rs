//! A guard on the asynchronous client, over TLS against the fake server of
//! the library's tests: a key made by recipe, a refusal, a rotation, an
//! inventory and the renewal of a certificate.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use certificates::Certificates;
use kmipkit::aio::{self, AsyncTransport, Exchange};
use kmipkit::client::Retry;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, Enumeration, ObjectType, Operation};
use kmipkit::{Client, ErrorKind, Version};
use kmipkit_agility::{
    Encrypted, Guard, InventoryOptions, KeyError, KeySignature, Mode, OldKey, Policy,
    ReencryptOptions, RotateOptions, SignWith, SignatureCheck, VerifyOptions,
};
use servers::serve;

const POLICY: &str = "\
format: 1
name: payments
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
rules:
  - rule: no-des
    operations: [Create]
    field: Cryptographic Algorithm
    deny: DES
  - rule: group
    operations: [Create]
    field: Object Group
    fill: payments
";

#[tokio::test]
async fn the_asynchronous_client_makes_keys_by_recipe_and_is_refused_the_same() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let guard = Guard::new(Policy::from_yaml(POLICY).unwrap(), Mode::Enforce);
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .request_hook(guard.hook())
        .connect_async()
        .await
        .unwrap();

    guard
        .create_key_async(&mut client, "payments-dek", "payments-2026")
        .await
        .unwrap();
    let received = format!("{:?}", server.state.lock().unwrap().received.last());
    assert!(received.contains("payments-2026"), "{received}");
    assert!(
        received.contains("ObjectGroup: TextString(\"payments\")"),
        "{received}"
    );

    let report = Policy::from_yaml(POLICY)
        .unwrap()
        .check_async(&mut client)
        .await
        .unwrap();
    assert_eq!(report.version, Version::V2_1);
    assert_eq!(report.recipes[0].recipe, "payments-dek");
    let asked = server.state.lock().unwrap().received.last().cloned();
    assert_eq!(asked.unwrap().batch_items[0].operation, Operation::Query);

    let error = client
        .create_symmetric_key(CryptographicAlgorithm::Des, 64, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    assert_eq!(server.state.lock().unwrap().stored(), 1);
}

#[tokio::test]
async fn the_asynchronous_client_rotates_and_lists_the_same() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let recipes = POLICY.replace(
        "object_type: Symmetric Key\n",
        "object_type: Symmetric Key\n    rotate_every: 90 days\n",
    );
    let guard = Guard::new(Policy::from_yaml(&recipes).unwrap(), Mode::Enforce);
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .request_hook(guard.hook())
        .connect_async()
        .await
        .unwrap();
    // On another thread: the futures are Send.
    tokio::spawn(async move {
        let made = guard
            .create_key_async(&mut client, "payments-dek", "k")
            .await
            .unwrap();
        let old = made.unique_identifier.clone();
        client.activate(&old).send().await.unwrap();
        assert_eq!(guard.key_async(&mut client, "k").await.unwrap(), old);

        let options = RotateOptions::default();
        let rotated = guard
            .rotate_async(&mut client, "payments-dek", "k", options)
            .await
            .unwrap();
        assert_eq!(rotated.replaced, made);
        assert_eq!(rotated.problems, []);
        let new = rotated.created.unique_identifier;
        assert_eq!(guard.key_async(&mut client, "k").await.unwrap(), new);
        let again = guard
            .rotate_if_due_async(&mut client, "payments-dek", "k", options)
            .await
            .unwrap();
        assert_eq!(again, None);

        let inventory = guard
            .inventory_async(&mut client, InventoryOptions::default())
            .await
            .unwrap();
        assert!(inventory.complete);
        let found: Vec<_> = inventory.keys.iter().map(|key| &key.names[..]).collect();
        assert_eq!(found, [&[][..], &["k".to_string()]]);
    })
    .await
    .unwrap();
}

/// Never answers: counts the requests it is given and those abandoned.
#[derive(Default, Clone)]
struct Silent(Arc<[AtomicUsize; 2]>);

/// A request under way: dropped, it was abandoned.
struct UnderWay(Arc<[AtomicUsize; 2]>);

impl Drop for UnderWay {
    fn drop(&mut self) {
        self.0[1].fetch_add(1, Ordering::SeqCst);
    }
}

impl AsyncTransport for Silent {
    fn exchange_keeping_text<'a>(&'a mut self, _: &'a [u8]) -> Exchange<'a> {
        self.0[0].fetch_add(1, Ordering::SeqCst);
        let under_way = UnderWay(Arc::clone(&self.0));
        Box::pin(async move {
            let _under_way = under_way;
            std::future::pending().await
        })
    }
}

/// To cancel is to drop the future here.
#[tokio::test]
async fn common_agility_cancelled_check_ends_its_request() {
    let silent = Silent::default();
    let mut client = aio::Client::over(silent.clone(), Version::V2_1);
    let policy = Policy::from_yaml(POLICY).unwrap();
    let check = policy.check_async(&mut client);
    let ended = tokio::time::timeout(Duration::from_millis(50), check).await;
    assert!(ended.is_err(), "nobody answers: {ended:?}");
    let [asked, abandoned] = &*silent.0;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(abandoned.load(Ordering::SeqCst), 1);
}

/// Dropped as soon as the server had answered the *Re-key*, a rotation gives
/// nothing: the listener has the new key.
#[tokio::test]
async fn common_agility_cancelled_rotation_keeps_the_new_key() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let guard = Guard::new(Policy::from_yaml(POLICY).unwrap(), Mode::Enforce);
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect_async()
        .await
        .unwrap();
    let old = guard
        .create_key_async(&mut client, "payments-dek", "k")
        .await
        .unwrap()
        .unique_identifier;
    client.activate(&old).send().await.unwrap();

    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    guard.on_new_key(move |name, key| {
        tell.send((name.to_string(), key.clone())).unwrap();
        panic!("a listener that panics ends no task");
    });
    let options = RotateOptions::default();
    let (name, new) = tokio::select! {
        biased;
        told = told.recv() => told.unwrap(),
        ended = guard.rotate_async(&mut client, "payments-dek", "k", options) => {
            panic!("it was not dropped: {ended:?}")
        }
    };
    assert_eq!(name, "k");
    let id = new.unique_identifier;
    assert_ne!(id, old);
    client.get(&id).send().await.unwrap();

    // One that is not dropped tells it too, and gives the same.
    client.activate(&id).send().await.ok();
    let rotated = guard
        .rotate_async(&mut client, "payments-dek", "k", options)
        .await
        .unwrap();
    assert_eq!(told.recv().await.unwrap().1, rotated.created);
}

#[tokio::test]
async fn the_asynchronous_client_migrates_and_signs_twice_the_same() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    server.state.lock().unwrap().certifies = true;
    server.state.lock().unwrap().signs = true;
    let policy = |length: i32| {
        let pair = "object_type: Key Pair\n    attributes: {Cryptographic Algorithm:";
        let text = format!(
            "format: 1\nname: payments\nrecipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: {length}}}
  rsa:
    {pair} RSA, Cryptographic Length: 3072}}
  ed:
    {pair} Ed25519, Cryptographic Length: 256}}
"
        );
        Policy::from_yaml(&text).unwrap()
    };
    let guard = Guard::new(policy(128), Mode::Enforce);
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .request_hook(guard.hook())
        .connect_async()
        .await
        .unwrap();
    tokio::spawn(async move {
        for (recipe, name) in [("dek", "k"), ("rsa", "one"), ("ed", "two")] {
            let made = guard.create_key_async(&mut client, recipe, name).await;
            let made = made.unwrap();
            for id in std::iter::once(&made.unique_identifier).chain(&made.public_key) {
                client.activate(id).send().await.unwrap();
            }
        }
        let old = guard.key_async(&mut client, "k").await.unwrap();
        let data = client.encrypt(&old, b"data".to_vec()).send().await.unwrap();
        let data = Encrypted::try_from(data).unwrap();
        guard.set_policy(policy(256));
        let told = Arc::new(std::sync::Mutex::new(None));
        let place = Arc::clone(&told);
        guard.on_new_key(move |name, key| {
            *place.lock().unwrap() = Some((name.to_string(), key.clone()));
        });
        let migrated = guard.migrate_async(&mut client, "dek", "k").await;
        let migrated = migrated.unwrap().unwrap();
        let told = told.lock().unwrap().take();
        assert_eq!(told, Some(("k".to_string(), migrated.created.clone())));
        assert_eq!(migrated.problems, []);
        // What this server encrypts has no tag.
        let options = OldKey::new(data.unique_identifier.clone());
        let options = ReencryptOptions::default().old_key(options);
        let new = guard
            .reencrypt_async(&mut client, "dek", "k", &data, &options)
            .await
            .unwrap()
            .unwrap();
        let key = &migrated.created.unique_identifier;
        assert_eq!(new.unique_identifier, *key);
        let read = client.decrypt(key, new.data).send().await.unwrap();
        assert_eq!(read.data.unwrap().as_slice(), b"data");

        let keys = [SignWith::new("rsa", "one"), SignWith::new("ed", "two")];
        let signed: [KeySignature; 2] = guard
            .sign_dual_async(&mut client, &keys, b"data")
            .await
            .unwrap();
        let checks = guard
            .verify_dual_async(&mut client, b"data", &signed, VerifyOptions::default())
            .await
            .unwrap();
        assert_eq!(checks, [SignatureCheck::Valid, SignatureCheck::Valid]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_asynchronous_client_renews_a_certificate_the_same() {
    use kmipkit_agility::{
        RenewOptions, certificates_async, inventory_async, renew_certificate_async,
    };

    let certificates = Certificates::new();
    let server = servers::serve_certificates(&certificates);
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect_async()
        .await
        .unwrap();
    // On another thread: the futures are Send.
    tokio::spawn(async move {
        let within = std::time::Duration::from_secs(30 * 86_400);
        let options = InventoryOptions::default();
        let found = certificates_async(&mut client, within, options).await;
        let found = found.unwrap();
        // The keys, without policies either, and both in one CBOM.
        let keys = inventory_async(&mut client, options).await.unwrap();
        assert!(keys.keys.iter().any(|key| key.names == ["web-key"]));
        assert!(keys.cbom_with(&found).contains("CN=web.example.com"));
        let found = found.certificates;
        let mut web = found.iter().filter(|one| one.expiring == Some(true));
        let old = web.next().unwrap().unique_identifier.clone();
        assert_eq!(web.next(), None);
        let options = RenewOptions::default();
        let renewed = renew_certificate_async(&mut client, old, &options).await;
        let renewed = renewed.unwrap();
        assert_eq!(renewed.problems, []);
        assert_eq!(renewed.created.names, ["web"]);
    })
    .await
    .unwrap();
}

/// The fields of each `data` line of the case `name`.
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    let list = include_str!("../../../tests/common/cases.txt");
    // By lines: the file has other ends of line on Windows.
    let rows: Vec<Vec<&str>> = list
        .lines()
        .skip_while(|line| *line != format!("case {name}"))
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.strip_prefix("data "))
        .map(|row| row.split(' ').collect())
        .collect();
    assert!(!rows.is_empty());
    rows
}

/// The new key of a lost Re-key is known to nobody: whatever the program says of
/// its operations, a request that is not a read goes once.
#[tokio::test(flavor = "multi_thread")]
async fn common_agility_new_key_is_asked_for_once() {
    let certificates = Certificates::new();
    let guard = Guard::new(Policy::from_yaml(POLICY).unwrap(), Mode::Enforce);
    for row in rows("agility_new_key_is_asked_for_once") {
        let (script, operation) = (row[0], row[1]);
        let operation = Operation::from_wire_name(operation).unwrap();
        let line = fake::line::Line::script(script);
        let also = [Operation::ReKey, Operation::Decrypt, Operation::Encrypt];
        let mut client = Client::builder("localhost")
            .port(servers::serve_line(&certificates, &line))
            .tls(certificates.config())
            .version(Version::V2_1)
            .retry(Retry::times(2).also(also))
            .connect_async()
            .await
            .unwrap();
        let made = guard
            .create_key_async(&mut client, "payments-dek", "k")
            .await;
        let old = made.unwrap().unique_identifier;
        client.activate(&old).send().await.unwrap();
        let options = RotateOptions::default();
        let rotated = guard
            .rotate_async(&mut client, "payments-dek", "k", options)
            .await;
        assert_eq!(
            rotated.is_err(),
            operation == Operation::ReKey,
            "{rotated:?}"
        );
        if rotated.is_ok() {
            let ctr = CryptographicParameters {
                block_cipher_mode: Some(BlockCipherMode::Ctr.into()),
                random_iv: Some(true),
                ..Default::default()
            };
            let its = OldKey::new(old.clone()).parameters(ctr.clone());
            let kept = Encrypted::new(old, "a text").iv([7; 16]);
            let kept = kept.parameters(ctr.clone());
            let options = ReencryptOptions::default().parameters(ctr).old_key(its);
            let again = guard.reencrypt_async(&mut client, "payments-dek", "k", &kept, &options);
            let why = again.await.unwrap_err();
            let lost = matches!(&why, KeyError::Client(why) if !why.nothing_was_sent());
            assert!(lost, "{why}");
        }
        assert_eq!(line.sent(operation), 1, "{row:?}");
    }
}

/// What is left when it stops half way, and one *Create* whatever is said of what
/// is sent again.
#[tokio::test(flavor = "multi_thread")]
async fn common_agility_key_or_create_after_a_lost_answer() {
    let certificates = Certificates::new();
    let guard = Guard::new(Policy::from_yaml(POLICY).unwrap(), Mode::Enforce);
    for row in rows("agility_key_or_create_after_a_lost_answer") {
        let line = fake::line::Line::script(row[0]);
        let mut client = Client::builder("localhost")
            .port(servers::serve_line(&certificates, &line))
            .tls(certificates.config())
            .version(Version::V2_1)
            .retry(Retry::times(2).also([Operation::Create]))
            .connect_async()
            .await
            .unwrap();
        let ended = guard
            .key_or_create_async(&mut client, "payments-dek", "k")
            .await;
        match (&row[1..], ended) {
            (["found"], Ok(given)) => {
                assert!(!given.created);
                let [left] = &given.left[..] else {
                    panic!("{given:?}")
                };
                assert_eq!((&left.object, left.name.as_deref()), (&None, Some("k")));
                assert!(!left.sure);
            }
            (["refused"], Err(KeyError::Client(why))) => {
                assert_eq!(why.kind(), ErrorKind::Server, "{why}");
            }
            (["interrupted", during, sure, again], Err(KeyError::Interrupted(why))) => {
                assert_eq!(why.during.value().to_string(), *during);
                assert_eq!(why.may_repeat, *again == "yes");
                let [left] = &why.left[..] else {
                    panic!("{why:?}")
                };
                assert_eq!(
                    (left.sure, left.object.is_some()),
                    (*sure == "yes", left.sure)
                );
                assert_eq!(left.name.as_deref(), Some("k"));
                assert_eq!(left.object_type, ObjectType::SymmetricKey);
                assert!(why.error.is_connection_failure(), "{why:?}");
            }
            (_, ended) => panic!("{row:?}: {ended:?}"),
        }
        assert_eq!(line.sent(Operation::Create), 1, "{row:?}");
    }
}
