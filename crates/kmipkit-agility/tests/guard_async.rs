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
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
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
            let ctr = CryptographicParameters::default().with(|made| {
                made.block_cipher_mode = Some(BlockCipherMode::Ctr.into());
                made.random_iv = Some(true);
            });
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

/// Two recipes as they were (`before`) and as they are now: an AES key and a pair.
fn of_two(before: bool) -> Policy {
    let (length, curve) = if before {
        (128, "ECDSA")
    } else {
        (256, "Ed25519")
    };
    let text = format!(
        "format: 1
name: two
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: {length}}}
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: {curve}, Cryptographic Length: 256}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
"
    );
    Policy::from_yaml(&text).unwrap()
}

/// A key of `recipe` named `k`, on a line that closes the connection when it is told, and how
/// a client of each kind rotates it, or migrates it.
struct Closing {
    line: fake::line::Line,
    guard: Guard,
    builder: kmipkit::client::ClientBuilder,
    recipe: &'static str,
    key: kmipkit_agility::Created,
}

impl Closing {
    fn new(certificates: &Certificates, recipe: &'static str) -> Closing {
        Closing::of(certificates, recipe, Version::V2_1)
    }

    /// In KMIP 3.0 the links are names, which are looked for.
    fn of(certificates: &Certificates, recipe: &'static str, version: Version) -> Closing {
        let newer = version == Version::V3_0;
        let script = if newer {
            "rotates-3.0,PreActive"
        } else {
            "rotates,PreActive"
        };
        let line = fake::line::Line::script(script);
        line.server.0.lock().unwrap().links_by_name = newer;
        let guard = Guard::new(of_two(true), Mode::Enforce);
        let (closed, judge) = (line.once_closed(), guard.hook());
        let builder = Client::builder("localhost")
            .port(servers::serve_line(certificates, &line))
            .tls(certificates.config())
            .version(version)
            .request_hook(move |message| {
                closed(message);
                judge(message)
            });
        let mut client = builder.clone().connect().unwrap();
        let key = guard.create_key(&mut client, recipe, "k").unwrap();
        for id in std::iter::once(&key.unique_identifier).chain(&key.public_key) {
            client.activate(id).send().unwrap();
        }
        Closing {
            line,
            guard,
            builder,
            recipe,
            key,
        }
    }

    async fn run(
        &self,
        migrates: bool,
        later: bool,
    ) -> Result<Option<kmipkit_agility::Rotated>, KeyError> {
        let (guard, recipe) = (&self.guard, self.recipe);
        let options = kmipkit_agility::RotateOptions::default();
        if migrates {
            guard.set_policy(of_two(false));
        }
        if later {
            let mut client = self.builder.clone().connect_async().await.unwrap();
            return match migrates {
                true => guard.migrate_async(&mut client, recipe, "k").await,
                false => (guard.rotate_async(&mut client, recipe, "k", options).await).map(Some),
            };
        }
        let mut client = self.builder.clone().connect().unwrap();
        match migrates {
            true => guard.migrate(&mut client, recipe, "k"),
            false => guard.rotate(&mut client, recipe, "k", options).map(Some),
        }
    }
}

/// What changes a key goes on the connection where something was asked before: the connection
/// is closed after each request in turn, and the next one never is a change.
#[tokio::test]
async fn a_key_is_changed_only_where_it_was_looked_at() {
    use Operation::*;
    let certificates = Certificates::new();
    let (older, newer) = (Version::V2_1, Version::V3_0);
    for (recipe, migrates, later, version) in [
        ("dek", false, false, older),
        ("dek", false, true, older),
        ("signing", false, false, newer),
        ("signing", false, true, older),
        ("signing", false, true, newer),
        ("dek", true, false, older),
        ("signing", true, true, older),
    ] {
        for number in 0.. {
            let on = Closing::of(&certificates, recipe, version);
            let before = on.line.sent.lock().unwrap().len();
            on.line.fail(number, fake::line::How::Closes);
            let ended = on.run(migrates, later).await;
            let sent = on.line.sent.lock().unwrap().clone();
            let what = format!("{recipe} {migrates} {later} {number}: {ended:?}");
            let Some(next) = sent.get(before + number + 1) else {
                assert!(number > 3, "{what}");
                break;
            };
            let next = next.batch_items[0].clone();
            let (next, asked) = (next.operation.known().unwrap(), next.payload);
            let changes = [
                ReKey,
                ReKeyKeyPair,
                Activate,
                AddAttribute,
                ModifyAttribute,
                DeleteAttribute,
            ];
            assert!(!changes.contains(&next), "{next:?}, {what}");
            // What did not leave is sent once the key was read again.
            if let Ok(Some(rotated)) = &ended {
                use kmipkit_agility::RotationProblemKind::{NotActive, NotLinked};
                let is_left = |it: &kmipkit_agility::RotationProblem| {
                    [NotActive, NotLinked].contains(&it.kind)
                };
                assert!(!rotated.problems.iter().any(is_left), "{what}");
            }
            // Before there is a new key it is looked at again from the beginning, and it goes
            // well.
            let looked = |message: &kmipkit::protocol::message::RequestMessage| {
                let operation = message.batch_items[0].operation.known().unwrap();
                matches!(operation, Locate | GetAttributes)
            };
            if sent[before..=before + number].iter().all(looked) && !migrates {
                assert_eq!(asked, sent[before].batch_items[0].payload, "{what}");
                assert!(ended.unwrap().unwrap().problems.is_empty(), "{what}");
            }
        }
    }
}

/// Both keys of a pair are looked at where they are replaced: what became of the first
/// meanwhile counts.
#[tokio::test]
async fn both_keys_of_a_pair_are_looked_at_where_they_are_replaced() {
    let certificates = Certificates::new();
    for later in [false, true] {
        let on = Closing::new(&certificates, "signing");
        // After the private key was read.
        on.line.fail(1, fake::line::How::Closes);
        let id = on.key.unique_identifier.to_string();
        on.line.between(2, move |server| {
            server.0.lock().unwrap().change(&id, |_, state| {
                *state = kmipkit::spec::State::Deactivated;
                true
            });
        });
        let ended = on.run(false, later).await;
        assert!(matches!(ended, Err(KeyError::NotFound(_))), "{ended:?}");
        assert_eq!(on.line.sent(Operation::ReKeyKeyPair), 0);
    }
}

/// Always closed: nothing is replaced where nobody looked.
#[tokio::test]
async fn a_connection_that_is_always_lost_replaces_nothing() {
    let certificates = Certificates::new();
    for recipe in ["dek", "signing"] {
        let on = Closing::new(&certificates, recipe);
        (0..20).for_each(|number| on.line.fail(number, fake::line::How::Closes));
        let Err(KeyError::Client(why)) = on.run(false, true).await else {
            panic!("it was rotated")
        };
        assert!(why.is_connection_failure(), "{why:?}");
        assert_eq!(on.line.sent(Operation::ReKey), 0);
        assert_eq!(on.line.sent(Operation::ReKeyKeyPair), 0);
    }
}

/// The key that was just made, and a new certificate, are activated though the connection is
/// closed before: they are read again on the next one.
#[tokio::test]
async fn what_was_just_made_is_activated_on_the_next_connection() {
    let certificates = Certificates::new();
    for renews in [false, true] {
        for number in 0.. {
            let line = fake::line::Line::script("rotates");
            let guard = Guard::new(of_two(true), Mode::Enforce);
            let mut server = line.server.0.lock().unwrap();
            server.leaves_pre_active = true;
            if renews {
                (server.issues, server.computes) = (true, false);
                server.rekeyed_state = Some(kmipkit::spec::State::PreActive);
                server.stock_certificates(Version::V2_1);
            }
            drop(server);
            let builder = Client::builder("localhost")
                .port(servers::serve_line(&certificates, &line))
                .tls(certificates.config())
                .version(Version::V2_1)
                .request_hook(line.once_closed());
            let mut client = builder.connect().unwrap();
            let old = renews.then(|| {
                let all = InventoryOptions::default();
                let all = kmipkit_agility::certificates(&mut client, Duration::ZERO, all);
                let all = all.unwrap().certificates;
                let web = |one: &&kmipkit_agility::InventoryCertificate| {
                    one.names.iter().any(|name| name == "web")
                };
                all.iter().find(web).unwrap().unique_identifier.clone()
            });
            let before = line.sent.lock().unwrap().len();
            line.fail(number, fake::line::How::Closes);
            let what = match old {
                Some(old) => {
                    let options = kmipkit_agility::RenewOptions::default();
                    let ended =
                        kmipkit_agility::renew_certificate(&mut client, &old, &options).unwrap();
                    let what = format!("{number}: {ended:?}");
                    let kinds = ended.problems.iter().map(|it| it.kind);
                    let not_active = kmipkit_agility::RotationProblemKind::NotActive;
                    assert!(!kinds.into_iter().any(|kind| kind == not_active), "{what}");
                    what
                }
                None => {
                    let ended = guard.key_or_create(&mut client, "dek", "k");
                    let what = format!("{number}: {ended:?}");
                    assert!(ended.is_ok_and(|ended| ended.created), "{what}");
                    what
                }
            };
            assert_eq!(line.sent(Operation::Activate), 1, "{what}");
            if line.sent.lock().unwrap().len() <= before + number {
                break;
            }
        }
    }
}

/// One that has the identifier in another server is another key: it is not activated there.
#[tokio::test]
async fn another_key_with_the_identifier_is_not_activated() {
    let certificates = Certificates::new();
    for rotates in [false, true] {
        let on = Closing::new(&certificates, "dek");
        on.line.server.0.lock().unwrap().leaves_pre_active = true;
        let before = on.line.sent.lock().unwrap().len();
        let activated = on.line.sent(Operation::Activate);
        // The read of the new key: after the two of the look, or the five, and what makes it.
        let number = if rotates { 3 } else { 6 };
        on.line.fail(number, fake::line::How::Closes);
        on.line.between(number + 1, |server| {
            server.0.lock().unwrap().change("fake-2", |attributes, _| {
                attributes.retain(|its| !matches!(its, Attribute::InitialDate(_)));
                attributes.push(Attribute::InitialDate(1));
                true
            });
        });
        let what = if rotates {
            let rotated = on.run(false, false).await.unwrap().unwrap();
            assert_eq!(rotated.state, Some(kmipkit::spec::State::PreActive));
            format!("{rotated:?}")
        } else {
            let mut client = on.builder.clone().connect().unwrap();
            let why = on.guard.key_or_create(&mut client, "dek", "another");
            format!("{:?}", why.unwrap_err())
        };
        let sent = on.line.sent.lock().unwrap()[before..].to_vec();
        assert!(
            what.contains("is not the key that was made"),
            "{what}, {sent:#?}"
        );
        assert_eq!(on.line.sent(Operation::Activate), activated, "{what}");
    }
}

/// A migration reads the new key and the old one on one connection, or both again.
#[tokio::test]
async fn both_keys_of_a_migration_are_read_on_one_connection() {
    let certificates = Certificates::new();
    let sent = |on: &Closing| on.line.sent.lock().unwrap().clone();
    let payload = |message: &kmipkit::protocol::message::RequestMessage| {
        message.batch_items[0].payload.clone()
    };
    let first = Closing::new(&certificates, "dek");
    let before = sent(&first).len();
    first.run(true, false).await.unwrap().unwrap();
    let all = sent(&first);
    let names = |message: &_, id: &str| format!("{:?}", payload(message)).contains(id);
    let at = (before..all.len() - 1)
        .find(|at| {
            let read = |at: usize| all[at].batch_items[0].operation == Operation::GetAttributes;
            read(*at) && read(at + 1) && names(&all[*at], "fake-2") && names(&all[at + 1], "fake-1")
        })
        .unwrap();
    let on = Closing::new(&certificates, "dek");
    on.line.fail(at - before, fake::line::How::Closes);
    on.run(true, false).await.unwrap().unwrap();
    let again = sent(&on);
    assert_eq!(payload(&again[at]), payload(&all[at]));
    assert_eq!(payload(&again[at + 1]), payload(&all[at]));
}
