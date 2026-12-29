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
use kmipkit::spec::{CryptographicAlgorithm, Operation};
use kmipkit::{Client, ErrorKind, Version};
use kmipkit_agility::{
    Encrypted, Guard, InventoryOptions, KeySignature, Mode, OldKey, Policy, ReencryptOptions,
    RotateOptions, SignWith, SignatureCheck, VerifyOptions,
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
        .create_symmetric_key(CryptographicAlgorithm::Des, 64)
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
