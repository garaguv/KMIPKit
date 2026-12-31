//! The reconcilers against a fake API server and the fake KMIP server
//! (`lab/mod.rs`): each is called with an object as a watch gives it, and
//! what is looked at is what both servers have after.
#![allow(missing_docs)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
mod lab;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::Secret;
use kmipkit::Version;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Name, RevocationReason};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicUsageMask, Operation, RevocationReasonCode, State, Tag};
use kmipkit_kubernetes::api::{KmipConnection, KmipObject, KmipSyncedSecret};
use kmipkit_kubernetes::bounds::Bounds;
use kmipkit_kubernetes::kms::{self, Credentials};
use kmipkit_kubernetes::operator::{
    FINALIZER, Operator, reconcile_connection, reconcile_object, reconcile_synced, serve, with_kms,
};
use kube::runtime::controller::Action;
use lab::Lab;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const MANIFEST: &str = include_str!("../manifests/operator.yaml");
const HOUR: Duration = Duration::from_secs(3600);

impl Lab {
    fn operator(&self) -> Arc<Operator> {
        Arc::new(Operator {
            client: self.client(MANIFEST),
            bounds: Bounds::default(),
        })
    }

    async fn object(&self, name: &str) -> Action {
        let one: KmipObject = self.get("kmipobjects", "team", name).unwrap();
        reconcile_object(Arc::new(one), self.operator())
            .await
            .unwrap()
    }

    async fn synced(&self, name: &str) -> Action {
        let one: KmipSyncedSecret = self.get("kmipsyncedsecrets", "team", name).unwrap();
        reconcile_synced(Arc::new(one), self.operator())
            .await
            .unwrap()
    }

    /// Declares the AES key `payments`.
    fn declare(&self, more: Value) {
        self.apply("kmipobjects", "team", "payments", json!({"spec": {
            "connection": "kms", "name": "payments",
            "symmetricKey": {"algorithm": "AES", "length": 256, "usage": ["Encrypt", "Decrypt"]},
        }}));
        self.apply("kmipobjects", "team", "payments", json!({"spec": more}));
    }

    fn status(&self, kind: &str, name: &str) -> Value {
        self.get::<Value>(kind, "team", name).unwrap()["status"].clone()
    }

    fn id(&self, name: &str) -> String {
        self.status("kmipobjects", name)["uniqueIdentifier"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// The identifiers of what the KMS has.
    fn live(&self) -> Vec<String> {
        let all = self.kms.state.lock().unwrap().live();
        all.iter()
            .map(|one| one.split(':').next().unwrap().to_string())
            .collect()
    }

    /// The bytes of the key `password` of the Secret `db`.
    fn db(&self) -> Option<Vec<u8>> {
        let secret: Secret = self.get("secrets", "team", "db")?;
        Some(secret.data?.remove("password")?.0)
    }

    /// From here on the KMS names its objects by a *Reference*, over KMIP 3.0.
    fn refers(&self) {
        let mut state = self.kms.state.lock().unwrap();
        (state.versions, state.refers) = (vec![Version::V3_0], true);
    }

    /// Asks for the deletion of `payments`.
    fn delete(&self) {
        let now = json!({"metadata": {"deletionTimestamp": "2026-01-01T00:00:00Z"}});
        self.apply("kmipobjects", "team", "payments", now);
    }
}

#[tokio::test]
async fn a_connection() {
    let lab = Lab::new();
    let try_it = async || {
        let one = Arc::new(lab.get("kmipconnections", "team", "kms").unwrap());
        reconcile_connection(one, lab.operator()).await.unwrap()
    };
    assert_eq!(try_it().await, Action::requeue(HOUR));
    assert_eq!(lab.ready("kmipconnections", "kms").1, "Connected");
    assert_eq!(lab.status("kmipconnections", "kms")["kmipVersion"], "2.1");
    // Nothing changed: nothing is written, or its own writes would wake it.
    try_it().await;
    let written = || {
        lab.cluster
            .lock()
            .unwrap()
            .asked
            .iter()
            .filter(|of| of.starts_with("PATCH"))
            .count()
    };
    assert_eq!(written(), 1);

    for (spec, reason) in [
        (json!({"kmipVersion": "1.4"}), "InvalidSpec"),
        (
            json!({"kmipVersion": null, "profile": "Nobody 1.0.0"}),
            "InvalidSpec",
        ),
        (
            json!({"profile": null, "vendors": ["Nobody"]}),
            "InvalidSpec",
        ),
        (
            json!({"vendors": ["Cosmian KMS 5.30.0"], "serverName": "other"}),
            "KmipTls",
        ),
        (
            json!({"serverName": null, "secretName": "other"}),
            "SecretNotFound",
        ),
    ] {
        lab.apply("kmipconnections", "team", "kms", json!({"spec": spec}));
        assert_eq!(try_it().await, Action::requeue(Duration::from_secs(5)));
        let (ready, said, message) = lab.ready("kmipconnections", "kms");
        assert_eq!((ready, said.as_str()), (false, reason), "{message}");
    }
    assert!(lab.status("kmipconnections", "kms")["kmipVersion"].is_null());

    // A Secret without the key, and an operator that may not read it.
    lab.apply("secrets", "team", "other", json!({"data": {}}));
    try_it().await;
    assert_eq!(lab.ready("kmipconnections", "kms").1, "InvalidSecret");
    // With a password of nobody.
    let nobody = json!({"data": {"tls.crt": "QQ==", "tls.key": "QQ==", "password": "QQ=="}});
    lab.apply("secrets", "team", "other", nobody);
    try_it().await;
    let (_, reason, message) = lab.ready("kmipconnections", "kms");
    assert_eq!(reason, "InvalidSecret");
    assert!(message.contains("username"), "{message}");
    lab.cluster.lock().unwrap().forbidden = Some("/secrets/".into());
    try_it().await;
    let (_, reason, message) = lab.ready("kmipconnections", "kms");
    assert_eq!(reason, "Forbidden");
    assert!(message.contains("kmipkit-secrets"), "{message}");
}

#[tokio::test]
async fn ready_is_that_the_server_takes_the_client() {
    let lab = Lab::new();
    let tried = async |password: &str, version: Value| {
        let mut values = lab.identity();
        values.push(("username", b"operator".to_vec()));
        values.push(("password", password.into()));
        lab.secret("team", "kms-client", &values);
        let spec = json!({"spec": {"kmipVersion": version}});
        lab.apply("kmipconnections", "team", "kms", spec);
        let one = Arc::new(lab.get("kmipconnections", "team", "kms").unwrap());
        reconcile_connection(one, lab.operator()).await.unwrap();
        lab.ready("kmipconnections", "kms")
    };
    lab.kms.state.lock().unwrap().password = Some(("operator".into(), "hunter2".into()));
    // With the version said nothing is asked to connect, and without it only
    // what the server answers to anybody.
    for version in [json!("2.1"), Value::Null] {
        let (ready, reason, _) = tried("hunter2", version.clone()).await;
        assert_eq!((ready, reason.as_str()), (true, "Connected"), "{version}");
        let (ready, reason, message) = tried("not-this-one", version.clone()).await;
        assert_eq!((ready, reason.as_str()), (false, "AuthenticationFailed"));
        assert!(!message.contains("not-this-one"), "{message}");
        assert!(lab.status("kmipconnections", "kms")["kmipVersion"].is_null());
        // The server knows the client, and does not let it ask.
        lab.kms.state.lock().unwrap().refuses = vec![Operation::Query];
        let (ready, reason, message) = tried("hunter2", version.clone()).await;
        assert_eq!((ready, reason.as_str()), (true, "Connected"), "{message}");
        assert!(message.contains("Permission Denied"), "{message}");
        let (ready, reason, _) = tried("not-this-one", version).await;
        assert_eq!((ready, reason.as_str()), (false, "AuthenticationFailed"));
        lab.kms.state.lock().unwrap().refuses.clear();
    }
}

#[tokio::test]
async fn the_rest_of_a_connection_reaches_the_server() {
    let lab = Lab::new();
    let look = async || {
        let one = Arc::new(lab.get("kmipconnections", "team", "kms").unwrap());
        reconcile_connection(one, lab.operator()).await.unwrap();
        lab.ready("kmipconnections", "kms")
    };
    assert!(look().await.0);
    // Two requests, with what the Secret has.
    let twice = |spec: Value, values: Vec<(&str, Vec<u8>)>| {
        lab.apply("kmipconnections", "team", "kms", json!({"spec": spec}));
        let one: KmipConnection = lab.get("kmipconnections", "team", "kms").unwrap();
        let values = values.into_iter();
        let values = values.map(|(key, value)| (key.to_string(), value));
        let who = kms::Credentials::new(values.collect()).unwrap();
        let here = Arc::new(());
        let (bounds, waits) = (Bounds::default(), Arc::downgrade(&here));
        kms::with(&one.spec, who, &bounds, waits, |client| {
            client.locate().send()?;
            client.locate().send()?;
            Ok(())
        })
    };
    // In one connection, or in one each.
    let made = |spec: Value| {
        let connections = || {
            lab.kms
                .connections
                .load(std::sync::atomic::Ordering::SeqCst)
        };
        let before = connections();
        twice(spec, lab.identity()).unwrap();
        connections() - before
    };
    let one = made(json!({"kmipVersion": "2.1"}));
    let each = made(json!({"connection": "per-request"}));
    assert!(one == 1 && each > 1, "{one} {each}");
    let spec = json!({"spec": {"httpsPath": "/kms"}});
    lab.apply("kmipconnections", "team", "kms", spec);
    let (_, reason, message) = look().await;
    assert_eq!(reason, "InvalidSpec");
    assert!(message.contains("httpsPath"), "{message}");

    // What a server receives over HTTPS: the path, and the credential.
    let tls = lab.certificates.acceptor(openssl::ssl::SslVersion::TLS1_3);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (send, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let stream = tls.build().accept(listener.accept().unwrap().0).unwrap();
        let request = servers::read_request(&mut std::io::BufReader::new(stream));
        send.send(request.unwrap()).unwrap();
    });
    let device = [
        ("device-serial-number", "serial-1"),
        ("device-password", "hunter2"),
        ("device-identifier", "device-1"),
        ("network-identifier", "network-1"),
        ("machine-identifier", "machine-1"),
        ("media-identifier", "media-1"),
    ];
    let mut values = lab.identity();
    values.extend(device.map(|(key, value)| (key, value.into())));
    let spec = json!({"port": port, "connection": "persistent", "transport": "json-https", "kmipVersion": "2.1"});
    let failure = twice(spec, values).unwrap_err();
    assert!(!failure.message.contains("hunter2"), "{failure}");
    let received = received.recv_timeout(Duration::from_secs(10));
    let received = received.unwrap_or_else(|_| panic!("{failure}"));
    assert!(received.line.contains(" /kms "), "{}", received.line);
    let body = String::from_utf8(received.body).unwrap();
    for (key, value) in device {
        assert!(body.contains(value), "{key}: {body}");
    }
    // Of nobody.
    let nobody = std::collections::BTreeMap::from([("device-password".into(), vec![b'x'])]);
    let refused = kms::Credentials::new(nobody).err().unwrap();
    assert!(
        refused.message.contains("device-serial-number"),
        "{refused}"
    );
}

/// Each setting of TLS as what the connection is: the fake server has a key of
/// a curve and TLS 1.3 alone.
#[tokio::test]
async fn the_settings_of_tls_reach_the_connection() {
    let lab = Lab::new();
    let of = &lab.certificates;
    let list = |revoked: &[_]| of.authority.revocation_list(revoked, 7);
    let text = |list: Vec<u8>| String::from_utf8(list).unwrap();
    let revoked = list(&[&of.server]);
    let tried = async |spec: Value, reason: &str, says: &str| {
        lab.apply("kmipconnections", "team", "kms", json!({"spec": spec}));
        let one = Arc::new(lab.get("kmipconnections", "team", "kms").unwrap());
        reconcile_connection(one, lab.operator()).await.unwrap();
        let (_, said, message) = lab.ready("kmipconnections", "kms");
        assert_eq!(said, reason, "{spec}: {message}");
        assert!(message.contains(says), "{spec}: {message}");
    };
    // Its name is in the Common Name alone.
    let named = servers::serve(&of.with_only_a_common_name(), 0);
    let spec = json!({"port": named.port, "serverName": "kms.example.com"});
    tried(spec, "KmipTls", "Subject Alternative Name").await;
    tried(json!({"allowCommonName": true}), "Connected", "").await;
    let gone = json!({"requireSubjectAltName": true});
    tried(gone, "InvalidSpec", "allowCommonName: true").await;
    tried(json!({"requireSubjectAltName": null}), "Connected", "").await;
    let back = json!({"port": lab.kms.port, "serverName": null, "allowCommonName": null});
    tried(back, "Connected", "").await;
    let good = json!({"minimumTlsVersion": "1.3", "cipherSuites": "TLS_AES_128_GCM_SHA256", "groups": "secp384r1",
        "signatureAlgorithms": "ecdsa_secp256r1_sha256", "disableTlsSessionReuse": true, "crl": text(list(&[]))});
    tried(good, "Connected", "").await;
    tried(json!({"crl": text(revoked.clone())}), "KmipTls", "revoked").await;
    // That of the Secret, if the connection has none.
    let mut values = lab.identity();
    values.push(("ca.crl", revoked));
    lab.secret("team", "kms-client", &values);
    tried(json!({"crl": null}), "KmipTls", "revoked").await;
    let none = json!({"data": {"ca.crl": null}});
    lab.apply("secrets", "team", "kms-client", none);
    tried(json!({}), "Connected", "").await;
    let other = json!({"signatureAlgorithms": "rsa_pss_rsae_sha256"});
    tried(other, "KmipTls", "").await;
    let old =
        json!({"signatureAlgorithms": null, "minimumTlsVersion": null, "maximumTlsVersion": "1.2"});
    tried(old, "KmipTls", "").await;
    // One that OpenSSL does not have is said by what it is.
    for (setting, says) in [
        ("cipherList", "cipher list"),
        ("cipherSuites", "cipher suite"),
        ("groups", "exchange group \"NO-SUCH-NAME\""),
        ("signatureAlgorithms", "signature algorithm"),
    ] {
        tried(
            json!({(setting): "NO-SUCH-NAME"}),
            "KmipConfiguration",
            says,
        )
        .await;
        tried(
            json!({(setting): null, "maximumTlsVersion": null}),
            "Connected",
            "",
        )
        .await;
    }
    tried(
        json!({"minimumTlsVersion": "1.1"}),
        "InvalidSpec",
        "minimumTlsVersion",
    )
    .await;
    tried(
        json!({"minimumTlsVersion": null, "crl": "no list"}),
        "KmipConfiguration",
        "revocation list",
    )
    .await;
}

#[tokio::test]
async fn a_key_is_made_once_and_kept() {
    let lab = Lab::new();
    lab.declare(json!({}));
    assert_eq!(lab.object("payments").await, Action::requeue(HOUR));
    assert_eq!(lab.ready("kmipobjects", "payments").1, "Created");
    let id = lab.id("payments");
    assert_eq!(lab.status("kmipobjects", "payments")["state"], "Active");
    lab.object("payments").await;
    assert_eq!(lab.live(), std::slice::from_ref(&id));

    // Deleting the resource leaves the key: that is the default, and nothing
    // holds the resource.
    let one: KmipObject = lab.get("kmipobjects", "team", "payments").unwrap();
    assert_eq!(
        one.metadata.finalizers.unwrap_or_default(),
        Vec::<String>::new()
    );
    lab.delete();
    lab.object("payments").await;
    assert_eq!(lab.live(), std::slice::from_ref(&id));

    // Declared again, it is found.
    lab.remove("kmipobjects", "team", "payments");
    lab.declare(json!({}));
    lab.object("payments").await;
    assert_eq!(lab.ready("kmipobjects", "payments").1, "Found");
    assert_eq!(lab.id("payments"), id);
}

/// A key of any algorithm has the usage declared, one for HMAC codes too.
#[tokio::test]
async fn a_key_for_hmac() {
    let lab = Lab::new();
    lab.declare(json!({"symmetricKey": {
        "algorithm": "HMAC-SHA256", "length": 256, "usage": ["MAC Generate", "MAC Verify"],
    }}));
    lab.object("payments").await;
    assert_eq!(lab.ready("kmipobjects", "payments").1, "Created");
}

#[tokio::test]
async fn a_key_is_not_activated_unless_told() {
    let lab = Lab::new();
    lab.declare(json!({"activate": false}));
    lab.object("payments").await;
    assert_eq!(lab.status("kmipobjects", "payments")["state"], "Pre-Active");
    lab.declare(json!({"activate": true}));
    lab.object("payments").await;
    assert_eq!(lab.status("kmipobjects", "payments")["state"], "Active");
}

#[tokio::test]
async fn drift_is_said_and_no_key_is_made_in_place_of_another() {
    let lab = Lab::new();
    lab.declare(json!({}));
    lab.object("payments").await;
    let id = lab.id("payments");
    let mut admin = lab.admin();

    // Rotated: the name leads to another key.
    let new = admin
        .re_key(id.as_str())
        .send()
        .unwrap()
        .unique_identifier
        .to_string();
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(
        ready && reason == "Rotated" && message.contains(&id),
        "{reason}: {message}"
    );
    assert_eq!(lab.id("payments"), new);

    // It may do more than was declared.
    let more = CryptographicUsageMask::ENCRYPT
        | CryptographicUsageMask::DECRYPT
        | CryptographicUsageMask::WRAP_KEY;
    admin
        .set_attribute(new.as_str(), Attribute::CryptographicUsageMask(more))
        .send()
        .unwrap();
    lab.object("payments").await;
    assert_eq!(
        lab.status("kmipobjects", "payments")["extraUsage"],
        json!(["Wrap Key"])
    );
    // And less.
    let less = CryptographicUsageMask::DECRYPT;
    admin
        .set_attribute(new.as_str(), Attribute::CryptographicUsageMask(less))
        .send()
        .unwrap();
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(
        !ready && reason == "Mismatch" && message.contains("Encrypt"),
        "{reason}: {message}"
    );
    let all = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    admin
        .set_attribute(new.as_str(), Attribute::CryptographicUsageMask(all))
        .send()
        .unwrap();
    lab.object("payments").await;
    assert_eq!(lab.ready("kmipobjects", "payments").1, "AsDeclared");

    // Revoked, and then destroyed: nothing is made again.
    let why = RevocationReason::new(RevocationReasonCode::KeyCompromise);
    admin.revoke(new.as_str(), why).send().unwrap();
    lab.object("payments").await;
    assert_eq!(lab.ready("kmipobjects", "payments").1, "Revoked");
    admin.destroy(new.as_str()).send().unwrap();
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(
        !ready && reason == "Missing" && message.contains(&new),
        "{reason}: {message}"
    );
    assert_eq!(lab.live(), [id]);
}

#[tokio::test]
async fn an_object_that_is_not_the_one_declared() {
    let lab = Lab::new();
    let mut admin = lab.admin();
    let usage = Attribute::CryptographicUsageMask(
        CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
    );
    let theirs = admin
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .name("payments")
        .attribute(usage)
        .send()
        .unwrap()
        .unique_identifier;
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(
        !ready && reason == "Mismatch" && message.contains("128"),
        "{reason}: {message}"
    );
    // It was never this resource's: deleting it, with Destroy, leaves the key.
    lab.delete();
    lab.object("payments").await;
    assert_eq!(lab.live(), [theirs.to_string()]);
    assert!(
        lab.get::<Value>("kmipobjects", "team", "payments")
            .is_none(),
        "nothing holds it"
    );
}

#[tokio::test]
async fn two_objects_of_one_name() {
    let lab = Lab::new();
    lab.kms.state.lock().unwrap().repeats_names = true;
    for _ in 0..2 {
        lab.admin()
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name("payments")
            .send()
            .unwrap();
    }
    lab.declare(json!({}));
    lab.object("payments").await;
    assert_eq!(lab.ready("kmipobjects", "payments").1, "Ambiguous");
    assert_eq!(lab.live().len(), 2);
}

/// What cannot be read is no difference, unless it is what says which object it
/// is or whether it may be used: no other is made then.
#[tokio::test]
async fn attributes_that_cannot_be_read() {
    let lab = Lab::new();
    lab.admin()
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("payments")
        .send()
        .unwrap();
    lab.declare(json!({}));
    for tag in [Tag::Name, Tag::State, Tag::ObjectType] {
        lab.kms.state.lock().unwrap().garbles = vec![tag];
        lab.object("payments").await;
        let (ready, reason, _) = lab.ready("kmipobjects", "payments");
        assert_eq!((ready, reason.as_str()), (false, "KmipInvalidResponse"));
        assert_eq!(lab.live().len(), 1);
    }
    // Without the profile, which already says to keep such attributes.
    let without = json!({"spec": {"profile": null}});
    lab.apply("kmipconnections", "team", "kms", without);
    lab.kms.state.lock().unwrap().garbles = vec![Tag::CryptographicLength];
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(ready, "{reason}: {message}");
}

/// A server that does not look at the name, and gives a few at a time: the
/// object is there, further on.
#[tokio::test]
async fn an_object_is_found_on_any_page() {
    let lab = Lab::new();
    for number in 0..7 {
        let name = format!("other-{number}");
        lab.admin()
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name(name)
            .send()
            .unwrap();
    }
    let password = lab.password("database", b"hunter2");
    lab.declare(json!({}));
    lab.object("payments").await;
    let id = lab.id("payments");
    {
        let mut state = lab.kms.state.lock().unwrap();
        state.locates_names = fake::NameSearch::Ignored;
        state.longest_page = 3;
    }
    for (says, twice) in [(true, false), (false, false), (false, true)] {
        {
            let mut state = lab.kms.state.lock().unwrap();
            (state.says_located_items, state.locates_twice) = (says, twice);
        }
        lab.object("payments").await;
        let (ready, reason, message) = lab.ready("kmipobjects", "payments");
        assert!(ready, "{reason}: {message}");
        assert_eq!(lab.id("payments"), id);
        let found = kms::fetch(&mut lab.admin(), Some("database"), None, &mut 7);
        assert_eq!(found.unwrap().id, password);
    }
    assert_eq!(lab.live().len(), 9);
}

#[tokio::test]
async fn destroy_only_when_told_and_only_once_done() {
    let lab = Lab::new();
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    let held = || {
        lab.get::<KmipObject>("kmipobjects", "team", "payments")
            .unwrap()
            .metadata
            .finalizers
    };
    assert_eq!(held(), Some(vec![FINALIZER.to_string()]));
    // Back to Retain, nothing holds it; and Destroy again.
    lab.declare(json!({"deletionPolicy": "Retain"}));
    lab.object("payments").await;
    assert_eq!(held().unwrap_or_default(), Vec::<String>::new());
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;

    // While the KMS cannot be asked, the resource stays and says why.
    lab.delete();
    let secret: Value = lab.get("secrets", "team", "kms-client").unwrap();
    lab.remove("secrets", "team", "kms-client");
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(
        !ready && reason == "SecretNotFound" && message.contains("Retain"),
        "{reason}: {message}"
    );
    assert_eq!(lab.live().len(), 1);

    lab.apply(
        "secrets",
        "team",
        "kms-client",
        json!({"data": secret["data"]}),
    );
    lab.object("payments").await;
    assert_eq!(lab.live(), Vec::<String>::new());
    assert!(
        lab.get::<Value>("kmipobjects", "team", "payments")
            .is_none()
    );
}

/// A server that lets nobody Deactivate over KMIP 3.0, as Utimaco ESKM 8.54.9:
/// the condition names the field to try, and with it the object goes.
#[tokio::test]
async fn a_destroy_refused_over_kmip_3_0() {
    let lab = Lab::new();
    {
        let mut kms = lab.kms.state.lock().unwrap();
        kms.versions = vec![Version::V3_0, Version::V2_1];
        kms.refuses = vec![Operation::Deactivate];
    }
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    lab.delete();
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(
        !ready && reason == "KmipServer" && message.contains("kmipVersion: \"2.1\""),
        "{reason}: {message}"
    );
    assert_eq!(lab.live().len(), 1);

    // Over 2.1 it is not the version.
    lab.apply(
        "kmipconnections",
        "team",
        "kms",
        json!({"spec": {"kmipVersion": "2.1"}}),
    );
    lab.kms.state.lock().unwrap().refuses = vec![Operation::Revoke];
    lab.object("payments").await;
    let (_, _, message) = lab.ready("kmipobjects", "payments");
    assert!(
        message.contains("Permission Denied") && !message.contains("kmipVersion"),
        "{message}"
    );

    lab.kms.state.lock().unwrap().refuses = vec![Operation::Deactivate];
    lab.object("payments").await;
    assert_eq!(lab.live(), Vec::<String>::new());
}

/// A namespace that is deleted takes the connection and its Secret first, and
/// nothing can put them back.
#[tokio::test]
async fn a_connection_that_is_gone_holds_only_what_there_is_to_destroy() {
    let lab = Lab::new();
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    lab.remove("kmipconnections", "team", "kms");
    lab.delete();
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(
        !ready && reason == "ConnectionNotFound" && message.contains("Retain"),
        "{reason}: {message}"
    );
    let gone = || {
        lab.get::<Value>("kmipobjects", "team", "payments")
            .is_none()
    };
    assert!(!gone());
    lab.declare(json!({"deletionPolicy": "Retain"}));
    lab.object("payments").await;
    assert!(gone());
    assert_eq!(lab.live().len(), 1);

    // One whose connection was never there has nothing to destroy.
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    assert_eq!(lab.ready("kmipobjects", "payments").1, "ConnectionNotFound");
    lab.delete();
    lab.object("payments").await;
    assert!(gone());
}

/// The status that a look writes is not a reason for another one.
#[tokio::test]
async fn the_status_it_writes_does_not_wake_it() {
    let lab = Lab::new();
    lab.kms.state.lock().unwrap().refuses = vec![Operation::Locate];
    lab.declare(json!({}));
    let running = tokio::spawn(serve(lab.client(MANIFEST), Bounds::default()));
    let looks = || {
        let state = lab.kms.state.lock().unwrap();
        let items = state.received.iter().flat_map(|sent| &sent.batch_items);
        items
            .filter(|item| item.operation == Operation::Locate)
            .count()
    };
    // At the start, and when the connection says that it works. The next is
    // five seconds after.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = looks();
    assert!((1..=2).contains(&before), "{before} looks in two seconds");
    assert_eq!(lab.ready("kmipobjects", "payments").1, "KmipServer");
    // An annotation is.
    let look = json!({"metadata": {"annotations": {"look": "now"}}});
    lab.apply("kmipobjects", "team", "payments", look);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(looks(), before + 1);
    running.abort();
}

#[tokio::test]
async fn a_pair() {
    let lab = Lab::new();
    lab.apply(
        "kmipobjects",
        "team",
        "signing",
        json!({"spec": {
            "connection": "kms", "name": "signing", "deletionPolicy": "Destroy",
            "keyPair": {"algorithm": "EC", "curve": "P-256", "publicKeyName": "signing-public",
                "privateKeyUsage": ["Sign"], "publicKeyUsage": ["Verify"]},
        }}),
    );
    lab.object("signing").await;
    let status = lab.status("kmipobjects", "signing");
    assert_eq!(lab.ready("kmipobjects", "signing").1, "Created", "{status}");
    let public = status["publicKeyUniqueIdentifier"].as_str().unwrap();
    let read = lab
        .admin()
        .get_attributes(public)
        .attribute(Tag::Name)
        .attribute(Tag::State)
        .send()
        .unwrap();
    assert!(
        read.attributes
            .contains(&Attribute::Name(Name::new("signing-public")))
    );
    assert!(
        read.attributes
            .contains(&Attribute::State(State::Active.into()))
    );

    // Half of it gone: said, and not made again.
    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    lab.admin().retire(public, reason).send().unwrap();
    lab.object("signing").await;
    let (_, reason, message) = lab.ready("kmipobjects", "signing");
    assert_eq!(reason, "Missing");
    let left = lab.id("signing");
    assert_eq!(lab.live(), std::slice::from_ref(&left));
    // Declaring it again would find the other half: it says what to do first.
    assert!(
        message.contains(&format!("{left} is still there: destroy it")),
        "{message}"
    );
}

#[tokio::test]
async fn a_secret_is_registered_from_a_secret() {
    let lab = Lab::new();
    lab.apply(
        "kmipobjects",
        "team",
        "db",
        json!({"spec": {
            "connection": "kms", "name": "database",
            "secretData": {"valueFrom": {"secretName": "initial", "key": "password"}},
        }}),
    );
    lab.object("db").await;
    assert_eq!(lab.ready("kmipobjects", "db").1, "SecretNotFound");
    for wrong in [("passw0rd", b"hunter2".to_vec()), ("password", Vec::new())] {
        lab.secret("team", "initial", &[wrong]);
        lab.object("db").await;
        assert_eq!(lab.ready("kmipobjects", "db").1, "InvalidSecret");
    }
    lab.remove("secrets", "team", "initial");
    lab.secret(
        "team",
        "initial",
        &[("password", b"hunter2".to_vec()), ("other", b"x".to_vec())],
    );
    lab.object("db").await;
    assert_eq!(lab.ready("kmipobjects", "db").1, "Created");
    let got = lab.admin().get(lab.id("db").as_str()).send().unwrap();
    assert_eq!(got.object.key_bytes(), Some(&b"hunter2"[..]));

    // Once it is there, its value is not asked for again.
    lab.remove("secrets", "team", "initial");
    lab.object("db").await;
    assert!(lab.ready("kmipobjects", "db").0);
    assert!(!lab.told().contains("hunter2"));
}

/// What is there with the name of a secret that was never seen is taken only
/// if it is that secret: another client of the KMS may have made it.
#[tokio::test]
async fn a_secret_that_is_there_is_compared() {
    let lab = Lab::new();
    let theirs = lab.password("database", b"theirs!");
    let secret_data = |kind: &str| {
        json!({"spec": {
            "connection": "kms", "name": "database",
            "secretData": {"type": kind, "valueFrom": {"secretName": "initial", "key": "password"}},
        }})
    };
    lab.apply("kmipobjects", "team", "db", secret_data("Password"));
    for other in ["hunter2", "longer than theirs"] {
        lab.secret("team", "initial", &[("password", other.into())]);
        lab.object("db").await;
        let (ready, reason, message) = lab.ready("kmipobjects", "db");
        assert_eq!((ready, reason.as_str()), (false, "Mismatch"), "{message}");
        assert!(message.contains("its value"), "{message}");
        assert!(lab.status("kmipobjects", "db")["uniqueIdentifier"].is_null());
    }
    lab.secret("team", "initial", &[("password", b"theirs!".to_vec())]);
    lab.apply("kmipobjects", "team", "db", secret_data("Seed"));
    lab.object("db").await;
    let (_, reason, message) = lab.ready("kmipobjects", "db");
    assert!(
        reason == "Mismatch" && message.contains("its type"),
        "{reason}: {message}"
    );
    lab.apply("kmipobjects", "team", "db", secret_data("Password"));
    lab.object("db").await;
    let (_, reason, message) = lab.ready("kmipobjects", "db");
    assert_eq!(reason, "Found", "{message}");
    assert!(!message.contains("not known"), "{message}");
    assert_eq!(lab.id("db"), theirs);

    // A Secret that is there and has no value to compare is an error, and nothing is
    // taken for it.
    lab.remove("kmipobjects", "team", "db");
    lab.remove("secrets", "team", "initial");
    lab.apply("kmipobjects", "team", "db", secret_data("Password"));
    for wrong in [("passw0rd", b"theirs!".to_vec()), ("password", Vec::new())] {
        lab.secret("team", "initial", &[wrong]);
        lab.object("db").await;
        let (ready, reason, message) = lab.ready("kmipobjects", "db");
        assert_eq!(
            (ready, reason.as_str()),
            (false, "InvalidSecret"),
            "{message}"
        );
        assert!(lab.status("kmipobjects", "db")["uniqueIdentifier"].is_null());
    }

    // Without the Secret, as when it is declared again in another cluster, it
    // is taken, and that nobody compared it is said.
    lab.remove("kmipobjects", "team", "db");
    lab.remove("secrets", "team", "initial");
    lab.apply("kmipobjects", "team", "db", secret_data("Password"));
    lab.object("db").await;
    let (_, reason, message) = lab.ready("kmipobjects", "db");
    assert!(
        reason == "Found" && message.contains("not known"),
        "{reason}: {message}"
    );
    let told = lab.told();
    assert!(!told.contains("theirs!") && !told.contains("hunter2"));
}

/// An object of another type is not that secret, though the server does not say its
/// type and its bytes are the same.
#[tokio::test]
async fn an_object_of_another_type_is_not_a_secret() {
    use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};

    let lab = Lab::new();
    let object = OpaqueObject {
        opaque_data_type: 0,
        opaque_data_value: b"hunter2".to_vec().into(),
    };
    let object = ManagedObject::OpaqueObject(object);
    let mut admin = lab.admin();
    admin.register(object).name("database").send().unwrap();
    {
        let mut state = lab.kms.state.lock().unwrap();
        state.hides = vec![Tag::ObjectType];
        state.ignores_types = true;
    }
    lab.secret("team", "initial", &[("password", b"hunter2".to_vec())]);
    let spec = json!({"spec": {"connection": "kms", "name": "database",
        "secretData": {"valueFrom": {"secretName": "initial", "key": "password"}}}});
    lab.apply("kmipobjects", "team", "db", spec);
    lab.object("db").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "db");
    assert_eq!((ready, reason.as_str()), (false, "Mismatch"), "{message}");
    assert!(message.contains("its type"), "{message}");
}

/// A server of KMIP 3.0 that names its objects by references takes nothing else
/// back, also when the resource goes and nothing else says how it named them.
#[tokio::test]
async fn an_object_named_by_a_reference() {
    let lab = Lab::new();
    lab.refers();
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    for _ in 0..2 {
        lab.object("payments").await;
        let (ready, reason, message) = lab.ready("kmipobjects", "payments");
        assert_eq!((ready, reason.as_str()), (true, "Created"), "{message}");
    }
    let status = lab.status("kmipobjects", "payments");
    assert_eq!(status["uniqueIdentifierType"], "Reference");
    let id = Identifier::Reference(lab.id("payments"));

    lab.apply(
        "kmipsyncedsecrets",
        "team",
        "db",
        json!({"spec": {"connection": "kms", "secretName": "db",
            "data": [{"key": "password", "name": "payments"}]}}),
    );
    lab.synced("db").await;
    assert_eq!(lab.ready("kmipsyncedsecrets", "db").1, "Synced");

    let rename = |from: &str, to: &str| {
        lab.admin()
            .modify_attribute(&id, Attribute::Name(Name::new(to)))
            .replacing(Attribute::Name(Name::new(from)))
            .send()
            .unwrap();
    };
    rename("payments", "elsewhere");
    lab.delete();
    lab.object("payments").await;
    let (_, reason, message) = lab.ready("kmipobjects", "payments");
    assert_eq!(reason, "Renamed", "{message}");
    rename("elsewhere", "payments");
    lab.object("payments").await;
    assert_eq!(lab.live(), Vec::<String>::new());
}

/// A status of 1.5.1 says no type, also of an object named by a reference: it is
/// not gone because the server has none with that text.
#[tokio::test]
async fn a_status_that_does_not_say_it_is_a_reference() {
    let lab = Lab::new();
    lab.refers();
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    let id = Identifier::Reference(lab.id("payments"));
    let untyped = json!({"status": {"uniqueIdentifierType": null}});
    lab.apply("kmipobjects", "team", "payments", untyped);
    let status = lab.status("kmipobjects", "payments");
    assert!(status["uniqueIdentifierType"].is_null(), "{status}");
    lab.admin()
        .modify_attribute(&id, Attribute::Name(Name::new("elsewhere")))
        .replacing(Attribute::Name(Name::new("payments")))
        .send()
        .unwrap();
    lab.delete();
    lab.object("payments").await;
    let (_, reason, message) = lab.ready("kmipobjects", "payments");
    assert_eq!(reason, "Renamed", "{message}");
    assert_eq!(lab.live().len(), 1);
}

/// The connection may speak an earlier version than the one that gave the
/// *Reference*, which has none.
#[tokio::test]
async fn a_reference_over_an_earlier_version() {
    for renamed in [true, false] {
        let lab = Lab::new();
        lab.refers();
        lab.declare(json!({"deletionPolicy": "Destroy"}));
        lab.object("payments").await;
        let id = lab.id("payments");
        {
            let mut state = lab.kms.state.lock().unwrap();
            (state.versions, state.refers) = (vec![Version::V2_1], false);
        }
        let mut admin = lab.admin();
        if renamed {
            admin
                .modify_attribute(id.as_str(), Attribute::Name(Name::new("elsewhere")))
                .replacing(Attribute::Name(Name::new("payments")))
                .send()
                .unwrap();
        } else {
            let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
            admin.retire(id.as_str(), reason).send().unwrap();
        }
        lab.delete();
        lab.object("payments").await;
        let one: Value = lab
            .get("kmipobjects", "team", "payments")
            .unwrap_or_default();
        if renamed {
            let (_, reason, message) = lab.ready("kmipobjects", "payments");
            assert_eq!(reason, "Renamed", "{message}");
        } else {
            let held = one["metadata"]["finalizers"].as_array();
            assert!(held.is_none_or(Vec::is_empty), "{one}");
        }
    }
}

/// A status of 1.5.1 says no type of identifier: it is one as before.
#[tokio::test]
async fn a_status_of_an_earlier_version() {
    let lab = Lab::new();
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    let status = lab.status("kmipobjects", "payments");
    assert!(status.get("uniqueIdentifierType").is_none(), "{status}");
    lab.delete();
    lab.object("payments").await;
    assert_eq!(lab.live(), Vec::<String>::new());
}

/// Its name was taken off in the KMS: the resource does not go as if the key
/// had been destroyed.
#[tokio::test]
async fn a_destroy_does_not_leave_a_key_unsaid() {
    let lab = Lab::new();
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    let id = lab.id("payments");
    let rename = |from: &str, to: &str| {
        lab.admin()
            .modify_attribute(id.as_str(), Attribute::Name(Name::new(to)))
            .replacing(Attribute::Name(Name::new(from)))
            .send()
            .unwrap();
    };
    rename("payments", "elsewhere");
    lab.delete();
    lab.object("payments").await;
    let (ready, reason, message) = lab.ready("kmipobjects", "payments");
    assert!(
        !ready && reason == "Renamed" && message.contains(&id) && message.contains("Retain"),
        "{reason}: {message}"
    );
    assert_eq!(lab.live(), std::slice::from_ref(&id));

    rename("elsewhere", "payments");
    lab.object("payments").await;
    assert_eq!(lab.live(), Vec::<String>::new());
    let gone = lab.get::<Value>("kmipobjects", "team", "payments");
    assert!(gone.is_none());
}

/// Destroyed by somebody else: there is nothing left to wait for.
#[tokio::test]
async fn a_destroy_of_what_is_gone_is_done() {
    let lab = Lab::new();
    lab.declare(json!({"deletionPolicy": "Destroy"}));
    lab.object("payments").await;
    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    let id = lab.id("payments");
    lab.admin().retire(id.as_str(), reason).send().unwrap();
    lab.delete();
    lab.object("payments").await;
    let gone = lab.get::<Value>("kmipobjects", "team", "payments");
    assert!(gone.is_none());
}

/// An identifier is of the KMS, and goes to the status and to the log: one that
/// is no identifier for anybody is refused, and no other object is made.
#[tokio::test]
async fn an_identifier_without_an_end() {
    let lab = Lab::new();
    lab.declare(json!({}));
    lab.object("payments").await;
    let id = lab.id("payments");
    lab.remove("kmipobjects", "team", "payments");
    lab.declare(json!({}));
    let mut last = id;
    for (length, taken) in [(1025, false), (1024, true)] {
        let long = "i".repeat(length);
        lab.kms.state.lock().unwrap().renumber(&last, &long);
        lab.object("payments").await;
        let (ready, reason, message) = lab.ready("kmipobjects", "payments");
        assert_eq!(ready, taken, "{reason}: {message}");
        assert!(message.chars().count() <= 1024);
        assert_eq!(lab.live().len(), 1);
        if !taken {
            assert_eq!(reason, "KmipInvalidResponse");
            assert!(lab.status("kmipobjects", "payments")["uniqueIdentifier"].is_null());
        }
        last = long;
    }
}

/// Declares the Secret `db` with the object named `database`.
fn declare_db(lab: &Lab) {
    lab.apply(
        "kmipsyncedsecrets",
        "team",
        "db",
        json!({"spec": {
            "connection": "kms", "secretName": "db", "refreshSeconds": 60,
            "data": [{"key": "password", "name": "database"}],
        }}),
    );
}

#[tokio::test]
async fn a_secret_kept_in_step() {
    let lab = Lab::new();
    declare_db(&lab);
    lab.synced("db").await;
    assert_eq!(lab.ready("kmipsyncedsecrets", "db").1, "NotFound");
    assert!(lab.db().is_none());

    let first = lab.password("database", b"hunter2");
    assert_eq!(
        lab.synced("db").await,
        Action::requeue(Duration::from_secs(60))
    );
    assert_eq!(lab.ready("kmipsyncedsecrets", "db").1, "Synced");
    assert_eq!(lab.db().unwrap(), b"hunter2");
    // It goes with the resource, whose it says it is.
    let secret: Secret = lab.get("secrets", "team", "db").unwrap();
    let owner = &secret.metadata.owner_references.unwrap()[0];
    assert_eq!(
        (owner.kind.as_str(), owner.name.as_str()),
        ("KmipSyncedSecret", "db")
    );

    // Nothing changed: the Secret is not written.
    let version = secret.metadata.resource_version;
    lab.synced("db").await;
    let written: Secret = lab.get("secrets", "team", "db").unwrap();
    assert_eq!(written.metadata.resource_version, version);
    assert!(lab.status("kmipsyncedsecrets", "db")["lastDriftTime"].is_null());

    // Rotated: another object has the name now.
    let mut admin = lab.admin();
    admin
        .modify_attribute(first.as_str(), Attribute::Name(Name::new("database-old")))
        .replacing(Attribute::Name(Name::new("database")))
        .send()
        .unwrap();
    let second = lab.password("database", b"correct horse");
    lab.synced("db").await;
    assert_eq!(lab.db().unwrap(), b"correct horse");
    assert_eq!(
        lab.status("kmipsyncedsecrets", "db")["objects"][0]["uniqueIdentifier"],
        second
    );
    assert!(lab.status("kmipsyncedsecrets", "db")["lastDriftTime"].is_null());

    // Changed by hand, and deleted: put back, and said.
    lab.secret(
        "team",
        "db",
        &[("password", b"wrong".to_vec()), ("more", b"x".to_vec())],
    );
    lab.synced("db").await;
    assert_eq!(lab.db().unwrap(), b"correct horse");
    assert_eq!(
        lab.get::<Secret>("secrets", "team", "db")
            .unwrap()
            .data
            .unwrap()
            .len(),
        1
    );
    assert_eq!(lab.ready("kmipsyncedsecrets", "db").1, "Restored");
    assert!(lab.status("kmipsyncedsecrets", "db")["lastDriftTime"].is_string());
    lab.remove("secrets", "team", "db");
    lab.synced("db").await;
    assert_eq!(lab.db().unwrap(), b"correct horse");

    // Revoked: a name gives it no more, and the Secret stays as it was.
    let why = RevocationReason::new(RevocationReasonCode::KeyCompromise);
    admin.revoke(second.as_str(), why).send().unwrap();
    lab.synced("db").await;
    assert_eq!(lab.ready("kmipsyncedsecrets", "db").1, "Revoked");
    assert_eq!(lab.db().unwrap(), b"correct horse");
    let told = lab.told();
    assert!(
        !told.contains("hunter2") && !told.contains("horse") && !told.contains("PRIVATE"),
        "{told}"
    );
}

#[tokio::test]
async fn a_secret_of_somebody_else_is_not_touched() {
    let lab = Lab::new();
    lab.password("database", b"hunter2");
    lab.secret("team", "db", &[("password", b"theirs".to_vec())]);
    declare_db(&lab);
    lab.synced("db").await;
    assert_eq!(lab.ready("kmipsyncedsecrets", "db").1, "SecretNotOurs");
    assert_eq!(lab.db().unwrap(), b"theirs");
}

#[tokio::test]
async fn a_key_and_an_identifier_in_a_secret() {
    let lab = Lab::new();
    lab.declare(json!({}));
    lab.object("payments").await;
    let id = lab.id("payments");
    lab.apply("kmipsyncedsecrets", "team", "keys", json!({"spec": {
        "connection": "kms", "secretName": "keys",
        "data": [{"key": "by-name", "name": "payments"}, {"key": "by-id", "uniqueIdentifier": id}],
    }}));
    lab.synced("keys").await;
    lab.admin().re_key(id.as_str()).send().unwrap();
    lab.synced("keys").await;
    let data = lab
        .get::<Secret>("secrets", "team", "keys")
        .unwrap()
        .data
        .unwrap();
    let got = lab
        .admin()
        .get(Identifier::from(id.as_str()))
        .send()
        .unwrap();
    assert_eq!(Some(data["by-id"].0.as_slice()), got.object.key_bytes());
    assert_ne!(data["by-id"], data["by-name"]);
    assert_eq!(data["by-name"].0.len(), 32);
}

/// One that was revoked is given to who names it by its identifier, and the
/// status says that it was.
#[tokio::test]
async fn a_revoked_object_by_its_identifier() {
    let lab = Lab::new();
    let id = lab.password("database", b"hunter2");
    lab.apply(
        "kmipsyncedsecrets",
        "team",
        "db",
        json!({"spec": {"connection": "kms", "secretName": "db",
            "data": [{"key": "password", "uniqueIdentifier": id}]}}),
    );
    lab.synced("db").await;
    assert_eq!(lab.ready("kmipsyncedsecrets", "db").1, "Synced");
    let why = RevocationReason::new(RevocationReasonCode::KeyCompromise);
    lab.admin().revoke(id.as_str(), why).send().unwrap();
    for _ in 0..2 {
        lab.synced("db").await;
        let (ready, reason, message) = lab.ready("kmipsyncedsecrets", "db");
        assert!(
            ready && reason == "Revoked" && message.contains("password is Compromised"),
            "{reason}: {message}"
        );
        assert_eq!(lab.db().unwrap(), b"hunter2");
    }
    // Deleted meanwhile, it is put back; and what was put back is said to be revoked.
    lab.remove("secrets", "team", "db");
    lab.synced("db").await;
    let (_, reason, message) = lab.ready("kmipsyncedsecrets", "db");
    assert!(
        reason == "Revoked" && message.contains("is Compromised") && message.contains("put back"),
        "{reason}: {message}"
    );
    assert!(lab.status("kmipsyncedsecrets", "db")["lastDriftTime"].is_string());
    // A server that lets nobody read the state gives it as before.
    lab.kms.state.lock().unwrap().refuses = vec![Operation::GetAttributes];
    lab.remove("secrets", "team", "db");
    lab.synced("db").await;
    assert_eq!(lab.db().unwrap(), b"hunter2");
}

/// What a Secret of Kubernetes cannot hold is not brought: neither in one
/// object nor in several.
#[tokio::test]
async fn a_look_brings_so_many_bytes_and_no_more() {
    let lab = Lab::new();
    for (name, size) in [("one", 500_000), ("other", 500_000), ("last", 100_000)] {
        lab.password(name, &vec![b'x'; size]);
    }
    lab.password("huge", &vec![b'x'; 3_000_000]);
    let declare = |names: &[&str]| {
        let data: Vec<Value> = names
            .iter()
            .map(|name| json!({"key": name, "name": name}))
            .collect();
        let spec = json!({"spec": {"connection": "kms", "secretName": "db", "data": data}});
        lab.apply("kmipsyncedsecrets", "team", "db", spec);
    };
    declare(&["one", "other", "last"]);
    lab.synced("db").await;
    let (_, reason, message) = lab.ready("kmipsyncedsecrets", "db");
    assert_eq!(reason, "TooLarge", "{message}");
    assert!(message.starts_with("last: "), "{message}");
    // Its answer is not even read whole.
    declare(&["huge"]);
    lab.synced("db").await;
    let (_, reason, message) = lab.ready("kmipsyncedsecrets", "db");
    assert_eq!(reason, "KmipInvalidResponse", "{message}");
    assert!(message.contains("size limit"), "{message}");
    assert!(lab.get::<Secret>("secrets", "team", "db").is_none());
    declare(&["one", "other"]);
    lab.synced("db").await;
    let (ready, reason, message) = lab.ready("kmipsyncedsecrets", "db");
    assert!(ready, "{reason}: {message}");
}

/// Asks the KMS twice, with a second between the two: longer than its look has.
fn ask_twice(client: &mut kmipkit::Client) -> Result<(Version, &'static str), kms::Failure> {
    kms::check(client)?;
    std::thread::sleep(Duration::from_secs(1));
    kms::check(client)
}

/// After its time a look asks nothing more, however many requests it lacks.
#[tokio::test]
async fn a_look_has_an_end() {
    let lab = Lab::new();
    let connection: KmipConnection = lab.get("kmipconnections", "team", "kms").unwrap();
    let contents = lab.identity().into_iter();
    let who = contents.map(|(key, value)| (key.to_string(), value));
    let bounds = Bounds {
        time: Duration::from_secs(1),
        ..Bounds::default()
    };
    let who = Credentials::new(who.collect()).unwrap();
    let failure = with_kms(connection, who, bounds, ask_twice);
    let failure = failure.await.unwrap_err();
    assert_eq!(failure.reason, "KmipTimeout");
    assert!(failure.message.contains("in 1 seconds"), "{failure}");
}

/// The KMS of a namespace answers a byte now and then: its resources wait for
/// one another, and those of the others go on.
#[tokio::test]
async fn a_slow_kms_is_waited_for_by_its_namespace_alone() {
    let lab = Lab::new();
    let slow = servers::serve_trickling(&lab.certificates, Duration::from_millis(100));
    lab.secret("slow", "kms-client", &lab.identity());
    lab.connection("slow");
    // Not longer than the test, which waits for what it left.
    let port = json!({"spec": {"port": slow, "exchangeTimeoutSeconds": 4}});
    lab.apply("kmipconnections", "slow", "kms", port);
    let key = json!({"spec": {
        "connection": "kms", "name": "key",
        "symmetricKey": {"algorithm": "AES", "length": 256, "usage": ["Encrypt"]},
    }});
    for number in 0..12 {
        lab.apply("kmipobjects", "slow", &format!("key-{number}"), key.clone());
    }
    let running = tokio::spawn(serve(lab.client(MANIFEST), Bounds::default()));
    tokio::time::sleep(Duration::from_secs(1)).await;
    lab.declare(json!({}));
    let mut waited = 0;
    while lab.status("kmipobjects", "payments").is_null() {
        assert!(waited < 100, "it waits for the KMS of another namespace");
        waited += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(lab.ready("kmipobjects", "payments").1, "Created");
    running.abort();
}

/// A connection is of its namespace: one of the same name elsewhere is not
/// looked for, whatever the resource says.
#[tokio::test]
async fn a_namespace_has_only_its_own() {
    let lab = Lab::new();
    lab.apply(
        "kmipobjects",
        "other",
        "payments",
        json!({"spec": {
            "connection": "kms", "name": "payments",
            "symmetricKey": {"algorithm": "AES", "length": 256, "usage": ["Encrypt"]},
        }}),
    );
    lab.cluster.lock().unwrap().asked.clear();
    let one: KmipObject = lab.get("kmipobjects", "other", "payments").unwrap();
    reconcile_object(Arc::new(one), lab.operator())
        .await
        .unwrap();
    let after: Value = lab.get("kmipobjects", "other", "payments").unwrap();
    assert_eq!(
        after["status"]["conditions"][0]["reason"],
        "ConnectionNotFound"
    );
    let asked = lab.cluster.lock().unwrap().asked.clone();
    assert!(
        asked.iter().all(|path| path.contains("/namespaces/other/")),
        "{asked:?}"
    );
    assert!(lab.live().is_empty());
}

/// The manifests: the CRDs are those of the code, and the image is that of
/// this version.
#[test]
fn the_manifests() {
    let crds = include_str!("../manifests/crds.yaml");
    assert!(
        crds == kmipkit_kubernetes::api::crds(),
        "manifests/crds.yaml is old: cargo run -- crds > manifests/crds.yaml"
    );
    assert!(!crds.contains("format: uint"), "kubectl warns of it");
    // What `kms::with` refuses, the API server refuses first.
    assert!(crds.contains("                enum:\n                - \"2.0\"\n                - \"2.1\"\n                - \"3.0\"\n"));
    let version = format!(
        "ghcr.io/garaguv/kmipkit-kubernetes:{}\n",
        env!("CARGO_PKG_VERSION")
    );
    for manifest in [MANIFEST, include_str!("../manifests/csi-provider.yaml")] {
        assert_eq!(manifest.matches("image: ").count(), 1);
        assert!(
            manifest.contains(&version),
            "the image of a manifest is not of this version"
        );
        assert!(
            !manifest.contains("'*'") && !manifest.contains("\"*\""),
            "no wildcard in a role"
        );
    }
}

/// The examples, and those of the guide and of the README, have only fields
/// the resources have: what is read of each is all it says.
#[test]
fn the_examples() {
    /// Whether `read` has all that `text` says.
    fn has(read: &Value, text: &Value) -> bool {
        match (read, text) {
            (Value::Object(read), Value::Object(text)) => text
                .iter()
                .all(|(key, text)| read.get(key).is_some_and(|read| has(read, text))),
            (Value::Array(read), Value::Array(text)) => {
                read.len() == text.len()
                    && read.iter().zip(text).all(|(read, text)| has(read, text))
            }
            _ => read == text,
        }
    }
    fn whole<K: DeserializeOwned + Serialize>(text: &Value) {
        let read: K =
            serde_json::from_value(text.clone()).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert!(
            has(&serde_json::to_value(read).unwrap(), text),
            "a field that is not there: {text}"
        );
    }
    let guides = [
        include_str!("../../../docs/kubernetes.md"),
        include_str!("../README.md"),
    ];
    let blocks = guides
        .iter()
        .flat_map(|page| page.split("```yaml\n").skip(1))
        .map(|rest| rest.split("```").next().unwrap());
    let files = [
        include_str!("../examples/connection.yaml"),
        include_str!("../examples/key.yaml"),
        include_str!("../examples/key-pair.yaml"),
        include_str!("../examples/secret-data.yaml"),
        include_str!("../examples/synced-secret.yaml"),
    ];
    let mut seen = 0;
    for text in blocks.chain(files) {
        for one in serde_saphyr::from_multiple::<Value>(text).unwrap() {
            match one["kind"].as_str().unwrap() {
                "KmipConnection" => whole::<KmipConnection>(&one),
                "KmipObject" => whole::<KmipObject>(&one),
                "KmipSyncedSecret" => whole::<KmipSyncedSecret>(&one),
                _ => continue,
            }
            seen += 1;
        }
    }
    assert_eq!(seen, 9);
}
