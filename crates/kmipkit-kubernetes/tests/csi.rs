//! The provider called as the Secrets Store CSI Driver calls it: through its
//! gRPC interface, on its Unix socket, with what the driver sends.
#![allow(missing_docs)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
mod lab;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit_kubernetes::bounds::Bounds;
use kmipkit_kubernetes::csi;
use kmipkit_kubernetes::v1alpha1::csi_driver_provider_client::CsiDriverProviderClient;
use kmipkit_kubernetes::v1alpha1::{MountRequest, MountResponse, VersionRequest};
use lab::Lab;
use serde_json::{Value, json};
use tonic::transport::Channel;
use tonic::{Code, Status};

/// The provider of `lab` on a socket of its own, and a client of it.
async fn provider(lab: &Lab, name: &str) -> (CsiDriverProviderClient<Channel>, PathBuf) {
    provider_within(lab, name, Bounds::default()).await
}

/// The same, with other bounds.
async fn provider_within(
    lab: &Lab,
    name: &str,
    bounds: Bounds,
) -> (CsiDriverProviderClient<Channel>, PathBuf) {
    // Short: the path of a socket has at most 107 bytes.
    let socket =
        std::env::temp_dir().join(format!("kmipkit-csi-{}-{name}.sock", std::process::id()));
    // One left by a provider that ended without cleaning.
    std::fs::write(&socket, "").unwrap();
    let (client, path) = (
        lab.client(include_str!("../manifests/csi-provider.yaml")),
        socket.clone(),
    );
    tokio::spawn(async move { csi::serve(client, &path, bounds).await.unwrap() });
    for _ in 0..100 {
        if let Ok(client) =
            CsiDriverProviderClient::connect(format!("unix://{}", socket.display())).await
        {
            return (client, socket);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the provider does not answer");
}

/// What the driver sends for a pod of `namespace`: its nodeserver.go.
fn request(lab: &Lab, namespace: &str, objects: &str) -> MountRequest {
    let attributes = json!({
        "connection": "kms", "objects": objects,
        "secretProviderClass": "db", "csi.storage.k8s.io/pod.name": "web",
        "csi.storage.k8s.io/pod.namespace": namespace, "csi.storage.k8s.io/ephemeral": "true",
    });
    let secrets: BTreeMap<&str, String> = lab
        .identity()
        .into_iter()
        .map(|(key, value)| (key, String::from_utf8(value).unwrap()))
        .collect();
    MountRequest {
        attributes: attributes.to_string(),
        secrets: json!(secrets).to_string(),
        target_path: "/var/lib/kubelet/pods/x/mount".into(),
        permission: "420".into(),
        current_object_version: Vec::new(),
    }
}

/// The time of the driver ends after that of the provider, which says why.
#[tokio::test]
async fn a_slow_kms_is_said_before_the_driver_gives_up() {
    let lab = Lab::new();
    let slow = servers::serve_trickling(&lab.certificates, Duration::from_millis(100));
    let objects = "- {path: key, name: slow}";
    let (mut provider, socket) = provider(&lab, "slow").await;
    for (spec, says) in [
        (
            json!({"port": slow, "exchangeTimeoutSeconds": 5}),
            "did not give the objects in 2 seconds",
        ),
        (
            json!({"exchangeTimeoutSeconds": 1}),
            "the server did not answer in time",
        ),
    ] {
        lab.apply("kmipconnections", "team", "kms", json!({"spec": spec}));
        let mut mount = tonic::Request::new(request(&lab, "team", objects));
        let patience = if spec["port"].is_null() { 20 } else { 3 };
        mount.set_timeout(Duration::from_secs(patience));
        let said = refused(provider.mount(mount).await);
        assert!(said.starts_with("KmipTimeout: "), "{said}");
        assert!(said.contains(says), "{said}");
    }
    let _ = std::fs::remove_file(socket);
}

/// A KMS that does not answer: what the driver gave up asks nothing more of it,
/// the volumes of its namespace wait, so many and no more, and those of
/// another namespace are mounted.
#[tokio::test]
async fn a_kms_that_does_not_answer_holds_only_its_namespace() {
    let lab = Lab::new();
    let other = servers::serve(&lab.certificates, 0);
    lab.connection("other");
    let port = json!({"spec": {"port": other.port}});
    lab.apply("kmipconnections", "other", "kms", port);
    let bounds = Bounds {
        looks: 2,
        looks_per_namespace: 1,
        ..Bounds::default()
    };
    let (provider, socket) = provider_within(&lab, "holds", bounds).await;
    let objects = "[{path: a, uniqueIdentifier: x}, {path: b, name: y}, {path: c, name: z}]";
    let mount = |namespace: &str| {
        let mut provider = provider.clone();
        let mut mount = tonic::Request::new(request(&lab, namespace, objects));
        mount.set_timeout(Duration::from_secs(4));
        tokio::spawn(async move { refused(provider.mount(mount).await) })
    };

    // It takes the request and does not answer until it is let go.
    let state = std::sync::Arc::clone(&lab.kms.state);
    let (hold, held) = std::sync::mpsc::channel::<()>();
    let holding = std::thread::spawn(move || {
        let state = state.lock().unwrap();
        let _ = held.recv();
        state.received.len()
    });
    let waiting: Vec<_> = (0..17).map(|_| mount("team")).collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let said = mount("team").await.unwrap();
    assert!(said.starts_with("Busy: "), "{said}");
    let said = mount("other").await.unwrap();
    assert!(said.starts_with("KmipServer: a: "), "{said}");
    for one in waiting {
        let said = one.await.unwrap();
        assert!(said.starts_with("KmipTimeout: "), "{said}");
    }

    // The one that was under way ends with the request it had made.
    hold.send(()).unwrap();
    let before = holding.join().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let after = lab.kms.state.lock().unwrap().received.len();
    assert!(after <= before + 1, "{} requests more", after - before);
    // And its turn is free again.
    let said = mount("team").await.unwrap();
    assert!(said.starts_with("KmipServer: a: "), "{said}");
    let _ = std::fs::remove_file(socket);
}

fn refused(answer: Result<tonic::Response<MountResponse>, Status>) -> String {
    let status = answer.unwrap_err();
    assert_eq!(status.code(), Code::FailedPrecondition);
    status.message().to_string()
}

#[tokio::test]
async fn a_pod_mounts_objects_as_files() {
    let lab = Lab::new();
    let first = lab.password("database", b"hunter2");
    let (mut client, socket) = provider(&lab, "files").await;
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let version = client
        .version(VersionRequest {
            version: "v1alpha1".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (version.version.as_str(), version.runtime_name.as_str()),
        ("v1alpha1", "kmipkit")
    );
    assert_eq!(version.runtime_version, env!("CARGO_PKG_VERSION"));

    let objects = format!(
        "- path: db/password\n  name: database\n- path: always\n  uniqueIdentifier: {first}\n"
    );
    let mounted = client
        .mount(request(&lab, "team", &objects))
        .await
        .unwrap()
        .into_inner();
    let files = |answer: &MountResponse| {
        answer
            .files
            .iter()
            .map(|file| (file.path.clone(), file.mode, file.contents.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        files(&mounted),
        [
            ("db/password".into(), 0o644, b"hunter2".to_vec()),
            ("always".into(), 0o644, b"hunter2".to_vec())
        ]
    );
    let versions = |answer: &MountResponse| {
        answer
            .object_version
            .iter()
            .map(|of| (of.id.clone(), of.version.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        versions(&mounted),
        [
            ("db/password".into(), first.clone()),
            ("always".into(), first.clone())
        ]
    );

    // The driver asks again, and the name leads to another object: another
    // version, which is how the driver knows. The identifier does not move.
    lab.admin()
        .modify_attribute(first.as_str(), Attribute::Name(Name::new("database-old")))
        .replacing(Attribute::Name(Name::new("database")))
        .send()
        .unwrap();
    let second = lab.password("database", b"correct horse");
    let mut again = request(&lab, "team", &objects);
    again.current_object_version = mounted.object_version;
    let mounted = client.mount(again).await.unwrap().into_inner();
    assert_eq!(files(&mounted)[0].2, b"correct horse");
    assert_eq!(
        versions(&mounted),
        [("db/password".into(), second), ("always".into(), first)]
    );

    // It asked the API server for the connection, and for no Secret.
    let asked = lab.cluster.lock().unwrap().asked.clone();
    assert!(
        !asked.is_empty()
            && asked
                .iter()
                .all(|path| path.ends_with("/namespaces/team/kmipconnections/kms")),
        "{asked:?}"
    );
    let _ = std::fs::remove_file(socket);
}

#[tokio::test]
async fn what_cannot_be_mounted_says_why_and_no_secret() {
    let lab = Lab::new();
    lab.password("database", b"hunter2");
    let (mut client, socket) = provider(&lab, "refused").await;
    let good = "[{path: a, name: database}]";
    client.mount(request(&lab, "team", good)).await.unwrap();

    // Names that only begin alike are of files side by side.
    let beside = "[{path: a, name: database}, {path: a.b/c, name: database}]";
    client.mount(request(&lab, "team", beside)).await.unwrap();

    let many: Vec<_> = (0..65)
        .map(|number| format!("{{path: f{number}, name: database}}"))
        .collect();
    let many = format!("[{}]", many.join(", "));
    for (objects, says) in [
        ("[]", "there is none"),
        ("nothing", "objects"),
        ("[{path: a, name: database, colour: red}]", "colour"),
        ("[{path: /etc/passwd, name: database}]", "not a path inside"),
        ("[{path: a/../../b, name: database}]", "not a path inside"),
        ("[{path: ..data, name: database}]", "not a path inside"),
        ("[{path: a//b, name: database}]", "not a path inside"),
        ("[{path: \"a\\nb\", name: database}]", "not a path inside"),
        (
            "[{path: a, name: database}, {path: a, name: database}]",
            "written twice",
        ),
        (
            "[{path: a/b, name: database}, {path: a, name: database}]",
            "the folder of the other",
        ),
        (many.as_str(), "more than 64"),
        ("[{path: a}]", "give name or uniqueIdentifier"),
        ("[{path: a, name: nobody}]", "NotFound: a: "),
        ("[{path: a, uniqueIdentifier: nobody}]", "KmipServer: a: "),
    ] {
        let message = refused(client.mount(request(&lab, "team", objects)).await);
        assert!(message.contains(says), "{objects}: {message}");
    }

    // A server that asks for a password, which the Secret does not have.
    let password = |wanted| lab.kms.state.lock().unwrap().password = wanted;
    password(Some(("operator".into(), "hunter2".into())));
    let message = refused(client.mount(request(&lab, "team", good)).await);
    assert!(message.starts_with("AuthenticationFailed"), "{message}");
    password(None);

    // The namespace is the pod's: the connection of another is not there.
    let message = refused(client.mount(request(&lab, "other", good)).await);
    assert!(message.starts_with("ConnectionNotFound"), "{message}");

    // Without the Secret, or with one that is not of a client.
    for (secrets, says) in [
        ("null", "nodePublishSecretRef: it must name \"kms-client\""),
        ("{}", "nodePublishSecretRef"),
        ("{\"password\": \"hunter2\"}", "InvalidSecret"),
        ("\"hunter2\"", "not a map of texts"),
    ] {
        let mut without = request(&lab, "team", good);
        without.secrets = secrets.into();
        let message = refused(client.mount(without).await);
        assert!(
            message.contains(says) && !message.contains("hunter2"),
            "{message}"
        );
    }
    let mut without = request(&lab, "team", good);
    let mut attributes: Value = serde_json::from_str(&without.attributes).unwrap();
    attributes.as_object_mut().unwrap().remove("connection");
    without.attributes = attributes.to_string();
    assert!(refused(client.mount(without).await).contains("parameters.connection"));
    let _ = std::fs::remove_file(socket);
}
