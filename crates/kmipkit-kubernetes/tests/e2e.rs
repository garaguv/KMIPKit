//! The manifests, the image and the examples in a cluster: what no fake
//! server says. `.github/workflows/kubernetes-build.yml` runs it in one made
//! with kind; anywhere else it is ignored, and `cargo test` says so.
//!
//! It needs `kubectl` with a cluster that has the image of the manifests and
//! the Secrets Store CSI Driver (with `syncSecret.enabled` and rotation), and
//! in `KMIPKIT_E2E_HOST` the address the pods reach this machine at: the KMS
//! is the fake server of the tests, in this process.
#![allow(missing_docs)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
mod lab;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::spec::ObjectType;
use lab::Lab;
use serde_json::json;

const OPERATOR: &str = "system:serviceaccount:kmipkit-system:kmipkit-operator";
const PROVIDER: &str = "system:serviceaccount:kmipkit-csi:kmipkit-csi-provider";

/// Runs `kubectl` in the namespace `team`: what it wrote, or its error.
fn kubectl(arguments: &str, input: &str) -> Result<String, String> {
    let mut run = Command::new("kubectl")
        .args(["--namespace", "team"])
        .args(arguments.split(' '))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("kubectl");
    run.stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = run.wait_with_output().unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    if output.status.success() {
        Ok(text(&output.stdout))
    } else {
        Err(text(&output.stderr))
    }
}

fn run(arguments: &str) -> String {
    kubectl(arguments, "").unwrap_or_else(|error| panic!("kubectl {arguments}: {error}"))
}

/// A failure does not print the manifest: one of them holds a private key.
fn apply(manifest: &str) {
    kubectl("apply -f -", manifest).unwrap_or_else(|error| panic!("{error}"));
}

/// Applies a manifest that says its namespaces, as `kubectl apply` alone does.
fn install(manifest: &str) {
    kubectl("apply -f - --namespace=", manifest).unwrap_or_else(|error| panic!("{error}"));
}

/// Waits until `look` gives what is wanted; at most five minutes.
fn until(what: &str, look: impl Fn() -> Result<String, String>, wanted: impl Fn(&str) -> bool) {
    let start = Instant::now();
    loop {
        let has = look();
        if has.as_ref().is_ok_and(|has| wanted(has)) {
            println!("{what}: after {:?}", start.elapsed());
            return;
        }
        if start.elapsed() > Duration::from_secs(300) {
            for more in [
                "get events",
                "get kmipconnections,kmipobjects,kmipsyncedsecrets -o yaml",
                "logs -n kmipkit-system deployment/kmipkit-operator",
                "logs -n kmipkit-csi daemonset/kmipkit-csi-provider",
            ] {
                eprintln!(
                    "--- {more}\n{}",
                    kubectl(more, "").unwrap_or_else(|error| error)
                );
            }
            panic!("{what}: it has {has:?}");
        }
        thread::sleep(Duration::from_secs(1));
    }
}

/// Waits for the reason of the condition of a resource.
fn reason(of: &str, wanted: &str) {
    until(
        &format!("{of} is {wanted}"),
        || {
            kubectl(
                &format!("get {of} -o jsonpath={{.status.conditions[0].reason}}"),
                "",
            )
        },
        |has| has == wanted,
    );
}

/// The value of `password` in a Secret, as `kubectl` gives it.
fn password(secret: &str) -> Result<String, String> {
    kubectl(
        &format!("get secret {secret} -o go-template={{{{.data.password|base64decode}}}}"),
        "",
    )
}

/// A port of every address of this machine that leads to `port` of the
/// loopback, where the fake server is.
fn open(port: u16) -> u16 {
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let opened = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for from in listener.incoming() {
            let (Ok(from), Ok(to)) = (from, TcpStream::connect(("127.0.0.1", port))) else {
                continue;
            };
            for (mut from, mut to) in [
                (from.try_clone().unwrap(), to.try_clone().unwrap()),
                (to, from),
            ] {
                thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    opened
}

#[test]
#[ignore = "needs a Kubernetes cluster with the Secrets Store CSI Driver (docs/kubernetes.md#build-and-test-it)"]
fn in_a_cluster() {
    let host = std::env::var("KMIPKIT_E2E_HOST")
        .expect("KMIPKIT_E2E_HOST, where the pods reach this machine");
    let lab = Lab::new();
    let port = open(lab.kms.port);
    let live = |name: &str| {
        let kind = Attribute::ObjectType(ObjectType::SymmetricKey.into());
        lab.admin()
            .locate()
            .name(name)
            .attribute(kind)
            .send()
            .unwrap()
            .unique_identifiers
            .len()
    };

    // The manifests as they are.
    kubectl("create namespace team", "").unwrap();
    install(include_str!("../manifests/crds.yaml"));
    run(
        "wait --for=condition=Established crd/kmipconnections.kmipkit.github.io crd/kmipobjects.kmipkit.github.io crd/kmipsyncedsecrets.kmipkit.github.io",
    );
    install(include_str!("../manifests/operator.yaml"));
    install(include_str!("../manifests/csi-provider.yaml"));
    run("rollout status -n kmipkit-system deployment/kmipkit-operator --timeout=120s");
    run("rollout status -n kmipkit-csi daemonset/kmipkit-csi-provider --timeout=120s");

    // The connection of the example, to this server.
    let identity: serde_json::Map<_, _> = lab
        .identity()
        .into_iter()
        .map(|(key, value)| (key.to_string(), json!(String::from_utf8(value).unwrap())))
        .collect();
    let secret = json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "kms-client"}, "stringData": identity});
    apply(&secret.to_string());
    let here = format!(
        "host: {host}\n  port: {port}\n  serverName: localhost\n  profile: Cosmian KMS 5.30.0"
    );
    apply(&include_str!("../examples/connection.yaml").replace("host: kms.example.com", &here));

    // The operator reads no Secret until it is let into the namespace, and
    // then only in that one; the provider, none.
    reason("kmipconnection/kms", "Forbidden");
    run(
        "create rolebinding kmipkit --clusterrole=kmipkit-secrets --serviceaccount=kmipkit-system:kmipkit-operator",
    );
    reason("kmipconnection/kms", "Connected");
    for (who, what) in [
        (OPERATOR, "get secrets -n kube-system"),
        (OPERATOR, "list secrets -n team"),
        (OPERATOR, "watch secrets -n team"),
        (OPERATOR, "delete secrets -n team"),
        (OPERATOR, "delete kmipobjects -n team"),
        (PROVIDER, "get secrets -n team"),
        (PROVIDER, "list kmipconnections -n team"),
    ] {
        let can = kubectl(&format!("auth can-i {what} --as={who}"), "");
        assert!(can.is_err(), "{who} can {what}: {can:?}");
    }

    // A key: made, and only as the CRD lets it be declared.
    let key = include_str!("../examples/key.yaml");
    apply(key);
    until(
        "the key is made",
        || Ok(live("payments").to_string()),
        |has| has == "1",
    );
    until(
        "it is Active",
        || kubectl("get kmipobject payments -o jsonpath={.status.state}", ""),
        |has| has == "Active",
    );
    for (from, to, says) in [
        ("length: 256", "length: 128", "KMIP cannot change a key"),
        (
            "name: payments\n  symmetricKey",
            "name: other\n  symmetricKey",
            "the name cannot change",
        ),
        ("algorithm: AES", "algorithm: AEZ", "Unsupported value"),
        (
            "  symmetricKey:",
            "  secretData: {valueFrom: {secretName: a, key: b}}\n  symmetricKey:",
            "give one of",
        ),
    ] {
        assert!(key.contains(from));
        let error = kubectl("apply -f -", &key.replace(from, to)).unwrap_err();
        assert!(error.contains(says), "{to}: {error}");
    }
    // Deleted, the key stays; with Destroy, it does not.
    run("delete kmipobject payments --timeout=60s");
    assert_eq!(live("payments"), 1);
    apply(&format!("{key}  deletionPolicy: Destroy\n"));
    reason("kmipobject/payments", "Found");
    run("delete kmipobject payments --timeout=60s");
    assert_eq!(live("payments"), 0);

    // A password, from a Secret to the KMS and from it to another Secret.
    run("create secret generic initial-database-password --from-literal=password=hunter2");
    apply(include_str!("../examples/secret-data.yaml"));
    apply(include_str!("../examples/synced-secret.yaml"));
    until(
        "the Secret is made",
        || password("database"),
        |has| has == "hunter2",
    );
    run("patch secret database -p {\"stringData\":{\"password\":\"wrong\"}}");
    // Any change of the resource is a look now.
    run("annotate kmipsyncedsecret database look=now");
    until(
        "the Secret is put back",
        || password("database"),
        |has| has == "hunter2",
    );

    // And to a file of a pod, and to the Secret the driver makes.
    apply(include_str!("../examples/pod.yaml"));
    kubectl("wait --for=condition=Ready pod/web --timeout=300s", "")
        .unwrap_or_else(|error| panic!("{error}{}", run("describe pod web")));
    assert_eq!(run("exec web -- cat /secrets/password"), "hunter2");
    until(
        "the driver makes its Secret",
        || password("database-from-volume"),
        |has| has == "hunter2",
    );

    // Rotated: everything has the new one.
    let old = run("get kmipobject database-password -o jsonpath={.status.uniqueIdentifier}");
    lab.admin()
        .modify_attribute(
            old.as_str(),
            Attribute::Name(Name::new("database-password-old")),
        )
        .replacing(Attribute::Name(Name::new("database-password")))
        .send()
        .unwrap();
    lab.password("database-password", b"correct-horse");
    // The operator sees it in the object, and the Secret follows by itself.
    run("annotate kmipobject database-password look=now");
    reason("kmipobject/database-password", "Rotated");
    until(
        "the Secret follows",
        || password("database"),
        |has| has == "correct-horse",
    );
    until(
        "the file follows",
        || kubectl("exec web -- cat /secrets/password", ""),
        |has| has == "correct-horse",
    );
    until(
        "and the Secret of the driver",
        || password("database-from-volume"),
        |has| has == "correct-horse",
    );

    // The Secret goes with its resource.
    run("delete kmipsyncedsecret database --timeout=60s");
    until(
        "the Secret goes",
        || kubectl("get secret database --ignore-not-found -o name", ""),
        str::is_empty,
    );

    // Nothing said a secret.
    let mut said =
        run("get events,kmipconnections,kmipobjects,secretproviderclasspodstatuses -o yaml");
    said += &run("logs -n kmipkit-system deployment/kmipkit-operator");
    said += &run("logs -n kmipkit-csi daemonset/kmipkit-csi-provider");
    for secret in ["hunter2", "correct-horse", "PRIVATE KEY"] {
        assert!(!said.contains(secret), "{said}");
    }
}
