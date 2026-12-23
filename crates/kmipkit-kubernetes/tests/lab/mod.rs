//! A KMS and an API server of Kubernetes, both false and both in this
//! process: the fake KMIP server of the library's tests over TLS, and a map
//! of objects that answers what the program asks for (get, create, replace,
//! merge patch, `/status`, and the list and the watch of a kind of the whole
//! cluster), with versions, finalizers and refusals as the
//! real one, and refuses what the ClusterRoles of the manifest do not allow.
//! What a cluster does by itself (the CRDs' rules, garbage collection) is for
//! `e2e.rs`.
#![allow(dead_code)] // each test program uses a different part

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use k8s_openapi::ByteString;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client as Kms, profiles};
use kube::client::Body;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::certificates::Certificates;
use crate::servers::{self, Server};

/// The profile of the fake server: its Get Attributes has what that server
/// sends (crates/kmipkit/tests/fake/mod.rs).
const PROFILE: &str = "Cosmian KMS 5.30.0";

/// Whether the ClusterRoles of `manifest` allow a request.
fn allowed(manifest: &str, method: &Method, path: &str) -> bool {
    // /api/v1/namespaces/N/secrets/NAME, /apis/G/V/namespaces/N/KIND/NAME/status
    let (group, rest) = match path.strip_prefix("/apis/") {
        Some(path) => path.split_once('/').unwrap(),
        None => ("", path.strip_prefix("/api/").unwrap()),
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let resource = match parts[..] {
        [_, all] => all.to_string(),
        [_, _, _, kind, _, part] => format!("{kind}/{part}"),
        _ => parts[3].to_string(),
    };
    let verb = match *method {
        Method::GET if parts.len() == 2 => "list",
        Method::GET => "get",
        Method::POST => "create",
        Method::PUT => "update",
        _ => "patch",
    };
    let documents: Vec<Value> = serde_saphyr::from_multiple(manifest).unwrap();
    let rules = documents
        .iter()
        .filter(|of| of["kind"] == "ClusterRole")
        .flat_map(|of| of["rules"].as_array().unwrap());
    let has = |list: &Value, what: &str| list.as_array().unwrap().iter().any(|one| one == what);
    rules.into_iter().any(|rule| {
        has(&rule["apiGroups"], group)
            && has(&rule["resources"], &resource)
            && has(&rule["verbs"], verb)
    })
}

/// What the API server has: each object by its path.
#[derive(Default)]
pub struct Cluster {
    objects: BTreeMap<String, Value>,
    version: u64,
    /// The verbs and the paths asked for, in order.
    pub asked: Vec<String>,
    /// Paths that are refused, as RBAC does.
    pub forbidden: Option<String>,
}

fn answer(code: StatusCode, body: &Value) -> Response<Body> {
    Response::builder()
        .status(code)
        .body(Body::from(body.to_string().into_bytes()))
        .unwrap()
}

fn refusal(code: StatusCode, reason: &str, message: &str) -> Response<Body> {
    let body = json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
        "message": message, "reason": reason, "code": code.as_u16()});
    answer(code, &body)
}

/// A JSON merge patch (RFC 7396).
fn merge(into: &mut Value, patch: &Value) {
    let Value::Object(patch) = patch else {
        *into = patch.clone();
        return;
    };
    if !into.is_object() {
        *into = json!({});
    }
    for (key, value) in patch {
        if value.is_null() {
            into.as_object_mut().unwrap().remove(key);
        } else {
            merge(&mut into[key], value);
        }
    }
}

impl Cluster {
    fn put(&mut self, path: &str, mut object: Value) -> Value {
        self.version += 1;
        object["metadata"]["resourceVersion"] = json!(self.version.to_string());
        self.objects.insert(path.to_string(), object.clone());
        object
    }

    /// The objects of a kind in every namespace that changed after `version`.
    fn since(&self, kind: &str, version: u64) -> Vec<Value> {
        let kind = format!("/{kind}/");
        let of = |object: &&Value| {
            let has = object["metadata"]["resourceVersion"].as_str().unwrap();
            has.parse::<u64>().unwrap() > version
        };
        let all = self.objects.iter().filter(|(path, _)| path.contains(&kind));
        all.map(|(_, object)| object).filter(of).cloned().collect()
    }

    fn handle(&mut self, method: &Method, path: &str, body: &[u8]) -> Response<Body> {
        self.asked.push(format!("{method} {path}"));
        if self
            .forbidden
            .as_ref()
            .is_some_and(|of| path.contains(of.as_str()))
        {
            return refusal(
                StatusCode::FORBIDDEN,
                "Forbidden",
                &format!("{path} is forbidden"),
            );
        }
        let missing = || {
            refusal(
                StatusCode::NOT_FOUND,
                "NotFound",
                &format!("{path} not found"),
            )
        };
        let body = || serde_json::from_slice::<Value>(body).unwrap();
        if method == Method::POST {
            let mut object = body();
            let path = format!("{path}/{}", object["metadata"]["name"].as_str().unwrap());
            if self.objects.contains_key(&path) {
                return refusal(StatusCode::CONFLICT, "AlreadyExists", "it exists");
            }
            object["metadata"]["uid"] = json!(format!("uid-{}", self.version));
            object["metadata"]["namespace"] = json!(path.split('/').rev().nth(2).unwrap());
            object["metadata"]["generation"] = json!(1);
            return answer(StatusCode::CREATED, &self.put(&path, object));
        }
        let status = path.ends_with("/status");
        let path = path.trim_end_matches("/status");
        let Some(mut object) = self.objects.get(path).cloned() else {
            return missing();
        };
        let stale = |sent: &Value| {
            let version = &sent["metadata"]["resourceVersion"];
            !version.is_null() && *version != object["metadata"]["resourceVersion"]
        };
        match *method {
            Method::GET => answer(StatusCode::OK, &object),
            Method::PUT | Method::PATCH => {
                let sent = body();
                if stale(&sent) {
                    return refusal(StatusCode::CONFLICT, "Conflict", "it changed");
                }
                if method == Method::PUT {
                    object = sent;
                } else if status {
                    merge(&mut object, &json!({"status": sent["status"]}));
                } else {
                    merge(&mut object, &sent);
                }
                let gone = !object["metadata"]["deletionTimestamp"].is_null()
                    && object["metadata"]["finalizers"]
                        .as_array()
                        .is_none_or(Vec::is_empty);
                let object = self.put(path, object);
                if gone {
                    self.objects.remove(path);
                }
                answer(StatusCode::OK, &object)
            }
            _ => panic!("{method} {path}"),
        }
    }
}

/// The answer to a list, or to a watch: what changed after the version it
/// names, as soon as something does, and then it ends, as those of the real
/// one do sooner or later. A deletion is not told.
async fn collection(cluster: &Mutex<Cluster>, kind: &str, query: &str) -> Response<Body> {
    let asked = |name: &str| {
        let mut all = query.split('&').filter_map(|one| one.split_once('='));
        all.find(|(key, _)| *key == name).map(|(_, value)| value)
    };
    if asked("watch").is_none() {
        let cluster = cluster.lock().unwrap();
        let version = json!({"resourceVersion": cluster.version.to_string()});
        let list = json!({"metadata": version, "items": cluster.since(kind, 0)});
        return answer(StatusCode::OK, &list);
    }
    let version = asked("resourceVersion").unwrap().parse().unwrap();
    for _ in 0..100 {
        let changed = cluster.lock().unwrap().since(kind, version);
        if !changed.is_empty() {
            let events = changed.iter();
            let events: String = events
                .map(|object| format!("{}\n", json!({"type": "MODIFIED", "object": object})))
                .collect();
            return Response::new(Body::from(events.into_bytes()));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Response::new(Body::empty())
}

/// The path of an object of `namespace`.
fn path(kind: &str, namespace: &str, name: &str) -> String {
    match kind {
        "secrets" => format!("/api/v1/namespaces/{namespace}/secrets/{name}"),
        kind => format!("/apis/kmipkit.github.io/v1alpha1/namespaces/{namespace}/{kind}/{name}"),
    }
}

/// Both servers, and the namespace `team` with the connection `kms` and its
/// Secret `kms-client`.
pub struct Lab {
    pub kms: Server,
    pub certificates: Certificates,
    pub cluster: Arc<Mutex<Cluster>>,
}

impl Lab {
    pub fn new() -> Lab {
        let certificates = Certificates::new();
        let kms = servers::serve(&certificates, 0);
        kms.state.lock().unwrap().certifies = true;
        let lab = Lab {
            kms,
            certificates,
            cluster: Arc::default(),
        };
        lab.secret("team", "kms-client", &lab.identity());
        lab.connection("team");
        lab
    }

    /// What the Secret of the connection has.
    pub fn identity(&self) -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("tls.crt", self.certificates.client.certificate_pem()),
            ("tls.key", self.certificates.client.key_pem()),
            ("ca.crt", self.certificates.authority.certificate_pem()),
        ]
    }

    /// The connection `kms` of `namespace`.
    pub fn connection(&self, namespace: &str) {
        let spec = json!({"host": "localhost", "port": self.kms.port, "secretName": "kms-client",
            "profile": PROFILE});
        self.apply("kmipconnections", namespace, "kms", json!({"spec": spec}));
    }

    /// The API server, as a program with the roles of `manifest` sees it.
    pub fn client(&self, manifest: &'static str) -> kube::Client {
        let cluster = Arc::clone(&self.cluster);
        let service = tower::service_fn(move |request: Request<Body>| {
            let cluster = Arc::clone(&cluster);
            async move {
                let (parts, body) = request.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                let (method, path) = (&parts.method, parts.uri.path());
                assert!(
                    allowed(manifest, method, path),
                    "no role allows {method} {path}"
                );
                if let ["", "apis", _, _, kind] = path.split('/').collect::<Vec<_>>()[..] {
                    return Ok(collection(&cluster, kind, parts.uri.query().unwrap_or("")).await);
                }
                let answer = cluster.lock().unwrap().handle(method, path, &body);
                Ok::<_, Infallible>(answer)
            }
        });
        kube::Client::new(service, "default")
    }

    /// Writes an object, as `kubectl apply` does: what it had and is not said
    /// stays, its status among it.
    pub fn apply(&self, kind: &str, namespace: &str, name: &str, object: Value) {
        let mut cluster = self.cluster.lock().unwrap();
        let path = path(kind, namespace, name);
        let fresh = cluster.version + 1;
        let mut whole = cluster.objects.get(&path).cloned().unwrap_or_else(|| {
            json!({"metadata": {"name": name, "namespace": namespace, "uid": format!("uid-{fresh}"), "generation": 1}})
        });
        merge(&mut whole, &object);
        cluster.put(&path, whole);
    }

    /// A Secret with these values.
    pub fn secret(&self, namespace: &str, name: &str, values: &[(&str, Vec<u8>)]) {
        let data: BTreeMap<&str, ByteString> = values
            .iter()
            .map(|(key, value)| (*key, ByteString(value.clone())))
            .collect();
        self.apply("secrets", namespace, name, json!({"data": data}));
    }

    /// An object as the API server has it.
    pub fn get<T: DeserializeOwned>(&self, kind: &str, namespace: &str, name: &str) -> Option<T> {
        let object = self
            .cluster
            .lock()
            .unwrap()
            .objects
            .get(&path(kind, namespace, name))
            .cloned()?;
        Some(serde_json::from_value(object).unwrap())
    }

    pub fn remove(&self, kind: &str, namespace: &str, name: &str) {
        self.cluster
            .lock()
            .unwrap()
            .objects
            .remove(&path(kind, namespace, name));
    }

    /// The reason and the message of the condition `Ready`, and whether it is
    /// true.
    pub fn ready(&self, kind: &str, name: &str) -> (bool, String, String) {
        let object: Value = self.get(kind, "team", name).unwrap();
        let condition = &object["status"]["conditions"][0];
        let text = |key: &str| condition[key].as_str().unwrap_or_default().to_string();
        assert_eq!(text("type"), "Ready");
        (text("status") == "True", text("reason"), text("message"))
    }

    /// Everything the API server was told that is not a Secret: where a
    /// secret must never be.
    pub fn told(&self) -> String {
        let cluster = self.cluster.lock().unwrap();
        let open = cluster
            .objects
            .iter()
            .filter(|(path, _)| !path.contains("/secrets/"));
        open.map(|(path, object)| format!("{path} {object}\n"))
            .collect()
    }

    /// A client of the KMS, for what somebody else does there.
    pub fn admin(&self) -> Kms {
        let (product, version) = PROFILE.rsplit_once(' ').unwrap();
        Kms::builder("localhost")
            .port(self.kms.port)
            .tls(
                TlsConfig::new()
                    .ca_pem(self.certificates.authority.certificate_pem())
                    .identity_pem(
                        self.certificates.client.certificate_pem(),
                        self.certificates.client.key_pem(),
                    ),
            )
            .profile(profiles::find(product, version).unwrap())
            .connect()
            .unwrap()
    }

    /// A password in the KMS, Active.
    pub fn password(&self, name: &str, value: &[u8]) -> String {
        use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
        let secret = SecretData::new(
            kmipkit::spec::SecretDataType::Password,
            KeyBlock::opaque(value.to_vec()),
        );
        let mut admin = self.admin();
        let id = admin
            .register(ManagedObject::SecretData(secret))
            .name(name)
            .send()
            .unwrap()
            .unique_identifier;
        admin.activate(&id).send().unwrap();
        id.to_string()
    }
}
