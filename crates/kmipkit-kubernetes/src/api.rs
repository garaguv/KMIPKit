//! The resources, in the group `kmipkit.github.io`. The CRDs of
//! `manifests/crds.yaml` are made from these types ([`crds`]): their
//! comments are what `kubectl explain` says.

use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use kmipkit::Version;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, Mask, RecommendedCurve,
    SecretDataType,
};
use kube::{CustomResource, CustomResourceExt, KubeSchema};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// The group of the resources.
pub const GROUP: &str = "kmipkit.github.io";

/// The names KMIP gives the values of `T`: from the generated tables of
/// `kmipkit`, so that the API server refuses any other.
fn names<T: Enumeration>(_: &mut SchemaGenerator) -> Schema {
    let names: Vec<&str> = T::ENTRIES.iter().map(|entry| entry.name).collect();
    json_schema!({"type": "string", "enum": names})
}

/// The versions of KMIP the library speaks.
fn versions(_: &mut SchemaGenerator) -> Schema {
    let versions = Version::ALL
        .iter()
        .map(Version::to_string)
        .collect::<Vec<_>>();
    json_schema!({"type": "string", "enum": versions})
}

/// The versions of TLS that KMIP allows.
fn tls_versions(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "enum": ["1.2", "1.3"]})
}

/// The names of the bits of the *Cryptographic Usage Mask*, a set.
fn usages(_: &mut SchemaGenerator) -> Schema {
    let names: Vec<&str> = CryptographicUsageMask::FLAGS
        .iter()
        .map(|flag| flag.name)
        .collect();
    json_schema!({
        "type": "array", "minItems": 1, "maxItems": names.len(), "x-kubernetes-list-type": "set",
        "items": {"type": "string", "enum": names},
    })
}

fn refresh() -> u32 {
    3600
}

fn yes() -> bool {
    true
}

fn password() -> String {
    SecretDataType::Password.name().into()
}

/// How KMIP travels.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    /// TTLV straight over TLS, port 5696: what most servers speak.
    #[default]
    TtlvTls,
    /// TTLV in HTTPS requests.
    TtlvHttps,
    /// JSON in HTTPS requests.
    JsonHttps,
    /// XML in HTTPS requests.
    XmlHttps,
}

/// Whether a connection to the server is kept between requests.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Kept {
    /// One connection for all the requests of a look at the server.
    #[default]
    Persistent,
    /// One for each request, for a server that closes it after its answer.
    PerRequest,
}

/// A connection to a KMIP server, for the resources and the volumes of its
/// own namespace and no other.
#[derive(CustomResource, KubeSchema, Serialize, Deserialize, Clone, Debug)]
#[kube(
    group = "kmipkit.github.io",
    version = "v1alpha1",
    kind = "KmipConnection",
    namespaced,
    status = "ConnectionStatus",
    doc = "A connection to a KMIP server, for the resources and the volumes of its own namespace and no other.",
    printcolumn(
        name = "Ready",
        type_ = "string",
        json_path = ".status.conditions[?(@.type=='Ready')].status"
    ),
    printcolumn(
        name = "Reason",
        type_ = "string",
        json_path = ".status.conditions[?(@.type=='Ready')].reason"
    ),
    printcolumn(name = "Host", type_ = "string", json_path = ".spec.host"),
    printcolumn(name = "KMIP", type_ = "string", json_path = ".status.kmipVersion")
)]
#[serde(rename_all = "camelCase")]
pub struct KmipConnectionSpec {
    /// The server: a host name or an address.
    #[schemars(length(min = 1, max = 253))]
    pub host: String,
    /// Its port. Default: 5696, also over HTTPS, which Cosmian KMS has on 9998.
    #[schemars(range(min = 1, max = 65535))]
    pub port: Option<u16>,
    /// How KMIP travels. Default: `ttlv-tls`.
    #[serde(default)]
    pub transport: Transport,
    /// The path of the requests over HTTPS. Default: `/kmip`.
    #[schemars(regex(pattern = "^/[!-~]*$"))]
    pub https_path: Option<String>,
    /// The longest that connecting, a read or a write may take, in seconds.
    /// Default: 30.
    #[schemars(range(min = 1))]
    pub timeout_seconds: Option<u32>,
    /// The longest that connecting may take, in seconds. Default: that of
    /// `timeoutSeconds`.
    #[schemars(range(min = 1))]
    pub connect_timeout_seconds: Option<u32>,
    /// The longest that a request and its whole answer may take, in seconds.
    /// Default: 120.
    #[schemars(range(min = 1))]
    pub exchange_timeout_seconds: Option<u32>,
    /// `per-request` for a server that closes the connection after its
    /// answer. Default: `persistent`.
    #[serde(default)]
    pub connection: Kept,
    /// The name the certificate of the server has, if it is not `host`.
    pub server_name: Option<String>,
    /// The Secret of this namespace that says who the client is: `tls.crt`
    /// and `tls.key`, its certificate and private key in PEM, as cert-manager
    /// and the type `kubernetes.io/tls` write them; `ca.crt`, the authority
    /// that signed the certificate of the server, unless `ca` has it;
    /// `username` and `password`, for a server that asks for them; and
    /// `device-serial-number`, `device-password`, `device-identifier`,
    /// `network-identifier`, `machine-identifier` and `media-identifier`, for one
    /// that knows its clients by the *Device* credential.
    #[schemars(length(min = 1, max = 253))]
    pub secret_name: String,
    /// The authority that signed the certificate of the server, in PEM.
    /// Default: `ca.crt` of the Secret. One of the two is needed.
    pub ca: Option<String>,
    /// The revocation lists (CRL) that the certificate of the server and its
    /// chain are looked for in, in PEM: that of every authority of the chain.
    /// Default: `ca.crl` of the Secret. Without either, nothing is checked.
    pub crl: Option<String>,
    /// The oldest TLS accepted: `1.2` or `1.3`. Default: `1.2`.
    #[serde(default)]
    #[schemars(schema_with = "tls_versions")]
    pub minimum_tls_version: Option<String>,
    /// The newest TLS offered: `1.2` or `1.3`. Default: the newest there is.
    #[serde(default)]
    #[schemars(schema_with = "tls_versions")]
    pub maximum_tls_version: Option<String>,
    /// The cipher suites of TLS 1.2, as OpenSSL names them, separated by
    /// colons. Default: OpenSSL's.
    pub cipher_list: Option<String>,
    /// The cipher suites of TLS 1.3, separated by colons:
    /// `TLS_AES_256_GCM_SHA384`. Default: OpenSSL's.
    pub cipher_suites: Option<String>,
    /// The key exchange groups of TLS, separated by colons, the first
    /// preferred: `X25519MLKEM768:x25519`. Default: OpenSSL's.
    pub groups: Option<String>,
    /// The signature algorithms of the TLS handshake, of both sides, separated
    /// by colons: `ecdsa_secp384r1_sha384`. Default: OpenSSL's.
    pub signature_algorithms: Option<String>,
    /// Takes the certificate of the server by its Common Name, if it has no host
    /// name in its Subject Alternative Name. Default: `false`, the name is looked
    /// for only there.
    #[serde(default)]
    pub allow_common_name: bool,
    /// Gone from 2.0.0 on, and refused: it is what is always done.
    #[serde(default)]
    pub require_subject_alt_name: Option<bool>,
    /// Makes a whole TLS handshake for every connection. Default: `false`, a
    /// later connection offers the TLS session of an earlier one.
    #[serde(default)]
    pub disable_tls_session_reuse: bool,
    /// The KMIP version to speak: `2.0`, `2.1` or `3.0`. Default: what the
    /// server and KMIPKit agree on.
    #[serde(default)]
    #[schemars(schema_with = "versions")]
    pub kmip_version: Option<String>,
    /// The profile of a server with habits of its own, `PRODUCT VERSION`:
    /// `Cosmian KMS 5.30.0`. Default: standard KMIP.
    pub profile: Option<String>,
    /// Products whose extensions the server speaks, `PRODUCT` or
    /// `PRODUCT VERSION`. A profile already says its own.
    #[serde(default)]
    pub vendors: Vec<String>,
    /// How often the connection is tried again, in seconds.
    #[serde(default = "refresh")]
    #[schemars(range(min = 10))]
    pub refresh_seconds: u32,
}

/// What the operator last saw of the connection.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionStatus {
    /// The KMIP version agreed with the server.
    pub kmip_version: Option<String>,
    /// `Ready`: whether the server answered this client, and why not.
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

/// A symmetric key the server makes.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SymmetricKey {
    /// Its *Cryptographic Algorithm*, as KMIP names it: `AES`.
    #[schemars(schema_with = "names::<CryptographicAlgorithm>")]
    pub algorithm: String,
    /// Its length in bits: 256.
    #[schemars(range(min = 1))]
    pub length: i32,
    /// What it may do, its *Cryptographic Usage Mask*, as KMIP names it:
    /// `Encrypt`, `Decrypt`.
    #[schemars(schema_with = "usages")]
    pub usage: Vec<String>,
}

/// A private key and its public key, made by the server.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct KeyPair {
    /// The *Cryptographic Algorithm*, as KMIP names it: `RSA`, `EC`.
    #[schemars(schema_with = "names::<CryptographicAlgorithm>")]
    pub algorithm: String,
    /// The length in bits, where neither the algorithm nor the curve says it.
    #[schemars(range(min = 1))]
    pub length: Option<i32>,
    /// The *Recommended Curve* of an elliptic curve pair: `P-256`.
    #[serde(default)]
    #[schemars(schema_with = "names::<RecommendedCurve>")]
    pub curve: Option<String>,
    /// The *Name* of the public key; that of the private key is `name`.
    #[schemars(length(min = 1, max = 1024))]
    pub public_key_name: String,
    /// What the private key may do: `Sign`.
    #[schemars(schema_with = "usages")]
    pub private_key_usage: Vec<String>,
    /// What the public key may do: `Verify`.
    #[schemars(schema_with = "usages")]
    pub public_key_usage: Vec<String>,
}

/// A secret of yours, registered on the server from a Secret.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SecretData {
    /// Its *Secret Data Type*, as KMIP names it. Default: `Password`.
    #[serde(rename = "type", default = "password")]
    #[schemars(schema_with = "names::<SecretDataType>")]
    pub kind: String,
    /// Where its value is. Read once, to register it: the Secret may go then.
    pub value_from: ValueFrom,
}

/// A key of a Secret of this namespace.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ValueFrom {
    /// The Secret.
    #[schemars(length(min = 1, max = 253))]
    pub secret_name: String,
    /// Its key.
    #[schemars(length(min = 1, max = 253))]
    pub key: String,
}

/// What happens to the object of the KMS when the resource is deleted.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, Default, PartialEq)]
pub enum DeletionPolicy {
    /// It stays as it is.
    #[default]
    Retain,
    /// It is revoked if it is Active, and destroyed, for ever.
    Destroy,
}

/// A key or a secret that must exist in the KMS: found by its name, made if
/// it is not there.
#[derive(CustomResource, KubeSchema, Serialize, Deserialize, Clone, Debug)]
#[kube(
    group = "kmipkit.github.io",
    version = "v1alpha1",
    kind = "KmipObject",
    namespaced,
    status = "ObjectStatus",
    doc = "A key or a secret that must exist in the KMS: found by its name, made if it is not there.",
    printcolumn(
        name = "Ready",
        type_ = "string",
        json_path = ".status.conditions[?(@.type=='Ready')].status"
    ),
    printcolumn(
        name = "Reason",
        type_ = "string",
        json_path = ".status.conditions[?(@.type=='Ready')].reason"
    ),
    printcolumn(name = "State", type_ = "string", json_path = ".status.state"),
    printcolumn(
        name = "Identifier",
        type_ = "string",
        json_path = ".status.uniqueIdentifier"
    )
)]
#[x_kube(
    validation = Rule::new("[has(self.symmetricKey), has(self.keyPair), has(self.secretData)].exists_one(x, x)")
        .message("give one of symmetricKey, keyPair and secretData"),
    validation = Rule::new("has(self.symmetricKey) == has(oldSelf.symmetricKey) && has(self.keyPair) == has(oldSelf.keyPair)")
        .message("what the object is cannot change: declare another")
)]
#[serde(rename_all = "camelCase")]
pub struct KmipObjectSpec {
    /// The KmipConnection of this namespace to use.
    #[schemars(length(min = 1, max = 253))]
    #[x_kube(validation = Rule::new("self == oldSelf").message("the connection cannot change: declare another object"))]
    pub connection: String,
    /// The *Name* of the object in the KMS (of the private key, for a pair).
    #[schemars(length(min = 1, max = 1024))]
    #[x_kube(validation = Rule::new("self == oldSelf").message("the name cannot change: declare another object"))]
    pub name: String,
    /// A symmetric key the server makes.
    #[x_kube(validation = Rule::new("self == oldSelf").message("KMIP cannot change a key: declare another"))]
    pub symmetric_key: Option<SymmetricKey>,
    /// A private key and its public key, made by the server.
    #[x_kube(validation = Rule::new("self == oldSelf").message("KMIP cannot change a key: declare another"))]
    pub key_pair: Option<KeyPair>,
    /// A secret of yours, registered on the server from a Secret.
    #[x_kube(validation = Rule::new("self == oldSelf").message("KMIP cannot change a secret: declare another"))]
    pub secret_data: Option<SecretData>,
    /// Whether a *Pre-Active* object is activated. An object is used once it
    /// is Active.
    #[serde(default = "yes")]
    pub activate: bool,
    /// What happens to the object of the KMS when this resource is deleted.
    /// `Retain`, the default, leaves it as it is; `Destroy` revokes and
    /// destroys it, for ever.
    #[serde(default)]
    pub deletion_policy: DeletionPolicy,
    /// How often the object is looked at again, in seconds.
    #[serde(default = "refresh")]
    #[schemars(range(min = 10))]
    pub refresh_seconds: u32,
}

/// What the operator last saw of the object.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ObjectStatus {
    /// Its *Unique Identifier* (of the private key, for a pair).
    pub unique_identifier: Option<String>,
    /// That of the public key of a pair.
    pub public_key_unique_identifier: Option<String>,
    /// `Reference`, if that is how the server gives the identifiers, as KMIP 3.0
    /// lets it. Absent: as an identifier.
    pub unique_identifier_type: Option<String>,
    /// Its *State*, as KMIP names it.
    pub state: Option<String>,
    /// What the object may do that was not declared, as KMIP names it.
    #[serde(default)]
    pub extra_usage: Vec<String>,
    /// `Ready`: whether the KMS has the object as it is declared, and why
    /// not.
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

/// An object of the KMS, and the key of the Secret its bytes go to.
#[derive(KubeSchema, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[x_kube(validation = Rule::new("has(self.name) != has(self.uniqueIdentifier)").message("give name or uniqueIdentifier"))]
#[serde(rename_all = "camelCase")]
pub struct Datum {
    /// The key of the Secret.
    #[schemars(length(min = 1, max = 253), regex(pattern = r"^[-._a-zA-Z0-9]+$"))]
    pub key: String,
    /// The *Name* of the object in use: when it is rotated, the name leads to
    /// the new one.
    #[schemars(length(min = 1, max = 1024))]
    pub name: Option<String>,
    /// Or the *Unique Identifier* of one object, always that one.
    #[schemars(length(min = 1, max = 1024))]
    pub unique_identifier: Option<String>,
}

/// A Secret kept in step with objects of the KMS.
#[derive(CustomResource, KubeSchema, Serialize, Deserialize, Clone, Debug)]
#[kube(
    group = "kmipkit.github.io",
    version = "v1alpha1",
    kind = "KmipSyncedSecret",
    namespaced,
    status = "SyncedSecretStatus",
    doc = "A Secret kept in step with objects of the KMS.",
    printcolumn(
        name = "Ready",
        type_ = "string",
        json_path = ".status.conditions[?(@.type=='Ready')].status"
    ),
    printcolumn(
        name = "Reason",
        type_ = "string",
        json_path = ".status.conditions[?(@.type=='Ready')].reason"
    ),
    printcolumn(name = "Secret", type_ = "string", json_path = ".spec.secretName")
)]
#[serde(rename_all = "camelCase")]
pub struct KmipSyncedSecretSpec {
    /// The KmipConnection of this namespace to use.
    #[schemars(length(min = 1, max = 253))]
    pub connection: String,
    /// The Secret to write, in this namespace. It is made, belongs to this
    /// resource and goes with it: one that exists already is not touched.
    #[schemars(length(min = 1, max = 253))]
    #[x_kube(validation = Rule::new("self == oldSelf").message("the Secret cannot change: declare another"))]
    pub secret_name: String,
    /// What the Secret has, all of it.
    #[schemars(length(min = 1, max = 64))]
    #[x_kube(merge_strategy = ListMerge::Map(vec!["key".into()]))]
    pub data: Vec<Datum>,
    /// How often the KMS is asked again, in seconds.
    #[serde(default = "refresh")]
    #[schemars(range(min = 10))]
    pub refresh_seconds: u32,
}

/// Where a key of the Secret came from.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Origin {
    /// The key of the Secret.
    pub key: String,
    /// The *Unique Identifier* of the object whose bytes it has.
    pub unique_identifier: String,
}

/// What the operator last did with the Secret. Never a value, nor anything
/// computed from one.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SyncedSecretStatus {
    /// The object each key of the Secret has now.
    #[serde(default)]
    pub objects: Vec<Origin>,
    /// The `resourceVersion` of the Secret as the operator left it.
    pub secret_resource_version: Option<String>,
    /// When the operator last put the Secret back, because somebody else had
    /// changed or deleted it.
    pub last_drift_time: Option<Time>,
    /// `Ready`: whether the Secret has what the KMS has, and why not.
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

/// The three CRDs, as YAML.
pub fn crds() -> String {
    let crds: [CustomResourceDefinition; 3] = [
        KmipConnection::crd(),
        KmipObject::crd(),
        KmipSyncedSecret::crd(),
    ];
    let mut text =
        String::from("# Made from src/api.rs by `kmipkit-kubernetes crds`: do not edit.\n");
    for crd in crds {
        text.push_str("---\n");
        let yaml = serde_saphyr::to_string(&crd).expect("a CRD is YAML");
        // Kubernetes knows no unsigned format, and `kubectl apply` warns of each.
        for line in yaml
            .lines()
            .filter(|line| !line.trim().starts_with("format: uint"))
        {
            text.push_str(line);
            text.push('\n');
        }
    }
    text
}
