//! A small central server of policies (decision 0036, point 5): it reads
//! the policies from a folder of its own, answers the stores that read
//! them over KMIP (*Locate*, *Get Attributes*, *Get*), and pushes every
//! new version (*Put*) to the stores that hand it their turn (*Set
//! Endpoint Role*), keeping what each answered.

mod checks;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::{Attribute, Digest, Name};
use kmipkit::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::protocol::operations::{
    AttributeReference, DiscoverVersionsRequest, DiscoverVersionsResponse, GetAttributesRequest,
    GetAttributesResponse, GetRequest, GetResponse, LocateRequest, LocateResponse, NotifyRequest,
    Payload, ProtocolVersion, PutRequest, QueryRequest, QueryResponse, SetEndpointRoleRequest,
    SetEndpointRoleResponse,
};
use kmipkit::s2c::{Refusal, default_message_extensions};
use kmipkit::spec::{
    BatchErrorContinuationOption, EndpointRole, HashingAlgorithm, Mask as _, ObjectClassMask,
    ObjectType, Operation, PutFunction, QueryFunction, ResultReason, ResultStatus,
    StorageStatusMask,
};
use kmipkit::transport::listener::{self, Connection, Listener, ListenerConfig};
use kmipkit::transport::{self, Responder, Transport};
use kmipkit::ttlv::{self, Limits};
use kmipkit::{Client, Error, Secret, Version};

use crate::LOG_TARGET;
use crate::admin;
use crate::clients::Clients;
use crate::policy::Policy;
use crate::signature::TrustedKey;
use crate::store::{NO_DIGEST, hex, or_default, sha256};
use crate::yaml::MAX_BYTES;

use checks::{Asked, Question};
pub use checks::{CheckAnswer, check_with_server};

/// The *Opaque Data Type* of the policies the server gives: a value of the
/// extension range, which is all the specification leaves for it.
pub const POLICY_DATA_TYPE: u32 = 0x8000_0001;

/// How often [`CentralServer`] reads its folder, unless told otherwise
/// ([`CentralBuilder::every`]): every second.
pub const DEFAULT_EVERY: Duration = Duration::from_secs(1);

/// How often [`CentralServer`] asks each store that listens whether it is
/// still there, unless told otherwise ([`CentralBuilder::ping_every`]):
/// every 10 seconds, well within the 30 seconds a client waits by default.
pub const DEFAULT_PING: Duration = Duration::from_secs(10);

/// How many reports of connections that ended [`CentralServer::clients`]
/// keeps; the oldest go first.
pub const ENDED_KEPT: usize = 256;

/// How many TLS handshakes [`CentralServer`] makes at once, unless told
/// otherwise ([`CentralBuilder::handshakes`]): each on a thread of its own,
/// for at most the [`DEFAULT_HANDSHAKE_TIMEOUT`].
pub const DEFAULT_HANDSHAKES: usize = 64;

/// How many of those may come from one address, unless told otherwise
/// ([`CentralBuilder::handshakes_per_address`]): one machine cannot take
/// them all. Of IPv6, one address is its network of 64 bits, since a machine
/// may use any address of its own.
pub const DEFAULT_HANDSHAKES_PER_ADDRESS: usize = 8;

/// How long a TLS handshake may take, all told, unless told otherwise
/// ([`CentralBuilder::handshake_timeout`]): past it, the connection is
/// closed, however its bytes were spread.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The file of the assignments, in the folder of the policies, unless told
/// otherwise ([`CentralBuilder::clients`]).
pub const CLIENTS_FILE: &str = "clients.yaml";

/// The server's own folder, in the folder of the policies, unless told
/// otherwise ([`CentralBuilder::state`]).
pub const STATE_FOLDER: &str = ".state";

/// The file of what the server knows now, in its state folder, rewritten
/// within a second of each change ([`CentralServer::status`]).
pub const STATUS_FILE: &str = "status.json";

/// How many connections [`CentralServer`] keeps open at once, unless told
/// otherwise ([`CentralBuilder::max_connections`]): two for each program
/// that listens. Past it, new connections wait to be accepted.
pub const DEFAULT_MAX_CONNECTIONS: usize = 2048;

/// The operations the server answers.
const OPERATIONS: [Operation; 6] = [
    Operation::DiscoverVersions,
    Operation::Query,
    Operation::Locate,
    Operation::GetAttributes,
    Operation::Get,
    Operation::SetEndpointRole,
];

/// A version of a policy, as the server gives it.
#[derive(Clone)]
struct Published {
    name: String,
    serial: u64,
    deprecated: bool,
    /// Its *Unique Identifier*: the name and the start of its SHA-256, so
    /// that each version is an object of its own.
    id: String,
    text: Arc<Vec<u8>>,
    digest: [u8; 32],
    /// When it was read, in seconds since 1970: its *Last Change Date*.
    changed: i64,
}

impl Published {
    fn attributes(&self) -> Vec<Attribute> {
        vec![
            Attribute::Name(Name::new(self.name.clone())),
            Attribute::ObjectType(ObjectType::OpaqueObject.into()),
            Attribute::Digest(Digest {
                hashing_algorithm: HashingAlgorithm::Sha256.into(),
                digest_value: Some(self.digest.to_vec()),
                key_format_type: None,
            }),
            Attribute::LastChangeDate(self.changed),
        ]
    }

    fn object(&self) -> ManagedObject {
        ManagedObject::OpaqueObject(OpaqueObject {
            opaque_data_type: POLICY_DATA_TYPE,
            opaque_data_value: Secret::new(self.text.to_vec()),
        })
    }
}

/// What a store answered when it was sent a version of a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    /// It is in force there.
    Applied,
    /// The store refused it: invalid, not signed, older than the version in
    /// force, or below its floor. Why, in its words.
    Refused(String),
    /// It could not be sent, or the answer read: the connection ended.
    Failed(String),
    /// The store was told the policy is no longer given, and keeps it:
    /// with signatures, only a signed deprecation takes a policy away; or its
    /// other policies do not go together without it. Why, in its words.
    Kept(String),
}

/// The last version of a policy sent to a store, and its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Delivery {
    /// The policy's name.
    pub policy: String,
    /// The *Unique Identifier* of the version sent.
    pub object: String,
    /// What the store answered.
    pub answer: Answer,
}

/// What the server knows of a connection: who opened it, whether it is
/// still open, and what was sent on it and answered.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientReport {
    /// The connection's number, from 1, in the order they were accepted.
    pub number: u64,
    /// The subject of the client's certificate (`CN=payments, O=Example`).
    pub identity: String,
    /// Its address.
    pub address: Option<SocketAddr>,
    /// The connection is open.
    pub connected: bool,
    /// The client handed the server its turn: new versions are pushed.
    pub listening: bool,
    /// The policies `clients.yaml` gives it, by the Common Name of its
    /// certificate; `None` if no line matches it: it is refused (*Permission
    /// Denied*).
    pub policies: Option<Vec<String>>,
    /// The last version of each policy sent, and the answer.
    pub deliveries: Vec<Delivery>,
}

impl ClientReport {
    /// As JSON: what the C library gives its callers. Its format is in
    /// `kmipkit_agility.h`: a key may be added, not changed.
    pub fn to_json(&self) -> String {
        let deliveries: Vec<serde_json::Value> = self
            .deliveries
            .iter()
            .map(|delivery| {
                let (answer, why) = match &delivery.answer {
                    Answer::Applied => ("applied", None),
                    Answer::Refused(why) => ("refused", Some(why)),
                    Answer::Failed(why) => ("failed", Some(why)),
                    Answer::Kept(why) => ("kept", Some(why)),
                };
                serde_json::json!({
                    "policy": delivery.policy,
                    "object": delivery.object,
                    "answer": answer,
                    "why": why,
                })
            })
            .collect();
        serde_json::json!({
            "number": self.number,
            "identity": self.identity,
            "address": self.address.map(|address| address.to_string()),
            "connected": self.connected,
            "listening": self.listening,
            "policies": self.policies,
            "deliveries": deliveries,
        })
        .to_string()
    }
}

/// What a connection that listens is told to do.
enum Order {
    /// Send the version in force of this policy.
    Push(String),
    /// The policy is no longer given to it: tell it (*Notify*).
    Withdraw(String),
    /// Ask whether its KMSs can make the keys of a policy.
    Check(Question),
}

struct Entry {
    report: ClientReport,
    /// The Common Name of its certificate.
    cn: Option<String>,
    orders: Option<Sender<Order>>,
    /// It listened, once.
    listened: bool,
    /// When it connected, or, once it ended, when it ended.
    since: i64,
}

/// What the handshakes of a machine are counted by: its IPv4 address, or its
/// network of 64 bits of IPv6, where it may have any address it wants.
fn counted_by(address: SocketAddr) -> IpAddr {
    match address.ip().to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((ip.to_bits() >> 64 << 64).into()),
        ip => ip,
    }
}

/// The TLS handshakes under way: in all, and from each address.
#[derive(Default)]
struct Handshaking {
    all: usize,
    by_address: HashMap<IpAddr, usize>,
}

struct State {
    folder: PathBuf,
    clients_path: PathBuf,
    /// The server's own folder: the history, the journal, the status.
    state: PathBuf,
    /// The last version published of each policy, as the journal says.
    journal: Mutex<admin::Published>,
    /// What is wrong now, by file or policy, as it was logged.
    problems: Mutex<BTreeMap<String, String>>,
    /// The assignments in force: the last valid `clients.yaml`.
    clients: Mutex<Arc<Clients>>,
    handshaking: Mutex<Handshaking>,
    /// At most this many at once, and this many from one address.
    handshakes: (usize, usize),
    trusted: Vec<TrustedKey>,
    ping: Duration,
    policies: Mutex<HashMap<String, Published>>,
    /// The versions replaced last, still answered to *Get* and *Get
    /// Attributes* (not to *Locate*): a store that located one just before
    /// a new version was published still reads it.
    retired: Mutex<Vec<Published>>,
    /// Why each file was last left out (the SHA-256 of an invalid text, or
    /// the error reading it): logged once.
    rejected: Mutex<HashMap<String, String>>,
    /// Held while the folder is read and what changed pushed: one at a time.
    reading: Mutex<()>,
    entries: Mutex<Vec<Entry>>,
    accepted: AtomicU64,
    /// The connections open now.
    open: AtomicUsize,
    stopped: AtomicBool,
    /// The most connections open at once ([`CentralBuilder::max_connections`]).
    max_connections: usize,
}

/// How many replaced versions of each policy are still answered.
const RETIRED_KEPT: usize = 2;

/// The assignments replaced, and those in force now.
type Reassigned = (Arc<Clients>, Arc<Clients>);

/// The key of `clients.yaml` among the files left out.
const CLIENTS_KEY: &str = "\0clients";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The identifier of the version of `name` whose bytes have this `digest`.
fn version_id(name: &str, digest: &[u8; 32]) -> String {
    format!("{name}-{}", hex(&digest[..8]))
}

impl State {
    /// Reads the folder, publishes what changed and is valid, and pushes
    /// it. Returns the names of the policies with a new version.
    fn publish(&self) -> Vec<String> {
        let reading = lock(&self.reading);
        let changed = self.read_folder();
        match self.read_clients() {
            Ok(Some((old, new))) => {
                log::info!(target: LOG_TARGET, "{}: new assignments in force", self.clients_path.display());
                self.reassign(&old, &new);
            }
            Ok(None) => {}
            Err(why) => self.left_out(CLIENTS_KEY, why.clone(), || {
                format!("{why}; the assignments in force stay")
            }),
        }
        self.push(&changed);
        drop(reading);
        changed
    }

    /// The policies `clients.yaml` gives the program `cn`.
    fn assigned(&self, cn: Option<&str>) -> Option<Vec<String>> {
        lock(&self.clients).policies_of(cn).map(<[String]>::to_vec)
    }

    /// Reads `clients.yaml`; if it is valid, names only policies that are
    /// published, and is new, puts it in force and returns the assignments it
    /// replaces and itself. A file that cannot be published is not enough: a
    /// program would be told to stop applying the policies it has, and be
    /// given nothing in their place.
    fn read_clients(&self) -> Result<Option<Reassigned>, String> {
        // A policy published stays nameable when its file is gone or
        // wrong: the history publishes it.
        let published: Vec<String> = lock(&self.policies).keys().cloned().collect();
        let clients = self.load_clients(&published)?;
        self.mended(CLIENTS_KEY);
        let mut current = lock(&self.clients);
        if **current == clients {
            return Ok(None);
        }
        let new = Arc::new(clients);
        let old = std::mem::replace(&mut *current, Arc::clone(&new));
        Ok(Some((old, new)))
    }

    /// `clients.yaml`, if it is valid and names only policies of `known`.
    fn load_clients(&self, known: &[String]) -> Result<Clients, String> {
        let path = self.clients_path.display();
        let text = crate::folder::read_text(&self.clients_path, MAX_BYTES)
            .map_err(|error| format!("{path}: {error}"))?;
        let clients = Clients::from_yaml(&text).map_err(|problem| format!("{path}: {problem}"))?;
        let mut unknown: Vec<&str> = clients.names().into_iter().collect();
        unknown.retain(|name| !known.iter().any(|known| known == name));
        if !unknown.is_empty() {
            return Err(format!(
                "{path} names policies no valid file says: {}",
                unknown.join(", ")
            ));
        }
        Ok(clients)
    }

    /// The files of the folder that may hold a policy: not `clients.yaml`.
    fn files(&self) -> Result<Vec<crate::folder::File>, String> {
        let mut files = crate::folder::files(&self.folder)?;
        let assignments = std::fs::canonicalize(&self.clients_path).ok();
        files.retain(|file| {
            file.path != self.clients_path
                && (assignments.is_none() || std::fs::canonicalize(&file.path).ok() != assignments)
        });
        Ok(files)
    }

    /// Tells each connection that listens what `new` gives it that `old`
    /// did not, and what it no longer gives.
    fn reassign(&self, old: &Clients, new: &Clients) {
        for entry in lock(&self.entries).iter_mut() {
            let cn = entry.cn.as_deref();
            let after = new.policies_of(cn);
            entry.report.policies = after.map(<[String]>::to_vec);
            let (Some(orders), true) = (&entry.orders, entry.report.connected) else {
                continue;
            };
            let before = old.policies_of(cn).unwrap_or_default();
            let after = after.unwrap_or_default();
            for name in after.iter().filter(|name| !before.contains(name)) {
                let _ = orders.send(Order::Push(name.clone()));
            }
            for name in before.iter().filter(|name| !after.contains(name)) {
                let _ = orders.send(Order::Withdraw(name.clone()));
            }
        }
    }

    /// Logs `why` for `name`, unless it is what was logged last.
    fn left_out(&self, name: &str, why: String, line: impl FnOnce() -> String) {
        let mut rejected = lock(&self.rejected);
        if rejected.get(name) != Some(&why) {
            let line = line();
            log::warn!(target: LOG_TARGET, "{line}");
            lock(&self.problems).insert(name.to_string(), line);
            rejected.insert(name.to_string(), why);
        }
    }

    /// `name` is right again: no longer among the problems.
    fn mended(&self, name: &str) {
        lock(&self.rejected).remove(name);
        lock(&self.problems).remove(name);
    }

    /// Reads the folder and publishes each valid new version. Returns
    /// the names of those.
    fn read_folder(&self) -> Vec<String> {
        let files = match self.files() {
            Ok(files) => files,
            Err(error) => {
                log::warn!(target: LOG_TARGET, "{error}; the policies published stay");
                return Vec::new();
            }
        };
        // A file that says a name now, or is gone, is no longer a problem;
        // one that still says none stays one, logged once. The key of
        // clients.yaml is `read_clients`'.
        let unnamed: Vec<String> = files
            .iter()
            .filter(|file| file.name.is_err())
            .map(|file| format!("\0{}", file.path.display()))
            .collect();
        let owned =
            |key: &String| !key.starts_with('\0') || key == CLIENTS_KEY || unnamed.contains(key);
        lock(&self.rejected).retain(|key, _| owned(key));
        lock(&self.problems).retain(|key, _| owned(key));
        let mut named: BTreeMap<&str, Vec<&crate::folder::File>> = BTreeMap::new();
        for file in &files {
            match &file.name {
                Ok(name) => named.entry(name).or_default().push(file),
                Err(why) => {
                    // Keyed by its path: it says no name.
                    let path = file.path.display();
                    self.left_out(&format!("\0{path}"), why.clone(), || {
                        format!("{path}: {why}; left out")
                    });
                }
            }
        }
        let seen: Vec<String> = named.keys().map(ToString::to_string).collect();
        let mut changed = Vec::new();
        for (name, files) in named {
            if let [file] = files[..] {
                if let Some(published) = self.read_policy(name, &file.path, &file.bytes) {
                    changed.push(published.name.clone());
                    // Both under one lock: a client never finds neither.
                    let mut policies = lock(&self.policies);
                    let replaced = policies.insert(name.to_string(), published);
                    self.retire(replaced);
                }
                continue;
            }
            let paths: Vec<String> = files
                .iter()
                .map(|file| file.path.display().to_string())
                .collect();
            let why = format!(
                "{} files say name: {name}, {}; neither is published",
                files.len(),
                paths.join(", ")
            );
            let kept = if lock(&self.policies).contains_key(name) {
                "; the version published stays"
            } else {
                ""
            };
            self.left_out(name, why.clone(), || {
                format!("policy {name:?}: {why}{kept}")
            });
        }
        // A file gone takes nothing away from a program: what the
        // assignments in force name stays published.
        let named: Vec<String> = {
            let clients = Arc::clone(&lock(&self.clients));
            clients
                .names()
                .into_iter()
                .map(ToString::to_string)
                .collect()
        };
        // Nor does a restart while a file cannot be published (wrong, older,
        // two of one name, gone): the version published last, from the
        // history, is published again.
        let missing: Vec<(String, u64, String)> = {
            let policies = lock(&self.policies);
            lock(&self.journal)
                .iter()
                .filter(|(name, _)| {
                    !policies.contains_key(*name) && (seen.contains(*name) || named.contains(*name))
                })
                .map(|(name, (serial, id))| (name.clone(), *serial, id.clone()))
                .collect()
        };
        for (name, serial, id) in missing {
            if let Some(published) = self.kept_in_history(&name, serial, &id) {
                lock(&self.policies).insert(name, published);
            }
        }
        lock(&self.policies).retain(|name, published| {
            let given = seen.contains(name) || named.contains(name);
            if !given {
                log::info!(target: LOG_TARGET, "policy {name:?}: its file is gone; no program is given it");
                self.retire(Some(published.clone()));
            }
            given
        });
        changed
    }

    /// The policies [`read_folder`](State::read_folder) would publish if the
    /// assignments name them: those of the files, those of the history
    /// without one, and why not each of the other files. It publishes and
    /// writes nothing.
    fn publishable(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut named: BTreeMap<String, Result<(), String>> = BTreeMap::new();
        for file in self.files().unwrap_or_default() {
            let Ok(name) = file.name else {
                continue;
            };
            let path = file.path.display();
            let read = match named.contains_key(&name) {
                true => Err(format!("policy {name:?}: more than one file says it")),
                false => self
                    .readable(&name, &file.bytes)
                    .map(drop)
                    .map_err(|why| format!("policy {name:?}: {path}: {why}")),
            };
            named.insert(name, read);
        }
        let journal = lock(&self.journal).clone();
        let mut history = Vec::new();
        for (name, (serial, id)) in &journal {
            let read = named.get_mut(name);
            if matches!(read, Some(Ok(()))) || self.in_history(name, *serial, id).is_err() {
                continue;
            }
            match read {
                Some(read) => *read = Ok(()),
                None => history.push(name.clone()),
            }
        }
        let (mut names, mut wrong) = (Vec::new(), Vec::new());
        for (name, read) in named {
            match read {
                Ok(()) => names.push(name),
                Err(why) => wrong.push(why),
            }
        }
        (names, history, wrong)
    }

    /// The policy `name` in the `bytes` of a file, if it may be published.
    fn readable(&self, name: &str, bytes: &[u8]) -> Result<Policy, String> {
        if bytes.len() > MAX_BYTES {
            return Err(format!("over {MAX_BYTES} bytes"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8 text".to_string())?;
        let policy = self.check(name, text)?;
        self.later(name, &version_id(name, &sha256(bytes)?), policy)
    }

    /// The version `id` of `name`, as the history keeps it, if it is
    /// still valid.
    fn in_history(&self, name: &str, serial: u64, id: &str) -> Result<Published, String> {
        let bytes = std::fs::read(admin::kept(&self.state, name, serial, id))
            .map_err(|error| error.to_string())?;
        let digest = sha256(&bytes)?;
        if version_id(name, &digest) != id {
            return Err("it is not the version the journal says".into());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "not UTF-8 text".to_string())?;
        let policy = self.check(name, text)?;
        Ok(Published {
            name: name.to_string(),
            serial,
            deprecated: policy.deprecated(),
            id: id.to_string(),
            digest,
            text: Arc::new(bytes),
            changed: now(),
        })
    }

    /// [`in_history`](State::in_history), to publish it again: logged.
    fn kept_in_history(&self, name: &str, serial: u64, id: &str) -> Option<Published> {
        let path = admin::kept(&self.state, name, serial, id);
        match self.in_history(name, serial, id) {
            Ok(published) => {
                log::warn!(target: LOG_TARGET, "policy {name:?}: no file can be published; version {id} (serial {serial}), the last published, is published again from {}", path.display());
                Some(published)
            }
            Err(why) => {
                log::error!(target: LOG_TARGET, "policy {name:?}: version {id}, the last published, cannot be published again from {}: {why}", path.display());
                None
            }
        }
    }

    /// Keeps `replaced` answerable for a while.
    fn retire(&self, replaced: Option<Published>) {
        let Some(replaced) = replaced else {
            return;
        };
        let mut retired = lock(&self.retired);
        retired.push(replaced);
        let name = retired.last().map(|last| last.name.clone());
        let same = retired
            .iter()
            .filter(|published| Some(&published.name) == name.as_ref())
            .count();
        if same > RETIRED_KEPT
            && let Some(oldest) = retired
                .iter()
                .position(|published| Some(&published.name) == name.as_ref())
        {
            retired.remove(oldest);
        }
    }

    /// The policy `name` in the file `path`, if it is a valid new version:
    /// kept in the history and the journal, then returned.
    fn read_policy(&self, name: &str, path: &Path, bytes: &[u8]) -> Option<Published> {
        let digest = match sha256(bytes) {
            Ok(digest) => digest,
            Err(why) => {
                self.left_out(name, why.clone(), || {
                    format!("policy {name:?}: {}: {why}; not published", path.display())
                });
                return None;
            }
        };
        if lock(&self.policies)
            .get(name)
            .is_some_and(|published| published.digest == digest)
        {
            self.mended(name);
            return None;
        }
        if lock(&self.rejected).get(name) == Some(&hex(&digest)) {
            return None;
        }
        let id = version_id(name, &digest);
        let policy = match self.readable(name, bytes) {
            Ok(policy) => policy,
            Err(why) => {
                let kept = if lock(&self.policies).contains_key(name) {
                    "; the version published stays"
                } else {
                    ""
                };
                let line = format!(
                    "policy {name:?}: {}: {why}; not published{kept}",
                    path.display()
                );
                log::warn!(target: LOG_TARGET, "{line}");
                lock(&self.problems).insert(name.to_string(), line);
                // Tried again, if what failed was not the file.
                if !why.contains(NO_DIGEST) {
                    lock(&self.rejected).insert(name.to_string(), hex(&digest));
                }
                return None;
            }
        };
        let published = Published {
            name: name.to_string(),
            serial: policy.serial(),
            deprecated: policy.deprecated(),
            id,
            text: Arc::new(bytes.to_vec()),
            digest,
            changed: now(),
        };
        let known = lock(&self.journal)
            .get(name)
            .is_some_and(|(_, version)| *version == published.id);
        if !known {
            let entry = admin::Entry {
                time: published.changed,
                policy: name,
                version: &published.id,
                serial: published.serial,
                deprecated: published.deprecated,
                file: path,
                text: bytes,
            };
            // Not published until it is kept: after a restart, an older one
            // could take its place. Tried again at each reading.
            if let Err(error) = admin::record(&self.state, &entry) {
                let why = format!(
                    "version {} could not be kept in {}: {error}",
                    published.id,
                    self.state.display()
                );
                self.left_out(name, why.clone(), || {
                    format!("policy {name:?}: {why}; not published")
                });
                return None;
            }
            lock(&self.journal).insert(name.to_string(), (published.serial, published.id.clone()));
        }
        self.mended(name);
        let what = if published.deprecated {
            "deprecated"
        } else {
            "in force"
        };
        log::info!(target: LOG_TARGET, "policy {name:?}: version {} (serial {}) published, {what}", published.id, published.serial);
        Some(published)
    }

    /// Whether `text` is a valid policy named `name`, signed if the server
    /// asks for signatures.
    fn check(&self, name: &str, text: &str) -> Result<Policy, String> {
        let policy = if self.trusted.is_empty() {
            Policy::from_yaml(text)
        } else {
            Policy::from_signed_yaml(text, &self.trusted)
        }
        .map_err(|error| error.to_string())?;
        if policy.name() != name {
            return Err(format!("the policy is named {:?} inside", policy.name()));
        }
        Ok(policy)
    }

    /// `policy`, the version `id`, unless its serial is below that of the
    /// version published last (or, with signatures, the same): an old
    /// file put back by mistake is not published, across restarts too.
    fn later(&self, name: &str, id: &str, policy: Policy) -> Result<Policy, String> {
        if let Some((serial, version)) = lock(&self.journal).get(name)
            && version != id
            && (policy.serial() < *serial
                || (!self.trusted.is_empty() && policy.serial() == *serial))
        {
            return Err(format!(
                "serial {} is not above {serial}, that of the version published last ({version})",
                policy.serial()
            ));
        }
        Ok(policy)
    }

    /// Tells every connection that listens to send the new version of
    /// `names`.
    fn push(&self, names: &[String]) {
        for entry in lock(&self.entries).iter() {
            if let Some(orders) = &entry.orders {
                for name in names {
                    let _ = orders.send(Order::Push(name.clone()));
                }
            }
        }
    }

    fn update(&self, number: u64, change: impl FnOnce(&mut Entry)) {
        if let Some(entry) = lock(&self.entries)
            .iter_mut()
            .find(|entry| entry.report.number == number)
        {
            change(entry);
        }
    }

    /// The connection `number` ended: its report is kept, and the oldest
    /// reports of ended connections beyond [`ENDED_KEPT`] go.
    fn ended(&self, number: u64) {
        self.open.fetch_sub(1, Ordering::SeqCst);
        let mut clients = lock(&self.entries);
        if let Some(entry) = clients
            .iter_mut()
            .find(|entry| entry.report.number == number)
        {
            entry.report.connected = false;
            entry.report.listening = false;
            entry.orders = None;
            entry.since = now();
        }
        let ended = clients
            .iter()
            .filter(|entry| !entry.report.connected)
            .count();
        let mut extra = ended.saturating_sub(ENDED_KEPT);
        clients.retain(|entry| {
            let drop = extra > 0 && !entry.report.connected;
            if drop {
                extra -= 1;
            }
            !drop
        });
    }
}

/// How a [`CentralServer`] is made: [`CentralServer::builder`].
#[must_use]
pub struct CentralBuilder {
    folder: PathBuf,
    listener: ListenerConfig,
    address: String,
    every: Duration,
    ping: Duration,
    trusted: Vec<TrustedKey>,
    clients: Option<PathBuf>,
    state: Option<PathBuf>,
    handshakes: usize,
    handshakes_per_address: usize,
    handshake_timeout: Duration,
    max_connections: usize,
}

impl std::fmt::Debug for CentralBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CentralBuilder")
            .field("folder", &self.folder)
            .field("address", &self.address)
            .field("every", &self.every)
            .field("ping", &self.ping)
            .field("signed", &!self.trusted.is_empty())
            .field("clients", &self.clients)
            .field("state", &self.state)
            .field("handshakes", &self.handshakes)
            .field("handshakes_per_address", &self.handshakes_per_address)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("max_connections", &self.max_connections)
            .finish_non_exhaustive()
    }
}

impl CentralBuilder {
    /// The address to listen on: `0.0.0.0:5696`, KMIP's port on every
    /// interface, by default.
    pub fn address(mut self, address: impl Into<String>) -> CentralBuilder {
        self.address = address.into();
        self
    }

    /// How often the folder is read ([`DEFAULT_EVERY`] by default, and with
    /// zero; at least [`SHORTEST_INTERVAL`](crate::SHORTEST_INTERVAL)).
    pub fn every(mut self, interval: Duration) -> CentralBuilder {
        self.every = or_default(interval, DEFAULT_EVERY).max(crate::SHORTEST_INTERVAL);
        self
    }

    /// How often each store that listens is asked whether it is still
    /// there (*Query*), when nothing else was sent to it ([`DEFAULT_PING`]
    /// by default, and with zero). Keep it well under the time the stores' clients wait
    /// for a request (their timeout, 30 seconds by default): a store that
    /// hears nothing for longer opens its connection again. It is at
    /// least [`SHORTEST_INTERVAL`](crate::SHORTEST_INTERVAL).
    pub fn ping_every(mut self, interval: Duration) -> CentralBuilder {
        self.ping = or_default(interval, DEFAULT_PING).max(crate::SHORTEST_INTERVAL);
        self
    }

    /// Publishes only policies signed with the private key of `key`, or of
    /// another key given here; a file that is not is logged and left out.
    /// The stores check signatures themselves ([`StoreBuilder::signed_by`](crate::StoreBuilder::signed_by)):
    /// this only spares them versions they would refuse.
    pub fn signed_by(mut self, key: TrustedKey) -> CentralBuilder {
        self.trusted.push(key);
        self
    }

    /// The file of the assignments: which policies each program is given,
    /// by the Common Name of its certificate
    /// ([its format](https://github.com/garaguv/KMIPKit/blob/main/docs/agility/clients-format.md)).
    /// [`CLIENTS_FILE`] in the folder by default. Required: without a
    /// valid one the server does not start; one that becomes invalid is
    /// logged, and the last valid one stays in force.
    pub fn clients(mut self, path: impl Into<PathBuf>) -> CentralBuilder {
        self.clients = Some(path.into());
        self
    }

    /// The server's own folder, where it keeps every version it published
    /// (`history/`), a line for each (`journal.jsonl`), and what it knows
    /// now (`status.json`). [`STATE_FOLDER`] in the folder of the policies
    /// by default; a folder of policies that cannot be written (a
    /// Kubernetes ConfigMap) needs another. The server never writes in the
    /// folder of the policies, and does not start if it cannot write here.
    pub fn state(mut self, path: impl Into<PathBuf>) -> CentralBuilder {
        self.state = Some(path.into());
        self
    }

    /// How many TLS handshakes are made at once ([`DEFAULT_HANDSHAKES`] by
    /// default, and with zero), each on a thread of its own, for at most the
    /// [`handshake_timeout`](CentralBuilder::handshake_timeout). A
    /// connection past it is closed at once.
    pub fn handshakes(mut self, handshakes: usize) -> CentralBuilder {
        self.handshakes = or_default(handshakes, DEFAULT_HANDSHAKES);
        self
    }

    /// How many of those may come from one address
    /// ([`DEFAULT_HANDSHAKES_PER_ADDRESS`] by default, and with zero).
    pub fn handshakes_per_address(mut self, handshakes: usize) -> CentralBuilder {
        self.handshakes_per_address = or_default(handshakes, DEFAULT_HANDSHAKES_PER_ADDRESS);
        self
    }

    /// How long a TLS handshake may take, all told
    /// ([`DEFAULT_HANDSHAKE_TIMEOUT`] by default, and with zero): it is the listener's
    /// [`handshake_timeout`](ListenerConfig::handshake_timeout).
    pub fn handshake_timeout(mut self, timeout: Duration) -> CentralBuilder {
        self.handshake_timeout = or_default(timeout, DEFAULT_HANDSHAKE_TIMEOUT);
        self
    }

    /// How many connections are kept open at once
    /// ([`DEFAULT_MAX_CONNECTIONS`] by default, and with zero): past it, new
    /// ones wait to be accepted until one ends. Each program that listens
    /// keeps two open; the system's limit of open files must allow them
    /// (`ulimit -n` on Linux and macOS).
    pub fn max_connections(mut self, connections: usize) -> CentralBuilder {
        self.max_connections = or_default(connections, DEFAULT_MAX_CONNECTIONS);
        self
    }

    /// Reads the folder and the assignments, listens, and starts serving,
    /// on threads of its own. Fails if the assignments are missing or
    /// invalid ([`transport::Error::Configuration`]), the address cannot be
    /// listened on, or the listener's certificates cannot be read. The
    /// listener must carry TTLV straight over TLS, its default: over HTTPS
    /// the server cannot send requests. A listener that does not ask for
    /// the clients' certificates (`insecure_accept_anyone`) is refused:
    /// whom a policy is given to is told by them.
    pub fn start(self) -> Result<CentralServer, transport::Error> {
        if !self.listener.verifies_clients() {
            return Err(transport::Error::Configuration(
                "a central server of policies asks every client for its certificate: a listener that accepts anyone (insecure_accept_anyone) is refused".into(),
            ));
        }
        let clients_path = self
            .clients
            .unwrap_or_else(|| self.folder.join(CLIENTS_FILE));
        let state_path = self.state.unwrap_or_else(|| self.folder.join(STATE_FOLDER));
        let journal = [admin::HISTORY, checks::FOLDER]
            .iter()
            .try_for_each(|folder| std::fs::create_dir_all(state_path.join(folder)))
            .map_err(|error| error.to_string())
            .and_then(|()| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(state_path.join(admin::JOURNAL))
                    .map_err(|error| error.to_string())
            })
            .and_then(|_| admin::read_journal(&state_path, true))
            .map_err(|why| {
                transport::Error::Configuration(format!(
                    "the state folder {} cannot be used: {why}; give one the server can write (--state)",
                    state_path.display()
                ))
            })?;
        let state = Arc::new(State {
            state: state_path,
            journal: Mutex::new(journal),
            problems: Mutex::new(BTreeMap::new()),
            clients_path,
            clients: Mutex::new(Arc::new(Clients::default())),
            handshaking: Mutex::new(Handshaking::default()),
            handshakes: (self.handshakes, self.handshakes_per_address),
            folder: self.folder,
            trusted: self.trusted,
            ping: self.ping,
            policies: Mutex::new(HashMap::new()),
            retired: Mutex::new(Vec::new()),
            rejected: Mutex::new(HashMap::new()),
            reading: Mutex::new(()),
            entries: Mutex::new(Vec::new()),
            accepted: AtomicU64::new(0),
            open: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
            max_connections: self.max_connections,
        });
        if self.ping >= Duration::from_secs(30) {
            log::warn!(target: LOG_TARGET, "asking every {:?} whether each store is there: a store whose client waits 30 seconds, the default, opens its connection again before", self.ping);
        }
        let invalid = |why: String, names: Vec<String>| {
            transport::Error::Configuration(format!(
                "{why}: the server does not start without valid assignments; the shortest gives every program every policy:\n\nformat: 1\nclients:\n  - cn: \"*\"\n    policies: [{}]\n",
                names.join(", ")
            ))
        };
        // The assignments first: what they name is published again from the
        // history if its file is gone or wrong (0037, point 4).
        let (names, history, wrong) = state.publishable();
        match state.load_clients(&[&names[..], &history].concat()) {
            Ok(clients) => *lock(&state.clients) = Arc::new(clients),
            Err(mut why) => {
                for wrong in wrong {
                    why.push_str(&format!("; {wrong}"));
                }
                return Err(invalid(why, names));
            }
        }
        let address = self
            .address
            .to_socket_addrs()
            .map_err(transport::Error::from)?
            .collect::<Vec<_>>();
        let listener = self
            .listener
            .zero_is_the_default()
            .handshake_timeout(Some(self.handshake_timeout));
        let listener = Arc::new(Listener::bind(&address[..], &listener)?);
        let local = listener.local_addr()?;
        // Only once the server can start: what is published stays in the
        // history, and no other version with its serial is taken.
        state.read_folder();
        if let Err(mut why) = state.read_clients() {
            for problem in lock(&state.problems).values() {
                why.push_str(&format!("; {problem}"));
            }
            return Err(invalid(why, names));
        }
        let mut threads: Vec<JoinHandle<()>> = vec![{
            let (state, listener) = (Arc::clone(&state), Arc::clone(&listener));
            std::thread::Builder::new()
                .name("kmipkit-agility-central-accept".into())
                .spawn(move || accept(&state, &listener))
                .expect("a thread for the central server")
        }];
        let (stop, stopped) = mpsc::channel::<()>();
        let watching = {
            let state = Arc::clone(&state);
            let every = self.every;
            std::thread::Builder::new()
                .name("kmipkit-agility-central-folder".into())
                .spawn(move || {
                    while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(every) {
                        state.publish();
                    }
                })
                .expect("a thread for the central server")
        };
        threads.push(watching);
        let writing = {
            let state = Arc::clone(&state);
            std::thread::Builder::new()
                .name("kmipkit-agility-central-status".into())
                .spawn(move || {
                    let mut last = String::new();
                    // None: not written yet (a clock that started less than
                    // a second ago has no instant a second back).
                    let mut written: Option<Instant> = None;
                    let mut questions = HashSet::new();
                    while !state.stopped.load(Ordering::SeqCst) {
                        if written.is_none_or(|at| at.elapsed() >= Duration::from_secs(1)) {
                            state.write_status(&mut last);
                            written = Some(Instant::now());
                        }
                        checks::take(&state, &mut questions);
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    state.write_status(&mut last);
                })
                .expect("a thread for the central server")
        };
        threads.push(writing);
        log::info!(target: LOG_TARGET, "central server of policies listening on {local}, policies from {}", state.folder.display());
        Ok(CentralServer {
            state,
            listener: Some(listener),
            local,
            stop: Some(stop),
            threads,
        })
    }
}

/// A small central server of policies (decision 0036, point 5).
///
/// It reads the policies from a folder of its own, each named by the
/// `name:` inside, as [`Source::folder`](crate::Source::folder) reads
/// them, and checks each new version
/// before publishing it; it accepts no policy over the network. A store
/// reads them with [`Source::central`](crate::Source::central) (or
/// [`Source::kmip`](crate::Source::kmip), without the pushes): each policy
/// is an *Opaque Object* named as the policy, each version an object of its
/// own. A store of a [`Source::central`](crate::Source::central) hands the server its turn, and the
/// server sends it every version in force and then each new one (*Put*),
/// and keeps what it answered ([`CentralServer::clients`]).
///
/// Mutual TLS: the server presents the certificate of its
/// [`ListenerConfig`] and accepts only clients whose certificate is signed
/// by one of the authorities given to it. Whoever controls the folder
/// controls the cryptography of every program that listens: sign the
/// policies ([`StoreBuilder::signed_by`](crate::StoreBuilder::signed_by))
/// and give the programs a floor.
///
/// Dropping it (or [`stop`](CentralServer::stop)) stops it.
pub struct CentralServer {
    state: Arc<State>,
    /// Dropped when it stops, which releases the port.
    listener: Option<Arc<Listener>>,
    local: SocketAddr,
    stop: Option<Sender<()>>,
    threads: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for CentralServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CentralServer")
            .field("address", &self.local)
            .field("folder", &self.state.folder)
            .finish_non_exhaustive()
    }
}

impl CentralServer {
    /// A server of the policies in `folder`, listening as `listener` says
    /// (its certificate, and the authorities of the clients' certificates).
    pub fn builder(folder: impl Into<PathBuf>, listener: ListenerConfig) -> CentralBuilder {
        CentralBuilder {
            folder: folder.into(),
            listener,
            address: "0.0.0.0:5696".into(),
            every: DEFAULT_EVERY,
            ping: DEFAULT_PING,
            trusted: Vec::new(),
            clients: None,
            state: None,
            handshakes: DEFAULT_HANDSHAKES,
            handshakes_per_address: DEFAULT_HANDSHAKES_PER_ADDRESS,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }

    /// The address it listens on: with port 0 asked for, the port given.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The names of the policies it gives, and the *Unique Identifier* of
    /// the version of each.
    pub fn policies(&self) -> Vec<(String, String)> {
        let mut policies: Vec<(String, String)> = lock(&self.state.policies)
            .values()
            .map(|published| (published.name.clone(), published.id.clone()))
            .collect();
        policies.sort();
        policies
    }

    /// Reads the folder now, as it is read every [`every`](CentralBuilder::every),
    /// and pushes what changed. Returns the names of the policies with a
    /// new version.
    pub fn refresh(&self) -> Vec<String> {
        self.state.publish()
    }

    /// What it knows now, as its `status.json` says it ([`STATUS_FILE`],
    /// in its state folder, rewritten within a second of each change).
    pub fn status(&self) -> Status {
        self.state.status()
    }

    /// What it knows of each connection: those open, and the last
    /// [`ENDED_KEPT`] that ended.
    pub fn clients(&self) -> Vec<ClientReport> {
        lock(&self.state.entries)
            .iter()
            .map(|entry| entry.report.clone())
            .collect()
    }

    /// Stops listening, releasing the port, and reading the folder. The
    /// connections that listen
    /// are closed; the others are closed when their next request arrives,
    /// unanswered, or when their wait for it ends (the listener's
    /// [`timeout`](ListenerConfig::timeout)). It does not wait for them.
    pub fn stop(&mut self) {
        self.state.stopped.store(true, Ordering::SeqCst);
        if let Some(listener) = &self.listener {
            listener.close();
        }
        drop(self.stop.take());
        for entry in lock(&self.state.entries).iter_mut() {
            entry.orders = None;
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        // The threads that accepted are done: the last holder.
        drop(self.listener.take());
    }
}

impl Drop for CentralServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The thread that accepts connections: each TLS handshake is made on the
/// connection's own thread, within the caps.
fn accept(state: &Arc<State>, listener: &Listener) {
    // After an error other than "nobody connected" (out of open files,
    // say), a pause that grows, and one line in the log per run of them.
    let mut pause = Duration::from_millis(100);
    let mut failing = 0u64;
    loop {
        if state.open.load(Ordering::SeqCst) >= state.max_connections {
            if listener.is_closed() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let incoming = match listener.incoming() {
            Ok(incoming) => incoming,
            Err(error) if listener::is_accept_timeout(&error) => continue,
            Err(transport::Error::ListenerClosed) => break,
            Err(error) => {
                if failing == 0 {
                    log::warn!(target: LOG_TARGET, "connections cannot be accepted: {error}; trying again");
                }
                failing += 1;
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_secs(1));
                continue;
            }
        };
        if failing > 0 {
            log::info!(target: LOG_TARGET, "connections are accepted again, after {failing} failures");
            failing = 0;
            pause = Duration::from_millis(100);
        }
        let address = incoming.peer_addr();
        if !state.start_handshake(address) {
            log::debug!(target: LOG_TARGET, "a connection from {} closed: too many handshakes under way", address.map_or("?".into(), |address| address.to_string()));
            continue;
        }
        state.open.fetch_add(1, Ordering::SeqCst);
        let serving = Arc::clone(state);
        let spawned = std::thread::Builder::new()
            .name("kmipkit-agility-central-handshake".into())
            .spawn(move || {
                let shaken = incoming.handshake();
                serving.end_handshake(address);
                match shaken {
                    Ok(connection) => connected(&serving, connection),
                    Err(error) => {
                        log::debug!(target: LOG_TARGET, "a client was not accepted: {error}");
                        serving.open.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            });
        if let Err(error) = spawned {
            log::error!(target: LOG_TARGET, "no thread for a connection: {error}; closed");
            state.end_handshake(address);
            state.open.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// A client whose handshake ended: it is numbered, reported, and served
/// on this thread.
fn connected(state: &Arc<State>, connection: Connection) {
    let number = state.accepted.fetch_add(1, Ordering::SeqCst) + 1;
    let certificate = connection.peer_certificate();
    let cn = common_name(certificate.as_deref());
    let report = ClientReport {
        number,
        identity: identity(certificate),
        address: connection.peer_addr().ok(),
        connected: true,
        listening: false,
        policies: state.assigned(cn.as_deref()),
        deliveries: Vec::new(),
    };
    log::info!(target: LOG_TARGET, "connection {number} from {:?} ({})", report.identity, report.address.map_or("?".into(), |address| address.to_string()));
    lock(&state.entries).push(Entry {
        report,
        cn: cn.clone(),
        orders: None,
        listened: false,
        since: now(),
    });
    if std::panic::catch_unwind(AssertUnwindSafe(|| {
        serve(state, number, cn.as_deref(), connection);
    }))
    .is_err()
    {
        log::error!(target: LOG_TARGET, "connection {number}: serving it panicked; it is closed");
    }
    state.ended(number);
}

impl State {
    /// Counts a handshake from `address`, unless the caps are reached.
    fn start_handshake(&self, address: Option<SocketAddr>) -> bool {
        let (all, per_address) = self.handshakes;
        let mut handshaking = lock(&self.handshaking);
        let from = address.map(counted_by);
        let here = from.map_or(0, |ip| {
            handshaking.by_address.get(&ip).copied().unwrap_or(0)
        });
        if handshaking.all >= all || here >= per_address {
            return false;
        }
        handshaking.all += 1;
        if let Some(ip) = from {
            *handshaking.by_address.entry(ip).or_default() += 1;
        }
        true
    }

    fn end_handshake(&self, address: Option<SocketAddr>) {
        let mut handshaking = lock(&self.handshaking);
        handshaking.all = handshaking.all.saturating_sub(1);
        if let Some(ip) = address.map(counted_by)
            && let Some(count) = handshaking.by_address.get_mut(&ip)
        {
            *count -= 1;
            if *count == 0 {
                handshaking.by_address.remove(&ip);
            }
        }
    }
}

/// The Common Name of the certificate in DER, if it has one.
fn common_name(certificate: Option<&[u8]>) -> Option<String> {
    let certificate = openssl::x509::X509::from_der(certificate?).ok()?;
    let entry = certificate
        .subject_name()
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()?;
    entry.data().to_string().ok().map(|cn| cn.to_string())
}

/// The subject of the certificate in DER, `CN=..., O=...`.
fn identity(certificate: Option<Vec<u8>>) -> String {
    certificate
        .and_then(|der| openssl::x509::X509::from_der(&der).ok())
        .map(|certificate| {
            certificate
                .subject_name()
                .entries()
                .map(|entry| {
                    let key = entry.object().nid().short_name().unwrap_or("?");
                    let value = entry.data().to_string().unwrap_or_default();
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_else(|| "(no certificate)".into())
}

/// Answers the requests of a connection until it closes or the client
/// hands its turn over; then pushes to it until it is lost.
fn serve(state: &Arc<State>, number: u64, cn: Option<&str>, mut connection: Connection) {
    let limits = connection.limits();
    let version = loop {
        let request = match connection.receive() {
            // It may have the password of a credential, or a key.
            Ok(Some(request)) => Secret::new(request),
            Ok(None) => return,
            Err(error) => {
                log::debug!(target: LOG_TARGET, "connection {number}: {error}");
                return;
            }
        };
        if state.stopped.load(Ordering::SeqCst) {
            return;
        }
        let assigned = state.assigned(cn);
        let (reply, handed, denied) = respond(state, &request, &limits, assigned.as_deref(), cn);
        if let Err(error) = connection.reply(&reply) {
            log::debug!(target: LOG_TARGET, "connection {number}: {error}");
            return;
        }
        if denied {
            log::warn!(target: LOG_TARGET, "connection {number}: CN {:?} has no line in {}: Permission Denied; closed", cn.unwrap_or("(none)"), state.clients_path.display());
            return;
        }
        if let Some(version) = handed {
            break version;
        }
    };
    let (orders, received) = mpsc::channel();
    {
        // Checked under the lock `stop` takes to drop every sender: either
        // this sees the server stopped, or `stop` drops this sender.
        let mut clients = lock(&state.entries);
        if state.stopped.load(Ordering::SeqCst) {
            return;
        }
        if let Some(entry) = clients
            .iter_mut()
            .find(|entry| entry.report.number == number)
        {
            entry.report.listening = true;
            entry.listened = true;
            entry.orders = Some(orders);
        }
    }
    log::info!(target: LOG_TARGET, "connection {number}: the client listens; policies are pushed to it");
    let connection = Reversed(Arc::new(Mutex::new(connection)));
    push(state, number, cn, connection, version, &received);
}

/// The connection of a client that handed its turn over: the server sends
/// the requests now. Shared with the library's client, which sends no
/// *Message Extension*: a check is sent without it.
#[derive(Clone)]
struct Reversed(Arc<Mutex<Connection>>);

impl Transport for Reversed {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let mut connection = lock(&self.0);
        connection.reply(request)?;
        connection.receive()?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the client closed the connection",
            )
            .into()
        })
    }
}

/// Sends every version in force, then each new one, asks what it is told to
/// ask, again until it is answered, and whether the client is there when
/// there is nothing to send, until the connection is lost or the server
/// stops.
fn push(
    state: &State,
    number: u64,
    cn: Option<&str>,
    mut connection: Reversed,
    version: Version,
    orders: &Receiver<Order>,
) {
    let mut client = Client::over(connection.clone(), version);
    let mut sent = Sent::default();
    let mut names = state.assigned(cn).unwrap_or_default();
    names.sort();
    for name in names {
        if !send(state, number, cn, &mut client, &mut sent, &name) {
            return;
        }
    }
    if !send_refused(state, number, cn, &mut client, &mut sent) {
        return;
    }
    // One check at a time, as the store makes them.
    let mut checks: VecDeque<Asked> = VecDeque::new();
    loop {
        checks.retain(Asked::in_time);
        let wait = checks
            .front()
            .map_or(state.ping, |asked| asked.wait().min(state.ping));
        // Orders first: a check never keeps a policy waiting.
        match orders.recv_timeout(wait) {
            Ok(Order::Push(name)) => {
                if !send(state, number, cn, &mut client, &mut sent, &name) {
                    return;
                }
                if !sent.refused.contains(&name)
                    && !send_refused(state, number, cn, &mut client, &mut sent)
                {
                    return;
                }
            }
            Ok(Order::Withdraw(name)) => {
                if !withdraw(state, number, &mut client, &mut sent, &name)
                    || !send_refused(state, number, cn, &mut client, &mut sent)
                {
                    return;
                }
            }
            Ok(Order::Check(question)) => checks.push_back(Asked::new(question)),
            Err(RecvTimeoutError::Timeout)
                if checks.front().is_some_and(|asked| asked.wait().is_zero()) =>
            {
                let named = state.assigned(cn).is_some();
                match checks[0].ask(number, named, &mut connection, version) {
                    Ok(true) => drop(checks.pop_front()),
                    Ok(false) => {}
                    Err(error) => {
                        log::info!(target: LOG_TARGET, "connection {number}: the client did not answer a check: {error}; closed");
                        return;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let query = QueryRequest {
                    query_functions: vec![QueryFunction::QueryOperations.into()],
                    ..Default::default()
                };
                if let Err(error) = client.send(&query) {
                    // A store that is gone refuses it: the connection ends.
                    log::info!(target: LOG_TARGET, "connection {number}: the client did not answer: {error}; closed");
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// What was sent on a connection.
#[derive(Default)]
struct Sent {
    /// The version last sent of each policy.
    versions: HashMap<String, String>,
    /// The policies whose version last sent the client refused.
    refused: Vec<String>,
}

/// Sends again the versions the client refused, once another policy of its
/// set changed: it tries them again then, and the answer says whether they
/// are in force now. Whether the connection is still usable.
fn send_refused(
    state: &State,
    number: u64,
    cn: Option<&str>,
    client: &mut Client,
    sent: &mut Sent,
) -> bool {
    for name in sent.refused.clone() {
        if !send(state, number, cn, client, sent, &name) {
            return false;
        }
    }
    true
}

/// What a client says of itself, cut: it may be as long as a message, and it
/// is kept, logged and written in `status.json`.
fn cut(why: String) -> String {
    why.chars().take(500).collect()
}

/// Sends the version in force of `name`, unless it was sent already and not
/// refused, and keeps the answer. Whether the connection is still usable.
fn send(
    state: &State,
    number: u64,
    cn: Option<&str>,
    client: &mut Client,
    sent: &mut Sent,
    name: &str,
) -> bool {
    if !state
        .assigned(cn)
        .is_some_and(|assigned| assigned.iter().any(|given| given == name))
    {
        return true;
    }
    let Some(published) = lock(&state.policies).get(name).cloned() else {
        return true;
    };
    let last = sent.versions.get(name).cloned();
    let same = last.as_ref() == Some(&published.id);
    if same && !sent.refused.iter().any(|refused| refused == name) {
        return true;
    }
    let replaced = last.filter(|_| !same);
    let put = PutRequest {
        unique_identifier: published.id.clone().into(),
        put_function: if replaced.is_some() {
            PutFunction::Replace
        } else {
            PutFunction::New
        }
        .into(),
        replaced_unique_identifier: replaced.map(Into::into),
        object: published.object(),
        attributes: Some(published.attributes()),
    };
    let (answer, usable) = match client.send(&put) {
        Ok(_) => (Answer::Applied, true),
        Err(Error::Server { message, .. }) => {
            (Answer::Refused(cut(message.unwrap_or_default())), true)
        }
        Err(error) => (Answer::Failed(cut(error.to_string())), false),
    };
    match &answer {
        Answer::Applied => {
            log::info!(target: LOG_TARGET, "connection {number}: policy {name:?} version {}: in force", published.id)
        }
        Answer::Refused(why) | Answer::Failed(why) | Answer::Kept(why) => {
            // The client's words, quoted: they may hold anything.
            log::warn!(target: LOG_TARGET, "connection {number}: policy {name:?} version {}: {why:?}", published.id)
        }
    }
    sent.versions.insert(name.to_string(), published.id.clone());
    sent.refused.retain(|refused| refused != name);
    if matches!(answer, Answer::Refused(_)) {
        sent.refused.push(name.to_string());
    }
    let delivery = Delivery {
        policy: name.to_string(),
        object: published.id,
        answer,
    };
    state.update(number, |entry| {
        let deliveries = &mut entry.report.deliveries;
        deliveries.retain(|delivery| delivery.policy != name);
        deliveries.push(delivery);
    });
    usable
}

/// Tells the client that `name` is no longer given to it (*Notify*, with the
/// version last sent and a new *Last Change Date*): it reads what it is
/// given again. Whether the connection is still usable.
fn withdraw(state: &State, number: u64, client: &mut Client, sent: &mut Sent, name: &str) -> bool {
    sent.refused.retain(|refused| refused != name);
    let Some(id) = sent.versions.remove(name) else {
        return true;
    };
    let notify = NotifyRequest {
        unique_identifier: id.clone().into(),
        attributes: Some(vec![Attribute::LastChangeDate(now())]),
        deleted_attributes: Vec::new(),
    };
    let usable = match client.send(&notify) {
        Ok(_) => {
            log::info!(target: LOG_TARGET, "connection {number}: policy {name:?}: told it is no longer given");
            true
        }
        Err(Error::Server { message, .. }) => {
            let why = cut(message.unwrap_or_default());
            log::warn!(target: LOG_TARGET, "connection {number}: policy {name:?}: told it is no longer given, keeps it: {why:?}");
            state.update(number, |entry| {
                let deliveries = &mut entry.report.deliveries;
                deliveries.retain(|delivery| delivery.policy != name);
                deliveries.push(Delivery {
                    policy: name.to_string(),
                    object: id.clone(),
                    answer: Answer::Kept(why),
                });
            });
            return true;
        }
        Err(error) => {
            log::info!(target: LOG_TARGET, "connection {number}: policy {name:?}: could not be told it is no longer given: {error}");
            false
        }
    };
    state.update(number, |entry| {
        entry
            .report
            .deliveries
            .retain(|delivery| delivery.policy != name);
    });
    usable
}

/// The response to a request message, the version of the message if the
/// client handed its turn over in it, and whether the client was refused
/// for having no line in `clients.yaml` (the connection is closed then).
fn respond(
    state: &State,
    request: &[u8],
    limits: &Limits,
    assigned: Option<&[String]>,
    cn: Option<&str>,
) -> (Vec<u8>, Option<Version>, bool) {
    let message = ttlv::decode_with(request, limits)
        .map_err(|error| error.to_string())
        .and_then(|tree| RequestMessage::decode(&tree).map_err(|error| error.to_string()));
    let mut handed = None;
    let mut denied = false;
    // What the client takes (KMIP 2.1, Maximum Response Size), and the server.
    let asked = message.as_ref().ok();
    let asked = asked.and_then(|message| message.header.maximum_response_size);
    let room = asked.and_then(|size| usize::try_from(size).ok());
    let most = room.unwrap_or(usize::MAX).min(limits.size());
    let response = match message {
        Ok(message) => {
            let version = message.header.version;
            let on_error = message
                .header
                .batch_error_continuation_option
                .and_then(|option| option.known());
            // Unless told to go on, a failure stops the batch: the items
            // after it are not done (Batch Error Continuation Option).
            let go_on = on_error == Some(BatchErrorContinuationOption::Continue);
            // Both reject the whole message, as in the core's s2c: Undo, "as
            // not supported" (KMIP 3.0 §11.5), and a critical extension, since
            // the server understands none.
            let rejected = if on_error == Some(BatchErrorContinuationOption::Undo) {
                let why = "the server does not undo the requests of a batch";
                Some(Refusal::new(ResultReason::FeatureNotSupported, why))
            } else {
                message
                    .batch_items
                    .iter()
                    .find_map(|item| default_message_extensions(&item.message_extensions).err())
            };
            let mut placeholder = None;
            let mut room = most;
            let mut items = Vec::new();
            for item in &message.batch_items {
                let answered = match (&rejected, assigned) {
                    (Some(refusal), _) => Err((refusal.reason, refusal.message.clone())),
                    (None, Some(assigned)) => answer(
                        state,
                        item,
                        version,
                        &mut handed,
                        &mut placeholder,
                        &mut room,
                        assigned,
                    ),
                    // Who it is may be asked; nothing else.
                    (None, None)
                        if matches!(
                            item.operation.known(),
                            Some(Operation::DiscoverVersions | Operation::Query)
                        ) =>
                    {
                        let (handed, placeholder) = (&mut handed, &mut placeholder);
                        answer(state, item, version, handed, placeholder, &mut room, &[])
                    }
                    (None, None) => {
                        denied = true;
                        Err((
                            ResultReason::PermissionDenied,
                            format!(
                                "the Common Name {:?} of this certificate has no line in the server's assignments: it is given no policy",
                                cn.unwrap_or("")
                            ),
                        ))
                    }
                };
                let failed = answered.is_err();
                let mut response = match answered {
                    Ok(payload) => ResponseBatchItem::success(item.operation, payload),
                    Err((reason, why)) => failure(Some(item.operation), reason, why),
                };
                response.unique_batch_item_id = item.unique_batch_item_id.clone();
                items.push(response);
                if failed && !go_on && rejected.is_none() {
                    break;
                }
            }
            let mut header = ResponseHeader::new(version, now());
            // Logged, as KMIP 2.1 §9.9 asks, and given back as it came.
            if let Some(value) = &message.header.client_correlation_value {
                log::debug!(target: LOG_TARGET, "Client Correlation Value {value:?}");
                header.client_correlation_value = Some(value.clone());
            }
            ResponseMessage {
                header,
                batch_items: items,
            }
        }
        Err(why) => ResponseMessage {
            header: ResponseHeader::new(Version::LATEST, now()),
            batch_items: vec![failure(None, ResultReason::InvalidMessage, why)],
        },
    };
    let version = response.header.version;
    let wrong = |why: String| (ResultReason::GeneralFailure, why);
    let encoded = response
        .encode()
        .map_err(|error| wrong(error.to_string()))
        .and_then(|tree| ttlv::encode(&tree).map_err(|error| wrong(error.to_string())))
        .and_then(|reply| match reply.len() > most {
            true => Err(too_large()),
            false => Ok(reply),
        });
    let reply = encoded.unwrap_or_else(|(reason, why)| {
        // The client is not told that it handed its turn over.
        handed = None;
        let response = ResponseMessage {
            header: ResponseHeader::new(version, now()),
            batch_items: vec![failure(None, reason, why)],
        };
        let tree = response
            .encode()
            .expect("a failure without an operation can always be written");
        ttlv::encode(&tree).expect("a failure without an operation can always be written")
    });
    (reply, handed, denied)
}

fn failure(
    operation: Option<Enumerated<Operation>>,
    reason: ResultReason,
    why: String,
) -> ResponseBatchItem {
    ResponseBatchItem {
        operation,
        unique_batch_item_id: None,
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(reason.into()),
        result_message: Some(why),
        asynchronous_correlation_value: None,
        payload: None,
        message_extensions: Vec::new(),
    }
}

fn too_large() -> (ResultReason, String) {
    (
        ResultReason::ResponseTooLarge,
        "the response would be larger than the client or this server takes: ask for less in one message".to_string(),
    )
}

/// Takes `bytes` from the `room` left for the response, before they are
/// copied into it: a batch may ask for one policy thousands of times.
fn take(room: &mut usize, bytes: usize) -> Result<(), (ResultReason, String)> {
    *room = room.checked_sub(bytes).ok_or_else(too_large)?;
    Ok(())
}

type Answered = Result<Vec<kmipkit::ttlv::Ttlv>, (ResultReason, String)>;

/// The payload of the response to one request.
fn answer(
    state: &State,
    item: &RequestBatchItem,
    version: Version,
    handed: &mut Option<Version>,
    placeholder: &mut Option<String>,
    room: &mut usize,
    assigned: &[String],
) -> Answered {
    let fields = item.payload.as_slice();
    let invalid =
        |error: kmipkit::protocol::Error| (ResultReason::InvalidMessage, error.to_string());
    let written =
        |error: kmipkit::protocol::Error| (ResultReason::GeneralFailure, error.to_string());
    match item.operation.known() {
        Some(Operation::DiscoverVersions) => {
            let asked = DiscoverVersionsRequest::decode(fields, version)
                .map_err(invalid)?
                .protocol_versions;
            let own = Version::ALL.into_iter().rev().map(ProtocolVersion::from);
            DiscoverVersionsResponse {
                protocol_versions: own
                    .filter(|version| asked.is_empty() || asked.contains(version))
                    .collect(),
                ..Default::default()
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::Query) => {
            let asked = QueryRequest::decode(fields, version)
                .map_err(invalid)?
                .query_functions;
            let asks =
                |function: QueryFunction| asked.iter().any(|asked| asked.known() == Some(function));
            QueryResponse {
                operations: if asks(QueryFunction::QueryOperations) {
                    OPERATIONS.into_iter().map(Into::into).collect()
                } else {
                    Vec::new()
                },
                object_types: if asks(QueryFunction::QueryObjects) {
                    vec![ObjectType::OpaqueObject.into()]
                } else {
                    Vec::new()
                },
                vendor_identification: asks(QueryFunction::QueryServerInformation)
                    .then(|| "KMIPKit central server of policies".to_string()),
                ..Default::default()
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::Locate) => {
            let request = LocateRequest::decode(fields, version).map_err(invalid)?;
            let count = |given: Option<i32>, what: &str| {
                given
                    .map(|given| {
                        usize::try_from(given)
                            .map_err(|_| (ResultReason::InvalidField, format!("{what} is below 0")))
                    })
                    .transpose()
            };
            let offset = count(request.offset_items, "Offset Items")?.unwrap_or(0);
            let maximum = count(request.maximum_items, "Maximum Items")?.unwrap_or(usize::MAX);
            let found = locate(state, &request, assigned);
            let located = i32::try_from(found.len()).unwrap_or(i32::MAX);
            let returned: Vec<String> = found.into_iter().skip(offset).take(maximum).collect();
            take(room, returned.iter().map(String::len).sum())?;
            // KMIP 2.1 §6.1.28: the ID Placeholder is the identifier
            // returned if one only is; it is emptied otherwise.
            *placeholder = match &returned[..] {
                [one] => Some(one.clone()),
                _ => None,
            };
            LocateResponse {
                located_items: Some(located),
                unique_identifiers: returned.into_iter().map(Into::into).collect(),
                ..Default::default()
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::GetAttributes) => {
            let request = GetAttributesRequest::decode(fields, version).map_err(invalid)?;
            let published = find(
                state,
                request.unique_identifier.as_ref(),
                placeholder,
                assigned,
            )?;
            take(room, published.name.len() + published.id.len())?;
            let attributes = published
                .attributes()
                .into_iter()
                .filter(|attribute| {
                    request.attribute_references.is_empty()
                        || request.attribute_references.iter().any(|reference| {
                            matches!(reference, AttributeReference::Standard(tag) if *tag == attribute.tag())
                        })
                })
                .collect();
            GetAttributesResponse {
                unique_identifier: published.id.clone().into(),
                attributes,
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::Get) => {
            let request = GetRequest::decode(fields, version).map_err(invalid)?;
            if request.key_wrapping_specification.is_some() {
                return Err((
                    ResultReason::FeatureNotSupported,
                    "a policy is given as it is, not wrapped".to_string(),
                ));
            }
            let published = find(
                state,
                request.unique_identifier.as_ref(),
                placeholder,
                assigned,
            )?;
            take(room, published.text.len())?;
            GetResponse {
                object_type: ObjectType::OpaqueObject.into(),
                unique_identifier: published.id.clone().into(),
                object: published.object(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::SetEndpointRole) => {
            let request = SetEndpointRoleRequest::decode(fields, version).map_err(invalid)?;
            match request.endpoint_role.known() {
                Some(EndpointRole::Server) => *handed = Some(version),
                // The roles stay as they are, even after a Server earlier in
                // the batch: the role applied is the one answered. The
                // reading of the core's s2c, whose clients ask this way.
                Some(EndpointRole::Client) => *handed = None,
                _ => {
                    return Err((
                        ResultReason::InvalidField,
                        "unknown Endpoint Role".to_string(),
                    ));
                }
            }
            SetEndpointRoleResponse {
                endpoint_role: request.endpoint_role,
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(version)
            .map_err(written)
        }
        _ => Err((
            ResultReason::OperationNotSupported,
            format!(
                "a central server of policies does not perform {}",
                item.operation
            ),
        )),
    }
}

/// The versions in force given to the client that match a *Locate*: by
/// *Object Type* (Opaque Object) and *Name*. Any other attribute matches
/// nothing held here, nor does a mask without what every policy is: on line,
/// and an object of a user.
fn locate(state: &State, request: &LocateRequest, assigned: &[String]) -> Vec<String> {
    let mut name = None;
    let (storage, class) = (request.storage_status_mask, request.object_class_mask);
    if storage.is_some_and(|mask| !mask.contains(StorageStatusMask::ON_LINE_STORAGE))
        || class.is_some_and(|mask| !mask.contains(ObjectClassMask::USER))
    {
        return Vec::new();
    }
    for attribute in &request.attributes {
        match attribute {
            Attribute::ObjectType(kind) if kind.known() == Some(ObjectType::OpaqueObject) => {}
            Attribute::Name(asked) if name.is_none() => name = Some(asked.value.clone()),
            _ => return Vec::new(),
        }
    }
    let mut found: Vec<String> = lock(&state.policies)
        .values()
        .filter(|published| assigned.contains(&published.name))
        .filter(|published| name.as_ref().is_none_or(|name| published.name == *name))
        .map(|published| published.id.clone())
        .collect();
    found.sort();
    found
}

/// The version whose *Unique Identifier* is `id` (or, without one, the
/// *ID Placeholder* of the batch): one in force, or one replaced lately, of
/// a policy given to the client.
fn find(
    state: &State,
    id: Option<&kmipkit::protocol::Identifier>,
    placeholder: &Option<String>,
    assigned: &[String],
) -> Result<Published, (ResultReason, String)> {
    use kmipkit::protocol::Identifier;
    use kmipkit::spec::UniqueIdentifier;
    let held = || {
        placeholder.clone().ok_or((
            ResultReason::ItemNotFound,
            "no Unique Identifier, and no ID Placeholder".to_string(),
        ))
    };
    let id = match id {
        Some(Identifier::Id(id) | Identifier::Reference(id)) => id.clone(),
        // KMIP 3.0: the object by its Name, the version in force.
        Some(Identifier::Name(name)) => lock(&state.policies)
            .get(name)
            .filter(|published| assigned.contains(&published.name))
            .map(|published| published.id.clone())
            .ok_or((
                ResultReason::ItemNotFound,
                format!("no policy is named {name:?}"),
            ))?,
        // KMIP 2.1 §11.58: the ID Placeholder, or the result of the last
        // Locate, the only operation here that gives one.
        None => held()?,
        Some(Identifier::Placeholder(which))
            if matches!(
                which.known(),
                Some(UniqueIdentifier::IdPlaceholder | UniqueIdentifier::Locate)
            ) =>
        {
            held()?
        }
        Some(other) => {
            return Err((
                ResultReason::ItemNotFound,
                format!("{other} names no object here"),
            ));
        }
    };
    let in_force = lock(&state.policies)
        .values()
        .find(|published| published.id == id)
        .cloned();
    in_force
        .or_else(|| {
            lock(&state.retired)
                .iter()
                .find(|published| published.id == id)
                .cloned()
        })
        .filter(|published| assigned.contains(&published.name))
        .ok_or((
            ResultReason::ItemNotFound,
            format!("{id} is not a version given here"),
        ))
}

/// What a central server knows now ([`CentralServer::status`]), as its
/// `status.json` says it, and as `kmipkit-agility-server status` shows it
/// (its [`Display`](std::fmt::Display)).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// Each policy published, by name.
    pub policies: Vec<PolicyStatus>,
    /// Each program that listens or listened (among the last
    /// [`ENDED_KEPT`] connections that ended), and each refused.
    pub clients: Vec<ClientStatus>,
    /// What is wrong now: files left out, assignments not put in force, as
    /// the log said them.
    pub problems: Vec<String>,
}

/// A policy published.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyStatus {
    /// Its name.
    pub name: String,
    /// The *Unique Identifier* of the version published.
    pub version: String,
    /// Its `serial`.
    pub serial: u64,
    /// The version published says `deprecated: true`.
    pub deprecated: bool,
    /// When this version was published, in seconds since 1970.
    pub since: i64,
}

/// A program, as one of its connections shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientStatus {
    /// The connection's number.
    pub number: u64,
    /// The subject of its certificate.
    pub identity: String,
    /// The Common Name of its certificate.
    pub cn: Option<String>,
    /// The line of `clients.yaml` that decides for it, from 1; `None`: no
    /// line matches, and it is refused.
    pub line: Option<usize>,
    /// The connection is open.
    pub connected: bool,
    /// Since when it is connected, or, once it ended, since when it is
    /// gone, in seconds since 1970.
    pub since: i64,
    /// Each policy it is given (and each it keeps), and where it stands.
    pub policies: Vec<(String, PolicyState)>,
}

/// Where a program stands with a policy it is given.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyState {
    /// The version published is in force there.
    Applied,
    /// The version published, which says `deprecated: true`, was taken:
    /// the policy is no longer applied there.
    Deprecated,
    /// It refused the version published, and why.
    Refused(String),
    /// It is no longer given it, and keeps it (signatures, or another policy
    /// needs it), and why.
    Kept(String),
    /// It has not answered for the version published yet.
    Pending,
}

impl PolicyState {
    fn word(&self) -> &'static str {
        match self {
            PolicyState::Applied => "applied",
            PolicyState::Deprecated => "deprecated",
            PolicyState::Refused(_) => "refused",
            PolicyState::Kept(_) => "kept",
            PolicyState::Pending => "pending",
        }
    }

    fn why(&self) -> Option<&str> {
        match self {
            PolicyState::Refused(why) | PolicyState::Kept(why) => Some(why),
            _ => None,
        }
    }
}

impl Status {
    /// Whether something needs a person: a problem, a version refused, or
    /// a program refused.
    pub fn has_trouble(&self) -> bool {
        !self.problems.is_empty()
            || self.clients.iter().any(|client| {
                client.line.is_none()
                    || client
                        .policies
                        .iter()
                        .any(|(_, state)| matches!(state, PolicyState::Refused(_)))
            })
    }

    /// As `status.json` writes it.
    pub fn to_json(&self) -> String {
        let policies: Vec<serde_json::Value> = self
            .policies
            .iter()
            .map(|policy| {
                serde_json::json!({
                    "name": policy.name,
                    "version": policy.version,
                    "serial": policy.serial,
                    "state": if policy.deprecated { "deprecated" } else { "in force" },
                    "since": policy.since,
                })
            })
            .collect();
        let clients: Vec<serde_json::Value> = self
            .clients
            .iter()
            .map(|client| {
                let given: Vec<serde_json::Value> = client
                    .policies
                    .iter()
                    .map(|(name, state)| {
                        let mut entry =
                            serde_json::json!({ "policy": name, "state": state.word() });
                        if let Some(why) = state.why() {
                            entry["why"] = why.into();
                        }
                        entry
                    })
                    .collect();
                serde_json::json!({
                    "number": client.number,
                    "identity": client.identity,
                    "cn": client.cn,
                    "line": client.line,
                    "connected": client.connected,
                    "since": client.since,
                    "policies": given,
                })
            })
            .collect();
        let status = serde_json::json!({
            "policies": policies,
            "clients": clients,
            "problems": self.problems,
        });
        serde_json::to_string_pretty(&status).unwrap_or_default() + "\n"
    }

    /// Reads what [`to_json`](Status::to_json) wrote.
    pub fn from_json(text: &str) -> Result<Status, String> {
        let wrong = || "not a status of the central server".to_string();
        let value: serde_json::Value = serde_json::from_str(text).map_err(|_| wrong())?;
        let text_of = |value: &serde_json::Value| value.as_str().map(ToString::to_string);
        let mut status = Status::default();
        for policy in value["policies"].as_array().ok_or_else(wrong)? {
            status.policies.push(PolicyStatus {
                name: text_of(&policy["name"]).ok_or_else(wrong)?,
                version: text_of(&policy["version"]).ok_or_else(wrong)?,
                serial: policy["serial"].as_u64().ok_or_else(wrong)?,
                deprecated: policy["state"] == "deprecated",
                since: policy["since"].as_i64().ok_or_else(wrong)?,
            });
        }
        for client in value["clients"].as_array().ok_or_else(wrong)? {
            let mut policies = Vec::new();
            for given in client["policies"].as_array().ok_or_else(wrong)? {
                let why = text_of(&given["why"]).unwrap_or_default();
                let state = match given["state"].as_str().ok_or_else(wrong)? {
                    "applied" => PolicyState::Applied,
                    "deprecated" => PolicyState::Deprecated,
                    "refused" => PolicyState::Refused(why),
                    "kept" => PolicyState::Kept(why),
                    _ => PolicyState::Pending,
                };
                policies.push((text_of(&given["policy"]).ok_or_else(wrong)?, state));
            }
            status.clients.push(ClientStatus {
                number: client["number"].as_u64().ok_or_else(wrong)?,
                identity: text_of(&client["identity"]).ok_or_else(wrong)?,
                cn: text_of(&client["cn"]),
                line: client["line"]
                    .as_u64()
                    .and_then(|line| usize::try_from(line).ok()),
                connected: client["connected"].as_bool().ok_or_else(wrong)?,
                since: client["since"].as_i64().ok_or_else(wrong)?,
                policies,
            });
        }
        for problem in value["problems"].as_array().ok_or_else(wrong)? {
            status.problems.push(text_of(problem).ok_or_else(wrong)?);
        }
        Ok(status)
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use checks::shown;
        let ago = |since: i64| {
            let seconds = (now() - since).max(0);
            match seconds {
                0..60 => format!("{seconds} s"),
                60..3600 => format!("{} min", seconds / 60),
                3600..86400 => format!("{} h", seconds / 3600),
                _ => format!("{} days", seconds / 86400),
            }
        };
        writeln!(f, "POLICIES")?;
        for policy in &self.policies {
            let state = if policy.deprecated {
                "deprecated"
            } else {
                "in force"
            };
            writeln!(
                f,
                "  {}  {}  serial {}  {state}  for {}",
                shown(&policy.name),
                shown(&policy.version),
                policy.serial,
                ago(policy.since)
            )?;
        }
        writeln!(f, "\nCLIENTS")?;
        for client in &self.clients {
            let who = shown(client.cn.as_ref().unwrap_or(&client.identity));
            let line = client
                .line
                .map_or("no line".to_string(), |line| format!("line {line}"));
            let connected = if client.connected {
                format!("connected {}", ago(client.since))
            } else {
                format!("gone {}", ago(client.since))
            };
            write!(f, "  {who}  {line}  {connected}")?;
            if client.line.is_none() {
                write!(f, "  refused")?;
            }
            for (name, state) in &client.policies {
                write!(f, "  {}: {}", shown(name), state.word())?;
                if let Some(why) = state.why() {
                    write!(f, " ({})", shown(why))?;
                }
            }
            writeln!(f)?;
        }
        if !self.problems.is_empty() {
            writeln!(f, "\nPROBLEMS")?;
            for problem in &self.problems {
                writeln!(f, "  {}", shown(problem))?;
            }
        }
        Ok(())
    }
}

impl State {
    /// What the server knows now.
    fn status(&self) -> Status {
        let policies = lock(&self.policies);
        let mut published: Vec<PolicyStatus> = policies
            .values()
            .map(|published| PolicyStatus {
                name: published.name.clone(),
                version: published.id.clone(),
                serial: published.serial,
                deprecated: published.deprecated,
                since: published.changed,
            })
            .collect();
        published.sort_by(|a, b| a.name.cmp(&b.name));
        let assignments = Arc::clone(&lock(&self.clients));
        let clients = lock(&self.entries)
            .iter()
            .filter(|entry| entry.listened || entry.report.policies.is_none())
            .map(|entry| {
                let cn = entry.cn.as_deref();
                let mut names: Vec<String> = assignments
                    .policies_of(cn)
                    .map(<[String]>::to_vec)
                    .unwrap_or_default();
                for delivery in &entry.report.deliveries {
                    if matches!(delivery.answer, Answer::Kept(_))
                        && !names.contains(&delivery.policy)
                    {
                        names.push(delivery.policy.clone());
                    }
                }
                let given = names
                    .into_iter()
                    .map(|name| {
                        let delivery = entry
                            .report
                            .deliveries
                            .iter()
                            .find(|delivery| delivery.policy == name);
                        let current = policies.get(&name);
                        let state = match delivery
                            .map(|delivery| (&delivery.answer, &delivery.object))
                        {
                            Some((Answer::Kept(why), _)) => PolicyState::Kept(why.clone()),
                            Some((Answer::Refused(why), object))
                                if current.is_some_and(|current| current.id == *object) =>
                            {
                                PolicyState::Refused(why.clone())
                            }
                            Some((Answer::Applied, object)) => match current {
                                Some(current) if current.id == *object && current.deprecated => {
                                    PolicyState::Deprecated
                                }
                                Some(current) if current.id == *object => PolicyState::Applied,
                                _ => PolicyState::Pending,
                            },
                            _ => PolicyState::Pending,
                        };
                        (name, state)
                    })
                    .collect();
                ClientStatus {
                    number: entry.report.number,
                    identity: entry.report.identity.clone(),
                    cn: entry.cn.clone(),
                    line: assignments.line_of(cn),
                    connected: entry.report.connected,
                    since: entry.since,
                    policies: given,
                }
            })
            .collect();
        drop(policies);
        Status {
            policies: published,
            clients,
            problems: lock(&self.problems).values().cloned().collect(),
        }
    }

    /// Writes `status.json` if what it says changed since `last`.
    fn write_status(&self, last: &mut String) {
        let text = self.status().to_json();
        if text == *last {
            return;
        }
        let path = self.state.join(STATUS_FILE);
        match admin::write_whole(&path, text.as_bytes()) {
            Ok(()) => *last = text,
            Err(error) => {
                log::error!(target: LOG_TARGET, "{}: {error}", path.display());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every binding reads this text: its names and its words are the format.
    #[test]
    fn a_machine_is_counted_once_whatever_address_it_uses() {
        let by = |address: &str| counted_by(address.parse().unwrap());
        assert_eq!(
            by("[2001:db8:1:2::1]:1"),
            by("[2001:db8:1:2:ffff:ffff:ffff:ffff]:2")
        );
        assert_ne!(by("[2001:db8:1:2::1]:1"), by("[2001:db8:1:3::1]:1"));
        assert_eq!(by("[::ffff:192.0.2.1]:1"), by("192.0.2.1:2"));
        assert_ne!(by("192.0.2.1:1"), by("192.0.2.2:1"));
    }

    #[test]
    fn a_client_report_as_json() {
        let delivery = |policy: &str, answer| Delivery {
            policy: policy.into(),
            object: format!("{policy}-1"),
            answer,
        };
        let mut report = ClientReport {
            number: 7,
            identity: "CN=payments".into(),
            address: Some(([127, 0, 0, 1], 5000).into()),
            connected: true,
            listening: false,
            policies: Some(vec!["a".into()]),
            deliveries: vec![
                delivery("a", Answer::Applied),
                delivery("b", Answer::Refused("older".into())),
                delivery("c", Answer::Failed("lost".into())),
                delivery("d", Answer::Kept("signed".into())),
            ],
        };
        let json = |report: &ClientReport| -> serde_json::Value {
            serde_json::from_str(&report.to_json()).unwrap()
        };
        assert_eq!(
            json(&report),
            serde_json::json!({
                "number": 7,
                "identity": "CN=payments",
                "address": "127.0.0.1:5000",
                "connected": true,
                "listening": false,
                "policies": ["a"],
                "deliveries": [
                    {"policy": "a", "object": "a-1", "answer": "applied", "why": null},
                    {"policy": "b", "object": "b-1", "answer": "refused", "why": "older"},
                    {"policy": "c", "object": "c-1", "answer": "failed", "why": "lost"},
                    {"policy": "d", "object": "d-1", "answer": "kept", "why": "signed"},
                ],
            })
        );
        (report.address, report.policies) = (None, None);
        assert!(json(&report)["address"].is_null() && json(&report)["policies"].is_null());
    }
}
