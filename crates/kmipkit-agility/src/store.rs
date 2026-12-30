//! Policies kept outside the program, read from a source and refreshed in
//! the background (decision 0036, point 4): the set of policies a program
//! applies, every one at once (decision 0037).

use std::cell::Cell;
use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use kmipkit::pages::{After, Pages};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{ObjectType, ResultReason, Tag};
use kmipkit::{Client, Error};
use openssl::hash::{MessageDigest, hash};

use crate::check::Checks;
use crate::folder::{MAX_POLICIES, add};
use crate::names::one_line;
use crate::policy::{MAX_NAME, Policy, PolicyError, combine};
use crate::seen::{Seen, counted, last, not_after, passed_over, see};
use crate::signature::TrustedKey;
use crate::yaml::MAX_BYTES;
use crate::{Guard, LOG_TARGET, Mode};

pub(crate) type Connect = Arc<dyn Fn() -> Result<Client, Error> + Send + Sync>;

/// Where a [`Store`] reads its policies from.
pub struct Source(Kind);

enum Kind {
    Folder(PathBuf),
    Kmip {
        connect: Connect,
        client: Mutex<Option<Box<Client>>>,
        /// The policies to read; none for a central server, which says
        /// which.
        names: Vec<String>,
        /// A central server: the store also listens to what it pushes.
        listen: bool,
    },
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Kind::Folder(folder) => f.debug_tuple("Source::Folder").field(folder).finish(),
            Kind::Kmip { listen: false, .. } => f.write_str("Source::Kmip"),
            Kind::Kmip { listen: true, .. } => f.write_str("Source::Central"),
        }
    }
}

impl Source {
    /// A folder: every policy in it, each the file that says its `name:`,
    /// whatever the file is called. Every `*.yaml` and `*.yml` file of the
    /// folder is read (not its folders); two files with the same name are
    /// an error, and neither is read. The fingerprint of a policy is the
    /// SHA-256 of its file.
    pub fn folder(folder: impl Into<PathBuf>) -> Source {
        Source(Kind::Folder(folder.into()))
    }

    /// A KMIP server: the policies `names`, each the *Opaque Object* whose
    /// *Name* it is, its value the policy's text. A KMS knows nothing of
    /// which program follows what, so the program names them: at least
    /// one, or the first guard fails. `connect` makes the client the store
    /// uses; it is called again after a failure.
    ///
    /// Its fingerprint is the object's *Unique Identifier* and its *Digest*,
    /// or its *Last Change Date* if it has no *Digest*, or the SHA-256 of
    /// its value if it has neither: one *Locate* and one *Get Attributes*
    /// at each refresh, and a *Get* when the policy changed (or every time,
    /// on a server that keeps neither attribute).
    pub fn kmip<N: Into<String>>(
        connect: impl Fn() -> Result<Client, Error> + Send + Sync + 'static,
        names: impl IntoIterator<Item = N>,
    ) -> Source {
        Source(Kind::Kmip {
            connect: Arc::new(connect),
            client: Mutex::new(None),
            names: names.into_iter().map(Into::into).collect(),
            listen: false,
        })
    }

    /// A central server of policies ([`CentralServer`](crate::CentralServer),
    /// or any KMIP server that pushes them): every policy it gives this
    /// program (the *Opaque Objects* its *Locate* finds), read as
    /// [`Source::kmip`] reads, and, besides, the store keeps a connection of its own to it
    /// (`connect` is called for each), hands it its turn (*Set Endpoint
    /// Role*) and applies each version the server sends (*Put*) as a
    /// refresh would, answering whether it was put in force or why not. A
    /// *Notify* from the server makes the store refresh.
    ///
    /// The connection is opened again when it is lost, after a wait that
    /// grows ([`StoreBuilder::reconnect_between`]). Each wait for the next
    /// request of the server lasts at most the client's
    /// [`timeout`](kmipkit::transport::tls::TlsConfig::timeout) (30 seconds
    /// by default): a server that says nothing for longer is taken for
    /// gone, and the connection opened again. [`CentralServer`] asks every
    /// client something every 10 seconds.
    ///
    /// [`CentralServer`]: crate::CentralServer
    pub fn central(connect: impl Fn() -> Result<Client, Error> + Send + Sync + 'static) -> Source {
        Source(Kind::Kmip {
            connect: Arc::new(connect),
            client: Mutex::new(None),
            names: Vec::new(),
            listen: true,
        })
    }

    /// Closes the connection kept between two reads. One that is reading now is
    /// not waited for: [`Shared::refresh`] closes it.
    fn disconnect(&self) {
        if let Kind::Kmip { client, .. } = &self.0
            && let Ok(mut client) = client.try_lock()
        {
            *client = None;
        }
    }

    /// How to connect to the server that pushes policies, if the source
    /// is a central server.
    fn listened(&self) -> Option<Connect> {
        match &self.0 {
            Kind::Kmip {
                connect,
                listen: true,
                ..
            } => Some(Arc::clone(connect)),
            _ => None,
        }
    }

    /// Every policy of the source: its fingerprint and, unless the
    /// fingerprint is one of those `held` for it, its text; or why it
    /// cannot be had.
    fn fetch(&self, held: &HashMap<String, Vec<String>>) -> Result<Listing, String> {
        let none = Vec::new();
        let held_of = |name: &str| held.get(name).unwrap_or(&none);
        match &self.0 {
            Kind::Folder(folder) => {
                let mut listing = Listing::default();
                let mut named: Vec<(String, Vec<crate::folder::File>)> = Vec::new();
                for file in crate::folder::files(folder)? {
                    match &file.name {
                        Err(why) => listing
                            .unread
                            .push(format!("{}: {why}", file.path.display())),
                        Ok(name) => match named.iter_mut().find(|(known, _)| known == name) {
                            Some((_, files)) => files.push(file),
                            None => named.push((name.clone(), vec![file])),
                        },
                    }
                }
                for (name, mut files) in named {
                    let result = if files.len() > 1 {
                        let paths: Vec<String> = files
                            .iter()
                            .map(|file| file.path.display().to_string())
                            .collect();
                        Err(format!(
                            "{} files say name: {name}, {}; neither is read",
                            files.len(),
                            paths.join(", ")
                        ))
                    } else {
                        let file = files.pop().expect("one");
                        let fingerprint = hex(&sha256(&file.bytes)?);
                        if held_of(&name).contains(&fingerprint) {
                            Ok(Fetched::Held(fingerprint))
                        } else {
                            let text = String::from_utf8(file.bytes).expect("named: read as UTF-8");
                            Ok(Fetched::New(fingerprint, text))
                        }
                    };
                    listing.policies.push((name, result));
                }
                // A folder emptied by mistake takes no policy away.
                if listing.policies.is_empty() && listing.unread.is_empty() {
                    return Err(format!("{} holds no policy", folder.display()));
                }
                Ok(listing)
            }
            Kind::Kmip {
                connect,
                client,
                names,
                listen,
            } => {
                // Without names a KMS's every Opaque Object would be read.
                if names.is_empty() && !*listen {
                    return Err("Source::kmip names no policy: it reads the policies it is given the names of".into());
                }
                let until = Instant::now() + READ_WITHIN;
                let once = |client: &mut Client| -> Result<Listing, Failed> {
                    let names = if names.is_empty() {
                        given(client, until)?
                    } else {
                        names.clone()
                    };
                    let mut listing = Listing::default();
                    let mut total = 0;
                    for name in names {
                        let fetched = from_kmip(client, &name, held_of(&name), until)?;
                        if let Fetched::New(_, text) = &fetched {
                            add(&mut total, text.len()).map_err(Failed::Answer)?;
                        }
                        listing.policies.push((name, Ok(fetched)));
                    }
                    Ok(listing)
                };
                let read = |client: &mut Client| {
                    let mut result = once(client);
                    // What a central server gives may change between its list
                    // and the reading of it: the list is read again.
                    for _ in 0..2 {
                        if !*listen || !matches!(result, Err(Failed::Gone(_))) {
                            break;
                        }
                        result = once(client);
                    }
                    result
                };
                let mut slot = client
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let reused = slot.is_some();
                if slot.is_none() {
                    *slot = Some(Box::new(
                        connect().map_err(|error| format!("cannot connect: {error}"))?,
                    ));
                }
                let mut result = read(slot.as_mut().expect("just set"));
                if reused && let Err(Failed::Broken(_)) = &result {
                    // Servers close connections left idle: once more, on a
                    // new one, before saying the policies cannot be had.
                    *slot = None;
                    let client = connect().map_err(|error| format!("cannot connect: {error}"))?;
                    result = read(slot.insert(Box::new(client)));
                }
                result.map_err(|failed| match failed {
                    Failed::Broken(error) => {
                        // Connect again at the next refresh.
                        *slot = None;
                        error
                    }
                    Failed::Gone(error) | Failed::Answer(error) => error,
                })
            }
        }
    }
}

/// What a source gave: each policy, and the files that may have held one
/// but could not be read.
#[derive(Default)]
struct Listing {
    policies: Vec<(String, Result<Fetched, String>)>,
    unread: Vec<String>,
}

/// What a source gave of a policy.
enum Fetched {
    /// The fingerprint is one of those held: the text was not read in full.
    Held(String),
    /// Another fingerprint, and the text.
    New(String, String),
}

/// Why a policy could not be read from a KMIP server.
enum Failed {
    /// Not an answer: the connection is not to be used again.
    Broken(String),
    /// The server does not have the object.
    Gone(String),
    /// Any other answer, the server's or the program's hook.
    Answer(String),
}

impl Failed {
    /// The request `what` failed with `error`.
    fn of(what: &str, error: Error) -> Failed {
        let why = format!("{what}: {error}");
        match error {
            Error::Server {
                reason: Some(reason),
                ..
            } if matches!(
                reason.known(),
                Some(
                    ResultReason::ItemNotFound
                        | ResultReason::ObjectNotFound
                        | ResultReason::ObjectDestroyed
                )
            ) =>
            {
                Failed::Gone(why)
            }
            Error::Server { .. } | Error::Refused(_) => Failed::Answer(why),
            _ => Failed::Broken(why),
        }
    }
}

/// The *Opaque Object*s of the server, or those named `name`, page after page: one
/// more than `most` at least if there are more, and an error if they are not known to
/// be all ([`Pages`]): a policy missing from a part would pass for one taken away.
/// Stops at `until`.
fn located(
    client: &mut Client,
    name: Option<&str>,
    most: usize,
    until: Instant,
) -> Result<Vec<Identifier>, Failed> {
    let (mut found, mut offset) = (Pages::default(), 0);
    loop {
        in_time(until)?;
        let mut call = client
            .locate()
            .attribute(Attribute::ObjectType(ObjectType::OpaqueObject.into()));
        if let Some(name) = name {
            call = call.name(name);
        }
        if offset > 0 {
            call = call.offset_items(offset);
        }
        let page = call.send().map_err(|error| Failed::of("Locate", error))?;
        let after = found.add(page.unique_identifiers, page.located_items);
        match after {
            _ if found.ids.len() > most => return Ok(found.ids),
            After::Ask(next) => offset = next,
            After::Whole => return Ok(found.ids),
            After::Part(why) => return Err(Failed::Answer(format!("Locate: {why}"))),
        }
    }
}

/// The longest a read of a server's policies takes: each answer has a time
/// limit of its own, and there may be thousands.
const READ_WITHIN: Duration = Duration::from_secs(600);

/// Fails once it is `until`.
fn in_time(until: Instant) -> Result<(), Failed> {
    if Instant::now() < until {
        return Ok(());
    }
    Err(Failed::Answer(format!(
        "the server did not give all the policies in {} seconds",
        READ_WITHIN.as_secs()
    )))
}

/// The names of the policies a central server gives this program: the
/// *Name* of each *Opaque Object* its *Locate* finds. Stops at `until`.
fn given(client: &mut Client, until: Instant) -> Result<Vec<String>, Failed> {
    let found = located(client, None, MAX_POLICIES, until)?;
    if found.len() > MAX_POLICIES {
        return Err(Failed::Answer(format!(
            "Locate: the server gave {} objects, and a program takes at most {MAX_POLICIES} policies",
            found.len()
        )));
    }
    let mut names = Vec::new();
    for id in found {
        in_time(until)?;
        let attributes = client
            .get_attributes(&id)
            .attribute(Tag::Name)
            .send()
            .map_err(|error| Failed::of("Get Attributes", error))?
            .attributes;
        let name = attributes.iter().find_map(|attribute| match attribute {
            Attribute::Name(name) => Some(name.value.clone()),
            _ => None,
        });
        match name {
            Some(name) if name.len() > MAX_NAME => {
                return Err(Failed::Answer(format!(
                    "the object {id} has a Name of {} bytes, and that of a policy has at most {MAX_NAME}",
                    name.len()
                )));
            }
            Some(name) if !names.contains(&name) => names.push(name),
            Some(_) => {}
            None => return Err(Failed::Answer(format!("the object {id} has no Name"))),
        }
    }
    Ok(names)
}

/// The policy `name` from a KMIP server.
fn from_kmip(
    client: &mut Client,
    name: &str,
    held: &[String],
    until: Instant,
) -> Result<Fetched, Failed> {
    let found = located(client, Some(name), 1, until)?;
    let id = match &found[..] {
        [id] => id.clone(),
        [] => return Err(Failed::Gone(format!("no object is named {name:?}"))),
        more => {
            return Err(Failed::Answer(format!(
                "at least {} objects are named {name:?}: names are unique on a server that follows KMIP, and the store reads only one",
                more.len()
            )));
        }
    };
    // A server that cannot give these is read in full instead.
    let kept = client
        .get_attributes(&id)
        .attribute(Tag::Digest)
        .attribute(Tag::LastChangeDate)
        .send()
        .ok()
        .and_then(|response| kept_fingerprint(&id.to_string(), &response.attributes));
    if let Some(kept) = kept.as_ref()
        && held.contains(kept)
    {
        return Ok(Fetched::Held(kept.clone()));
    }
    let object = client
        .get(&id)
        .send()
        .map_err(|error| Failed::of("Get", error))?
        .object;
    let ManagedObject::OpaqueObject(object) = object else {
        return Err(Failed::Answer(format!(
            "the object named {name:?} ({id}) is not an Opaque Object"
        )));
    };
    let bytes = &object.opaque_data_value[..];
    if bytes.len() > MAX_BYTES {
        return Err(Failed::Answer(format!(
            "the object named {name:?} is over {MAX_BYTES} bytes"
        )));
    }
    let fingerprint = kept
        .map_or_else(|| value_fingerprint(&id.to_string(), bytes), Ok)
        .map_err(Failed::Answer)?;
    if held.contains(&fingerprint) {
        return Ok(Fetched::Held(fingerprint));
    }
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| Failed::Answer(format!("the object named {name:?} is not UTF-8 text")))?;
    Ok(Fetched::New(fingerprint, text))
}

/// The fingerprint of the object `id` from its attributes: its *Digest*,
/// or its *Last Change Date*, if it has one.
pub(crate) fn kept_fingerprint(id: &str, attributes: &[Attribute]) -> Option<String> {
    // A Digest without its value says nothing of a change.
    let digest = attributes.iter().find_map(|attribute| match attribute {
        Attribute::Digest(digest) => digest
            .digest_value
            .as_deref()
            .map(|value| format!("{id} digest {}", hex(value))),
        _ => None,
    });
    let changed = attributes.iter().find_map(|attribute| match attribute {
        Attribute::LastChangeDate(changed) => Some(format!("{id} changed {changed}")),
        _ => None,
    });
    digest.or(changed).and_then(|text| short(text).ok())
}

/// The fingerprint `text`, or its SHA-256 if it is long: it is kept, and the
/// server chooses the identifier in it.
fn short(text: String) -> Result<String, String> {
    if text.len() <= 1024 {
        return Ok(text);
    }
    Ok(format!("sha256 {}", hex(&sha256(text.as_bytes())?)))
}

/// The fingerprint of the object `id` from its value, when its attributes
/// give none.
pub(crate) fn value_fingerprint(id: &str, bytes: &[u8]) -> Result<String, String> {
    short(format!("{id} {}", hex(&sha256(bytes)?)))
}

/// What tells one text from another. Not `openssl::sha::sha256`, which does
/// not say when OpenSSL fails: a new version would pass for the old one.
/// What a failure of [`sha256`] says, which is not of the bytes.
pub(crate) const NO_DIGEST: &str = "OpenSSL cannot make a SHA-256";

pub(crate) fn sha256(bytes: &[u8]) -> Result<[u8; 32], String> {
    let digest =
        hash(MessageDigest::sha256(), bytes).map_err(|error| format!("{NO_DIGEST}: {error}"))?;
    Ok(std::array::from_fn(|at| digest[at]))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What a [`Store`] does when it cannot have a policy it had: the source
/// cannot be read, the policy is gone, or there are two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum WhenUnavailable {
    /// Keep the last valid policy in force, and report it. The default.
    #[default]
    KeepLast,
    /// Refuse every request of the guards that follow it until it can be
    /// had again, and report it: for a program that must not run on a
    /// policy it cannot check.
    Refuse,
}

/// A policy a [`Store`] holds ([`Store::policies`]).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StoredPolicy {
    /// The version in force: [`Policy::deprecated`] says whether it is
    /// applied.
    pub policy: Arc<Policy>,
    /// Its fingerprint, as its source gives it.
    pub fingerprint: String,
}

/// What happened to a policy of a [`Store`], as [`Store::on_change`] is
/// told and [`Store::refresh`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Change {
    /// The name of the policy; empty for a file that does not say it
    /// ([`Invalid`](ChangeKind::Invalid)).
    pub policy: String,
    /// What happened.
    pub kind: ChangeKind,
    /// In words: the new fingerprint, or why.
    pub message: String,
}

/// What a [`Change`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeKind {
    /// A new version was read, checked whole and put in force.
    Applied,
    /// A new version was read and is invalid, or below the local floor:
    /// the previous one stays in force. Reported once per version. Or a
    /// file was added whose policy cannot be known.
    Invalid,
    /// The policy cannot be had; the previous one stays in force or every
    /// request is refused, as [`WhenUnavailable`] says. Reported when it
    /// starts, and when the reason changes.
    Unavailable,
    /// The policy can be had again, unchanged.
    Available,
    /// A new version says `deprecated: true`: the policy is no longer
    /// applied. The store keeps its name and serial.
    Deprecated,
    /// The source no longer gives the policy, and it is no longer applied:
    /// a central server no longer gives it to the program. (From a folder,
    /// a policy no file says any more is [`Invalid`](ChangeKind::Invalid),
    /// and stays in force.)
    Withdrawn,
    /// The source no longer gives the policy, and it stays in force: with
    /// signatures ([`StoreBuilder::signed_by`]), only a signed deprecation
    /// takes a policy away; or the others do not go together without it (it
    /// fills in what one of them requires). Reported once.
    Kept,
}

/// Why [`Store::guard`] could not give a guard: the policies could not be
/// read the first time, or one is invalid.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreError {
    /// The source could not give it.
    Unavailable(String),
    /// It is invalid, or below the local floor.
    Invalid(PolicyError),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Unavailable(why) => {
                write!(f, "the policies cannot be had: {}", one_line(why))
            }
            StoreError::Invalid(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::Invalid(error) => Some(error),
            StoreError::Unavailable(_) => None,
        }
    }
}

type Listener = Arc<dyn Fn(&Change) + Send + Sync>;

/// The shortest interval of [`StoreBuilder::every`]: a shorter one would
/// read the source without pause.
pub const SHORTEST_INTERVAL: Duration = Duration::from_millis(10);

/// A policy of the store's set: the version in force, deprecated or not.
#[derive(Clone)]
struct Member {
    name: String,
    policy: Arc<Policy>,
    /// The SHA-256 of its text: a new fingerprint with the same text (a
    /// server that changed an attribute) is not a new version.
    content: String,
    /// The fingerprint of the version in force.
    fingerprint: String,
}

/// The policies of a store, and the guards they are in force in.
#[derive(Clone, Default)]
struct Set {
    /// Whether the source was read whole once: the first guard reads it.
    read: bool,
    /// By name.
    members: Vec<Member>,
    /// The members not deprecated, and those as one, under the floor.
    in_force: Vec<Arc<Policy>>,
    combined: Option<Arc<Policy>>,
    /// What was reported of a policy and not put in force (an invalid
    /// version's fingerprint, or why it cannot be had), and the report, so
    /// that it is reported once.
    reported: HashMap<String, (String, String)>,
    /// The fingerprint and the text of the last version of each policy
    /// refused for what the others say, to try it again when the set changes.
    /// Only those that `reported` still names count.
    refused: HashMap<String, (String, String)>,
    /// Why the source cannot be read, while it cannot.
    unavailable: Option<String>,
    /// The guards; those the program no longer holds are dropped.
    guards: Vec<Guard>,
    /// The highest serial taken of each policy under each key, with the
    /// content of that version, as [`StoreBuilder::remember_serials`] keeps
    /// them.
    remembered: HashMap<String, Vec<Seen>>,
    /// The turn with their file, or why there is none, from the first version
    /// that is compared with them until they are written.
    turn: Option<Result<Turn, String>>,
    /// The names the source gave at its last read.
    given: Vec<String>,
    /// The files whose policy is not known at the last read, and why, so
    /// that they are reported once.
    unread: String,
}

impl Set {
    /// The set as it is, without its guards: what [`Shared::commit`] goes
    /// back to.
    fn before(&mut self) -> Set {
        let guards = std::mem::take(&mut self.guards);
        let before = self.clone();
        self.guards = guards;
        before
    }

    /// The policies held that are deprecated.
    fn deprecated(&self) -> Vec<Arc<Policy>> {
        self.members
            .iter()
            .filter(|member| member.policy.deprecated())
            .map(|member| Arc::clone(&member.policy))
            .collect()
    }

    fn held(&self) -> HashMap<String, Vec<String>> {
        let mut held: HashMap<String, Vec<String>> = HashMap::new();
        for member in &self.members {
            held.entry(member.name.clone())
                .or_default()
                .push(member.fingerprint.clone());
        }
        for (name, (reported, _)) in &self.reported {
            held.entry(name.clone()).or_default().push(reported.clone());
        }
        held
    }

    fn names(&self) -> String {
        let names: Vec<&str> = self
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect();
        names.join(", ")
    }

    fn member(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|member| member.name == name)
    }
}

/// Why a version a server pushed was not put in force.
pub(crate) enum Pushed {
    /// It is invalid, or below the floor, or at odds with the other
    /// policies: why.
    Invalid(String),
    /// Nobody can say whether it is new or was taken away: the source cannot
    /// be read, for the reason given. Nothing is remembered of it.
    Unread,
}

pub(crate) struct Shared {
    source: Source,
    floor: Option<Policy>,
    /// The keys a policy must be signed with, if any.
    trusted: Vec<TrustedKey>,
    when_unavailable: WhenUnavailable,
    /// Where the serials are remembered, if anywhere.
    serials: Option<PathBuf>,
    set: Mutex<Set>,
    /// Held while a source is read: one read at a time, and none with
    /// `set` held, so that a guard is never kept waiting by a slow server.
    reading: Mutex<()>,
    listener: Mutex<Option<Listener>>,
    /// The connections that may be checked, and the last check.
    pub(crate) checks: Mutex<Checks>,
    /// Nothing of a central server is taken any more.
    pub(crate) closed: AtomicBool,
}

thread_local! {
    /// Whether this thread is in a listener of changes: what ends a store
    /// waits for nothing there, since another thread may be waiting for it.
    static TELLING: Cell<bool> = const { Cell::new(false) };
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A listener that panicked leaves nothing half done here.
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The most bytes kept of why a version was refused.
const LONGEST_REASON: usize = 4096;

/// The most bytes read of a file of serials.
const MAX_SERIALS: usize = 16 * 1024 * 1024;

/// The serials remembered in `path`: none if there is no such file. Each policy
/// has those of each key under `keys` and, beside it, what a version before
/// 1.6.0 wrote and still reads: the highest. Without `keys` a version before it
/// wrote the file, and that one is of no key.
fn load_serials(path: &Path) -> Result<HashMap<String, Vec<Seen>>, String> {
    let text = match crate::folder::read_text(path, MAX_SERIALS) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let wrong = || format!("{}: not a file of serials", path.display());
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|_| wrong())?;
    let seen = |key: &str, entry: &serde_json::Value| {
        Some(Seen {
            key: (!key.is_empty()).then(|| key.to_string()),
            serial: entry["serial"].as_u64()?,
            version: entry["content"].as_str()?.to_string(),
            // A file of a version that did not say it: not deprecated.
            deprecated: entry
                .get("deprecated")
                .map_or(Some(false), serde_json::Value::as_bool)?,
        })
    };
    let mut serials = HashMap::new();
    for (name, entry) in value.as_object().ok_or_else(wrong)? {
        let all: Option<Vec<Seen>> = match entry.get("keys") {
            None => seen("", entry).map(|one| vec![one]),
            Some(keys) => keys
                .as_object()
                .and_then(|keys| keys.iter().map(|(key, entry)| seen(key, entry)).collect()),
        };
        serials.insert(name.clone(), all.ok_or_else(wrong)?);
    }
    Ok(serials)
}

/// The turn of this process with the file of serials, which others of the program
/// may keep theirs in, until it is dropped: with the file `<path>.lock`.
#[derive(Clone)]
struct Turn {
    _lock: Arc<std::fs::File>,
    /// What the file has: nobody else writes in it meanwhile.
    there: HashMap<String, Vec<Seen>>,
}

impl Turn {
    fn take(path: &Path) -> Result<Turn, String> {
        let mut turn = path.as_os_str().to_owned();
        turn.push(".lock");
        let mut options = std::fs::OpenOptions::new();
        // Whoever can write beside it may have put a link there: what it leads to
        // is neither emptied nor opened.
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::custom_flags(
            &mut options,
            libc::O_NOFOLLOW | libc::O_NONBLOCK,
        );
        let lock = options.open(turn).map_err(|error| error.to_string())?;
        // A file system without locks: two that write at once may lose one.
        let _ = lock.lock();
        Ok(Turn {
            _lock: Arc::new(lock),
            there: load_serials(path)?,
        })
    }
}

/// Writes `serials` to `path` whole: to a file beside it, then renamed.
fn save_serials(path: &Path, serials: &HashMap<String, Vec<Seen>>) -> Result<(), String> {
    let entry = |one: &Seen| {
        serde_json::json!({
            "serial": one.serial,
            "content": one.version,
            "deprecated": one.deprecated,
        })
    };
    let mut entries = serde_json::Map::new();
    for (name, seen) in serials {
        let Some(highest) = seen.iter().max_by_key(|one| one.serial) else {
            continue;
        };
        let mut written = entry(highest);
        let key = |one: &Seen| one.key.clone().unwrap_or_default();
        written["keys"] = seen.iter().map(|one| (key(one), entry(one))).collect();
        entries.insert(name.clone(), written);
    }
    let text = format!("{:#}\n", serde_json::Value::Object(entries));
    crate::admin::write_whole(path, text.as_bytes()).map_err(|error| error.to_string())
}

fn invalid(message: String) -> PolicyError {
    PolicyError::Invalid(crate::yaml::Problem {
        line: 0,
        column: 0,
        key: String::new(),
        message,
    })
}

impl Shared {
    /// What identifies the text of a version: with signatures, the part
    /// signed, so that the same policy signed again is not a new version.
    fn content(&self, text: &str) -> Result<String, String> {
        let signed = if self.trusted.is_empty() {
            None
        } else {
            crate::signature::split(text).map(|(body, _)| body)
        };
        Ok(hex(&sha256(signed.unwrap_or(text).as_bytes())?))
    }

    /// Takes the turn with the file of serials, if there is one, until
    /// [`commit`](Shared::commit): what other processes took is remembered here
    /// too, and of two versions of one serial, theirs.
    fn take_turn(&self, set: &mut Set) {
        let Some(path) = self.serials.as_ref().filter(|_| set.turn.is_none()) else {
            return;
        };
        let turn = Turn::take(path);
        for (name, there) in turn.iter().flat_map(|turn| &turn.there) {
            let own = set.remembered.entry(name.clone()).or_default();
            there.iter().for_each(|one| see(own, one.clone()));
        }
        set.turn = Some(turn);
    }

    /// The policy in `text`, given as `name`, if it can be put in the set as
    /// far as it goes alone: valid, signed if the store wants it, and later
    /// than the version in force (or than the one remembered) if signed.
    fn version(
        &self,
        set: &mut Set,
        name: &str,
        text: &str,
        content: &str,
    ) -> Result<Policy, PolicyError> {
        let policy = if self.trusted.is_empty() {
            Policy::from_yaml(text)?
        } else {
            Policy::from_signed_yaml(text, &self.trusted)?
        };
        if policy.name() != name {
            return Err(invalid(format!(
                "the policy {name:?} is named {:?} inside",
                policy.name()
            )));
        }
        if let Some(member) = set.member(name)
            && !self.trusted.is_empty()
            && policy.serial() <= member.policy.serial()
        {
            // Signed versions only move forward: an older one, signed
            // then, cannot be brought back.
            return Err(PolicyError::Invalid(crate::yaml::Problem {
                line: 0,
                column: 0,
                key: "serial".into(),
                message: format!(
                    "serial {} is not above {}, the serial of the version in force: a signed policy is replaced only by a later one",
                    policy.serial(),
                    member.policy.serial()
                ),
            }));
        }
        if !self.trusted.is_empty() {
            self.take_turn(set);
        }
        // After a restart, or if another process took it: the version remembered,
        // or a later one.
        if !self.trusted.is_empty()
            && let Some(seen) = set.remembered.get(name)
            && let Some(last) = not_after(&counted(seen, &self.trusted), policy.serial(), content)
        {
            return Err(PolicyError::Invalid(crate::yaml::Problem {
                line: 0,
                column: 0,
                key: "serial".into(),
                message: format!(
                    "serial {} is older than the version with serial {} this program took before (remembered in {})",
                    policy.serial(),
                    last.serial,
                    self.serials
                        .as_ref()
                        .map_or(String::new(), |path| path.display().to_string())
                ),
            }));
        }
        Ok(policy)
    }

    /// Whether the set goes together, and with the floor, once `new` are in
    /// the place of the versions in force of the same policies.
    fn fits(&self, set: &Set, new: &[&Policy]) -> Result<(), PolicyError> {
        let mut members: Vec<&Policy> = set
            .in_force
            .iter()
            .map(AsRef::as_ref)
            .filter(|member| new.iter().all(|new| new.name() != member.name()))
            .collect();
        members.extend(new.iter().filter(|new| !new.deprecated()));
        combine(&members, self.floor.as_ref())
            .map(drop)
            .map_err(PolicyError::Invalid)
    }

    /// Puts `versions` (each its policy, content and fingerprint) in the set,
    /// all or none: whether they go together is asked once they are all
    /// there, so their order does not matter.
    fn put_together(
        &self,
        set: &mut Set,
        versions: Vec<(Policy, String, String)>,
    ) -> Result<Vec<Change>, PolicyError> {
        let policies: Vec<&Policy> = versions.iter().map(|(policy, ..)| policy).collect();
        self.fits(set, &policies)?;
        let changes = versions
            .into_iter()
            .map(|(policy, content, fingerprint)| self.put(set, policy, content, fingerprint))
            .collect();
        self.recombine(set);
        Ok(changes)
    }

    /// Takes the policies `gone` out of the set, all at once or, if the rest
    /// do not go together without them, those that can be. Gives those taken
    /// out, and why another was not.
    fn withdraw(&self, set: &mut Set, gone: &[String]) -> (Vec<String>, String) {
        let mut out: Vec<String> = Vec::new();
        let mut why = String::new();
        let alone = gone.iter().map(std::slice::from_ref);
        let tries: Vec<&[String]> = std::iter::once(gone).chain(alone).collect();
        loop {
            let before = out.len();
            for names in &tries {
                if names.iter().any(|name| out.contains(name)) {
                    continue;
                }
                let rest: Vec<&Policy> = set
                    .members
                    .iter()
                    .filter(|member| !names.contains(&member.name) && !member.policy.deprecated())
                    .map(|member| member.policy.as_ref())
                    .collect();
                match combine(&rest, self.floor.as_ref()) {
                    Ok(_) => {
                        set.members.retain(|member| !names.contains(&member.name));
                        out.extend(names.iter().cloned());
                    }
                    Err(problem) => why = problem.to_string(),
                }
            }
            // One taken out may have been what needed another.
            if out.len() == before || out.len() == gone.len() {
                break;
            }
        }
        if !out.is_empty() {
            set.reported.retain(|name, _| !out.contains(name));
            self.recombine(set);
        }
        (out, why)
    }

    /// Keeps the serial of `policy` as the highest taken of `name` under the key
    /// `signer`, if the store remembers serials: [`commit`](Shared::commit)
    /// writes them.
    fn remember(
        &self,
        set: &mut Set,
        name: &str,
        signer: Option<&str>,
        policy: &Policy,
        content: &str,
    ) {
        if self.serials.is_none() || self.trusted.is_empty() {
            return;
        }
        let one = Seen {
            key: signer.map(str::to_string),
            serial: policy.serial(),
            version: content.to_string(),
            deprecated: policy.deprecated(),
        };
        see(set.remembered.entry(name.to_string()).or_default(), one);
    }

    /// Works out the members in force as one.
    fn recombine(&self, set: &mut Set) {
        let in_force: Vec<Arc<Policy>> = set
            .members
            .iter()
            .filter(|member| !member.policy.deprecated())
            .map(|member| Arc::clone(&member.policy))
            .collect();
        let members: Vec<&Policy> = in_force.iter().map(AsRef::as_ref).collect();
        match combine(&members, self.floor.as_ref()) {
            Ok(combined) => {
                set.in_force = in_force;
                set.combined = Some(Arc::new(combined));
            }
            // Each version was checked with the others before it went in.
            Err(problem) => {
                log::error!(target: LOG_TARGET, "the policies do not go together: {problem}; those in force stay");
            }
        }
    }

    /// Puts what changed in the set since `before` in force in the guards,
    /// at once, when the serials taken are in their file. If they cannot be
    /// kept there, the set is `before` again, and the error says why: a
    /// version in force and not remembered could be taken back by an older
    /// one after a restart.
    fn commit(&self, set: &mut Set, before: Set) -> Result<(), String> {
        if set.remembered != before.remembered {
            self.take_turn(set);
        }
        // Until it is written.
        let turn = set.turn.take();
        if let Some(path) = &self.serials
            && set.remembered != before.remembered
            && let Some(turn) = &turn
            && let Err(error) = match turn {
                Ok(turn) if turn.there == set.remembered => Ok(()),
                Ok(_) => save_serials(path, &set.remembered),
                Err(why) => Err(why.clone()),
            }
        {
            let guards = std::mem::take(&mut set.guards);
            *set = Set { guards, ..before };
            return Err(format!(
                "the serials cannot be kept in {}: {error}; no new version is put in force without them",
                path.display()
            ));
        }
        let same = match (&set.combined, &before.combined) {
            (Some(now), Some(before)) => Arc::ptr_eq(now, before),
            (now, _) => now.is_none(),
        };
        if !same && let Some(combined) = &set.combined {
            let deprecated = set.deprecated();
            set.guards.retain(Guard::in_use);
            for guard in &set.guards {
                guard.set_set(
                    set.in_force.clone(),
                    Arc::clone(combined),
                    deprecated.clone(),
                );
            }
        }
        Ok(())
    }

    /// What the version `fingerprint` of `name` changes in the set.
    fn apply(&self, set: &mut Set, name: &str, result: Result<Fetched, String>) -> Option<Change> {
        let invalid = |message: String| {
            Some(Change {
                policy: name.to_string(),
                kind: ChangeKind::Invalid,
                message,
            })
        };
        let in_force = set.member(name).is_some();
        let kept = if in_force {
            "the previous one stays in force"
        } else {
            "it is not put in force"
        };
        match result {
            Err(why) => {
                if set
                    .reported
                    .get(name)
                    .is_some_and(|(reported, _)| *reported == why)
                {
                    return None;
                }
                let message = format!("{why}; {kept}");
                set.reported
                    .insert(name.to_string(), (why, message.clone()));
                invalid(message)
            }
            Ok(Fetched::Held(fingerprint)) => {
                if set
                    .member(name)
                    .is_some_and(|member| member.fingerprint == fingerprint)
                {
                    // Back to the version in force: a later invalid version
                    // is reported again, even the same one.
                    set.reported.remove(name);
                }
                None
            }
            Ok(Fetched::New(fingerprint, text)) => {
                let content = match self.content(&text) {
                    Ok(content) => content,
                    Err(why) => return self.apply(set, name, Err(why)),
                };
                // The same text is not a new version, if its signature is
                // good: one stripped or forged is checked as any other. Signed
                // by another key, it is seen under that one too.
                let signer = || match self.trusted.is_empty() {
                    true => Some(None),
                    false => crate::signature::verified(&text, &self.trusted)
                        .map(|(_, key)| Some(key.id()))
                        .ok(),
                };
                if let Some(member) = set.members.iter_mut().find(|member| member.name == name)
                    && member.content == content
                    && let Some(signer) = signer()
                {
                    member.fingerprint = fingerprint;
                    let policy = Arc::clone(&member.policy);
                    set.reported.remove(name);
                    self.remember(set, name, signer, &policy, &content);
                    return None;
                }
                // Whether another policy may change it: what is wrong with a
                // version alone is wrong for good, and its text is not kept.
                let policy = match self.version(set, name, &text, &content) {
                    Err(error) => {
                        let again = matches!(error, PolicyError::Io(_));
                        Err((error, again))
                    }
                    Ok(policy) => match self.fits(set, &[&policy]) {
                        Err(error) => Err((error, true)),
                        Ok(()) => Ok(policy),
                    },
                };
                match policy {
                    Err((error, again)) => {
                        // It is kept, and may have a key of the text, or a
                        // name, as long as the policy.
                        let mut why = error.to_string();
                        if why.len() > LONGEST_REASON {
                            why.truncate(why.floor_char_boundary(LONGEST_REASON));
                            why.push_str("...");
                        }
                        let message = format!("{why}; {kept}");
                        if again {
                            set.refused
                                .insert(name.to_string(), (fingerprint.clone(), text));
                        } else {
                            set.refused.remove(name);
                        }
                        set.reported
                            .insert(name.to_string(), (fingerprint, message.clone()));
                        invalid(message)
                    }
                    Ok(policy) => {
                        let change = self.put(set, policy, content, fingerprint);
                        self.recombine(set);
                        Some(change)
                    }
                }
            }
        }
    }

    /// Makes `policy` a member of the set, in the place of its version
    /// before. The guards have it after [`commit`](Shared::commit).
    fn put(&self, set: &mut Set, policy: Policy, content: String, fingerprint: String) -> Change {
        let name = policy.name().to_string();
        let was_deprecated = set
            .member(&name)
            .is_some_and(|member| member.policy.deprecated());
        let (kind, message) = if policy.deprecated() && !was_deprecated {
            (
                ChangeKind::Deprecated,
                format!("fingerprint {fingerprint}; no longer applied"),
            )
        } else {
            (ChangeKind::Applied, format!("fingerprint {fingerprint}"))
        };
        self.remember(set, &name, policy.signer.as_deref(), &policy, &content);
        let member = Member {
            name: name.clone(),
            policy: Arc::new(policy),
            content,
            fingerprint,
        };
        match set.members.iter_mut().find(|known| known.name == name) {
            Some(known) => *known = member,
            None => {
                set.members.push(member);
                set.members.sort_by(|a, b| a.name.cmp(&b.name));
            }
        }
        set.reported.remove(&name);
        Change {
            policy: name,
            kind,
            message,
        }
    }

    /// After `changes`, tries again the versions refused, which may have been
    /// for another policy that has changed since: each alone, then all at
    /// once, for two that need each other. What goes in is in `changes`, in
    /// the place of its refusal.
    fn retry(&self, set: &mut Set, changes: &mut Vec<Change>) {
        loop {
            let mut waiting: Vec<(String, String, String)> = set
                .refused
                .iter()
                .filter(|(name, (fingerprint, _))| {
                    set.reported
                        .get(*name)
                        .is_some_and(|(reported, _)| reported == fingerprint)
                })
                .map(|(name, (fingerprint, text))| {
                    (name.clone(), fingerprint.clone(), text.clone())
                })
                .collect();
            waiting.sort();
            let mut gone_in: Vec<Change> = Vec::new();
            for (name, fingerprint, text) in &waiting {
                let version = Ok(Fetched::New(fingerprint.clone(), text.clone()));
                let change = self.apply(set, name, version);
                gone_in.extend(change.filter(|change| change.kind != ChangeKind::Invalid));
            }
            if gone_in.is_empty() {
                // shortcut: all that are valid or none, so one that can never
                // go in keeps out two that need each other; try the subsets
                // if that is ever seen.
                let together: Vec<_> = waiting
                    .into_iter()
                    .filter_map(|(name, fingerprint, text)| {
                        let content = self.content(&text).ok()?;
                        let policy = self.version(set, &name, &text, &content).ok()?;
                        Some((policy, content, fingerprint))
                    })
                    .collect();
                if together.len() > 1 {
                    gone_in = self.put_together(set, together).unwrap_or_default();
                }
            }
            if gone_in.is_empty() {
                return;
            }
            changes.retain(|change| {
                change.kind != ChangeKind::Invalid
                    || gone_in.iter().all(|new| new.policy != change.policy)
            });
            changes.extend(gone_in);
        }
    }

    /// What reading the source changes in the set. `strict`, for the first
    /// read: anything that cannot be had or put in force is an error. The
    /// guards get all of it at once, at the end ([`commit`](Shared::commit)).
    fn update(
        &self,
        set: &mut Set,
        listing: Result<Listing, String>,
        strict: bool,
    ) -> Result<Vec<Change>, StoreError> {
        let before = set.before();
        let mut changes = Vec::new();
        let listing = match listing {
            Ok(listing) => listing,
            Err(why) if strict => return Err(StoreError::Unavailable(why)),
            Err(why) => return Ok(self.unavailable(set, why)),
        };
        if strict && !listing.unread.is_empty() {
            return Err(StoreError::Unavailable(format!(
                "not read: {}",
                listing.unread.join("; ")
            )));
        }
        let given: Vec<String> = listing
            .policies
            .iter()
            .map(|(name, _)| name.clone())
            .collect();
        // What the guards cannot have of a policy they had: with
        // `WhenUnavailable::Refuse`, they refuse every request for it.
        let mut lost: Vec<String> = listing
            .policies
            .iter()
            .filter_map(|(name, result)| match result {
                Err(why) if set.member(name).is_some() => Some(format!("{name}: {why}")),
                _ => None,
            })
            .collect();
        if strict {
            // After a restart: a signed policy taken before, and not
            // deprecated, is taken away by nothing but a signed deprecation.
            let mut missing: Vec<&str> = set
                .remembered
                .iter()
                .filter(|(name, seen)| {
                    // One that only keys trusted no more signed was applied too.
                    let counted = counted(seen, &self.trusted);
                    let last = last(&counted).or_else(|| last(&seen.iter().collect::<Vec<_>>()));
                    last.is_some_and(|last| !last.deprecated) && !given.contains(name)
                })
                .map(|(name, _)| name.as_str())
                .collect();
            if !missing.is_empty() {
                missing.sort_unstable();
                return Err(StoreError::Unavailable(format!(
                    "not given: {}, signed policies this program applied before (remembered in {}); only a signed deprecation takes one away",
                    missing.join(", "),
                    self.serials
                        .as_ref()
                        .map_or(String::new(), |path| path.display().to_string())
                )));
            }
        }
        if strict {
            let mut versions = Vec::new();
            for (name, result) in listing.policies {
                match result.map_err(StoreError::Unavailable)? {
                    Fetched::New(fingerprint, text) => {
                        let content = self.content(&text).map_err(StoreError::Unavailable)?;
                        let policy = self
                            .version(set, &name, &text, &content)
                            .map_err(StoreError::Invalid)?;
                        versions.push((policy, content, fingerprint));
                    }
                    // Nothing is held before the first read.
                    Fetched::Held(_) => {}
                }
            }
            changes = self
                .put_together(set, versions)
                .map_err(StoreError::Invalid)?;
        } else {
            for (name, result) in listing.policies {
                changes.extend(self.apply(set, &name, result));
            }
        }
        let gone: Vec<String> = set
            .members
            .iter()
            .map(|member| member.name.clone())
            .filter(|name| !given.contains(name))
            .collect();
        let folder = matches!(self.source.0, Kind::Folder(_));
        let (withdrawn, needed) = if listing.unread.is_empty()
            && !folder
            && self.trusted.is_empty()
            && !gone.is_empty()
        {
            self.withdraw(set, &gone)
        } else {
            Default::default()
        };
        let unread = listing.unread.join("; ");
        // With a policy gone, they are in what is said of it.
        let unread_alone = gone.is_empty() && !unread.is_empty();
        for name in gone {
            // A file not read may hold it: nothing is taken away then.
            let (kind, why) = if !listing.unread.is_empty() {
                (
                    ChangeKind::Invalid,
                    format!(
                        "not found, and these were not read: {unread}; the version in force stays"
                    ),
                )
            } else if folder {
                // A file removed by mistake takes nothing away (0037).
                (
                    ChangeKind::Invalid,
                    format!(
                        "no file says name: {name}; the version in force stays: a policy is taken away by a version that says deprecated: true"
                    ),
                )
            } else if !self.trusted.is_empty() {
                if set
                    .member(&name)
                    .is_some_and(|member| member.policy.deprecated())
                {
                    // Not applied already; held for its serial.
                    continue;
                }
                (
                    ChangeKind::Kept,
                    "no longer given; it stays in force: with signatures, only a signed deprecation takes a policy away".to_string(),
                )
            } else if withdrawn.contains(&name) {
                changes.push(Change {
                    policy: name,
                    kind: ChangeKind::Withdrawn,
                    message: "no longer given; no longer applied".into(),
                });
                continue;
            } else {
                (
                    ChangeKind::Kept,
                    format!(
                        "no longer given; it stays in force: the others do not go together without it: {needed}"
                    ),
                )
            };
            if folder {
                lost.push(format!("{name}: {why}"));
            }
            if set
                .reported
                .get(&name)
                .is_some_and(|(reported, _)| *reported == why)
            {
                continue;
            }
            set.reported
                .insert(name.clone(), (why.clone(), why.clone()));
            changes.push(Change {
                policy: name,
                kind,
                message: why,
            });
        }
        // A version refused of a policy no longer given is not to go in.
        let Set {
            members,
            reported,
            refused,
            ..
        } = &mut *set;
        refused.retain(|name, _| given.contains(name));
        reported.retain(|name, _| {
            given.contains(name) || members.iter().any(|member| member.name == *name)
        });
        if !changes.is_empty() {
            self.retry(set, &mut changes);
        }
        set.given = given;
        match self.commit(set, before) {
            Ok(()) => {}
            Err(why) if strict => return Err(StoreError::Unavailable(why)),
            Err(why) => return Ok(self.unavailable(set, why)),
        }
        if !lost.is_empty() && self.when_unavailable == WhenUnavailable::Refuse {
            changes.extend(self.unavailable(set, lost.join("; ")));
        } else if set.unavailable.take().is_some() {
            set.guards.retain(Guard::in_use);
            for guard in &set.guards {
                guard.set_available();
            }
            if changes.is_empty() {
                changes.push(Change {
                    policy: set.names(),
                    kind: ChangeKind::Available,
                    message: "unchanged".into(),
                });
            }
        }
        if unread_alone && set.unread != unread {
            changes.push(Change {
                policy: String::new(),
                kind: ChangeKind::Invalid,
                message: format!("not read: {unread}"),
            });
        }
        set.unread = unread;
        Ok(changes)
    }

    /// The policies cannot be had, for `why`: reported once for each
    /// reason; with [`WhenUnavailable::Refuse`], the guards refuse every
    /// request until they can (again here, since a policy the program put in
    /// force by hand lifts it).
    fn unavailable(&self, set: &mut Set, why: String) -> Vec<Change> {
        let refuse = self.when_unavailable == WhenUnavailable::Refuse;
        if refuse {
            set.guards.retain(Guard::in_use);
            for guard in &set.guards {
                guard.set_unavailable(why.clone());
            }
        }
        if set.unavailable.as_ref() == Some(&why) {
            return Vec::new();
        }
        let kept = if refuse {
            "the guards that enforce refuse every request until they can"
        } else {
            "the last valid ones stay in force"
        };
        let change = Change {
            policy: set.names(),
            kind: ChangeKind::Unavailable,
            message: format!("{why}; {kept}"),
        };
        set.unavailable = Some(why);
        vec![change]
    }

    /// Whether the policies cannot be had now.
    pub(crate) fn lost(&self) -> bool {
        lock(&self.set).unavailable.is_some()
    }

    /// Whether the store still applies the policy of the central server's
    /// object `id` (`<name>-<digest>`), in whichever version, after it
    /// was told it is no longer given: why, if it does.
    pub(crate) fn keeps(&self, id: &str) -> Option<String> {
        let name = id.rsplit_once('-').map_or(id, |(name, _)| name);
        let set = lock(&self.set);
        // A deprecated policy is not applied: nothing is kept.
        set.member(name)
            .filter(|member| !member.policy.deprecated())?;
        match &set.unavailable {
            // Why is the program's alone, as in `check::told`: its logs have it.
            Some(_) => Some(format!(
                "the policy {name:?} is kept: the policies cannot be had; those in force stay"
            )),
            // Still given: nothing to keep.
            None if set.given.iter().any(|given| given == name) => None,
            None if !self.trusted.is_empty() => Some(format!(
                "the policy {name:?} is kept: with signatures, only a signed deprecation takes a policy away"
            )),
            None => Some(format!(
                "the policy {name:?} is kept: the others do not go together without it"
            )),
        }
    }

    /// A version of the policy `name` the server pushed: applied as a
    /// refresh would. `Ok` if it is in force now, or was already, or came
    /// after a newer one or after the policy was taken away; the refusal
    /// says why not. A policy not given is not applied while the source
    /// cannot be read: it may have been taken away, and the store reads its
    /// source again with the server's next message.
    pub(crate) fn pushed(
        &self,
        name: &str,
        fingerprint: String,
        text: String,
    ) -> Result<(), Pushed> {
        if name.len() > MAX_NAME {
            return Err(Pushed::Invalid(format!(
                "the name of a policy has at most {MAX_NAME} bytes"
            )));
        }
        let mut reading = lock(&self.reading);
        let mut set = lock(&self.set);
        // Not given at the last read: new, or taken away while this push
        // was on its way. The source says which.
        let not_given = |set: &Set| {
            set.read && set.member(name).is_none() && !set.given.iter().any(|given| given == name)
        };
        if self.trusted.is_empty() && not_given(&set) {
            drop(set);
            drop(reading);
            self.refresh();
            reading = lock(&self.reading);
            set = lock(&self.set);
            if not_given(&set) {
                return match &set.unavailable {
                    Some(_) => Err(Pushed::Unread),
                    None => Ok(()),
                };
            }
        }
        if set
            .member(name)
            .is_some_and(|member| member.fingerprint == fingerprint)
        {
            set.reported.remove(name);
            return Ok(());
        }
        if let Some((reported, why)) = set.reported.get(name)
            && *reported == fingerprint
        {
            return Err(Pushed::Invalid(why.clone()));
        }
        // A server's serials never go down: one below that in force is a push
        // that came late, after a refresh read a newer version. The source
        // says what is in force. Signed, `version` refuses it.
        if self.trusted.is_empty()
            && let Some(member) = set.member(name)
            && Policy::from_yaml(&text)
                .is_ok_and(|late| late.name() == name && late.serial() < member.policy.serial())
        {
            drop(set);
            drop(reading);
            self.refresh();
            return Ok(());
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(Pushed::Invalid("the store was closed".into()));
        }
        let before = set.before();
        let change = self.apply(&mut set, name, Ok(Fetched::New(fingerprint, text)));
        // Refused for a reason said before, which is told once and is one still.
        if change.is_none()
            && let Some((_, why)) = set.reported.get(name)
        {
            let why = why.clone();
            set.turn = None;
            return Err(Pushed::Invalid(why));
        }
        // Of a policy the server does not give, nothing is kept of a version that
        // cannot go in later.
        if not_given(&set) && !set.refused.contains_key(name) {
            set.reported.remove(name);
        }
        let mut changes: Vec<Change> = change.into_iter().collect();
        if !changes.is_empty() {
            self.retry(&mut set, &mut changes);
        }
        let kept = self.commit(&mut set, before);
        if let Err(why) = &kept {
            changes = self.unavailable(&mut set, why.clone());
        }
        drop(set);
        drop(reading);
        let refused = match kept {
            // Why is the program's alone: it names a file of it.
            Err(_) => Some(
                "the program cannot keep the serials of its policies: it takes no new version until it can"
                    .to_string(),
            ),
            Ok(()) => changes
                .iter()
                .find(|change| change.policy == name && change.kind == ChangeKind::Invalid)
                .map(|change| change.message.clone()),
        };
        self.tell(&mut changes);
        refused.map_or(Ok(()), |why| Err(Pushed::Invalid(why)))
    }

    pub(crate) fn refresh(&self) -> Vec<Change> {
        let reading = lock(&self.reading);
        let held = {
            let set = lock(&self.set);
            if !set.read {
                return Vec::new();
            }
            set.held()
        };
        let listing = self.source.fetch(&held);
        let mut changes = {
            let mut set = lock(&self.set);
            // Closed while it was read: the guards keep what they have.
            if self.closed.load(Ordering::SeqCst) {
                self.source.disconnect();
                return Vec::new();
            }
            self.update(&mut set, listing, false).unwrap_or_default()
        };
        drop(reading);
        self.tell(&mut changes);
        changes
    }

    /// Logs `changes` and gives them to the listener, with no lock held. A
    /// listener that panics is logged, and the store goes on. Each message is
    /// put on one line: it may have a text of the server, or of a file.
    fn tell(&self, changes: &mut [Change]) {
        for change in changes {
            change.message = one_line(&change.message);
            let line = format!(
                "policy {:?}: {:?}: {}",
                change.policy, change.kind, change.message
            );
            match change.kind {
                ChangeKind::Applied | ChangeKind::Available => {
                    log::info!(target: LOG_TARGET, "{line}")
                }
                ChangeKind::Invalid
                | ChangeKind::Unavailable
                | ChangeKind::Deprecated
                | ChangeKind::Withdrawn
                | ChangeKind::Kept => {
                    log::warn!(target: LOG_TARGET, "{line}")
                }
            }
            // Asked each time: told of the one before, it may have closed the store.
            let listener = lock(&self.listener).clone();
            if let Some(listener) = listener {
                let outer = TELLING.replace(true);
                let told = std::panic::catch_unwind(AssertUnwindSafe(|| listener(change)));
                TELLING.set(outer);
                if told.is_err() {
                    log::error!(target: LOG_TARGET, "a listener of changes failed; the store goes on");
                }
            }
        }
    }
}

/// `given`, or `default` if it is zero: an option at zero is one not given,
/// in every language.
pub(crate) fn or_default<T: Default + PartialEq>(given: T, default: T) -> T {
    if given == T::default() {
        default
    } else {
        given
    }
}

/// How a [`Store`] is made: [`Store::builder`].
#[derive(Debug)]
#[must_use]
pub struct StoreBuilder {
    source: Source,
    every: Option<Duration>,
    floor: Option<Policy>,
    trusted: Vec<TrustedKey>,
    when_unavailable: WhenUnavailable,
    reconnect: (Duration, Duration),
    serials: Option<PathBuf>,
}

/// The waits of [`StoreBuilder::reconnect_between`] by default: 1 second,
/// growing to 5 minutes.
pub const RECONNECT_BETWEEN: (Duration, Duration) =
    (Duration::from_secs(1), Duration::from_secs(300));

impl StoreBuilder {
    /// Refreshes every `interval` (at least [`SHORTEST_INTERVAL`]), on a
    /// thread of the store's own. Without it, and with zero, there is no
    /// thread, and the program calls [`Store::refresh`].
    pub fn every(mut self, interval: Duration) -> StoreBuilder {
        self.every = (!interval.is_zero()).then(|| interval.max(SHORTEST_INTERVAL));
        self
    }

    /// A local policy whose rules every policy of the store is put under
    /// ([`Policy::under`]): no policy from outside can lower it. A policy
    /// whose recipes break it is invalid.
    pub fn floor(mut self, floor: Policy) -> StoreBuilder {
        self.floor = Some(floor);
        self
    }

    /// Accepts only policies signed with the private key of `key`, or of
    /// another key given here: a policy not signed by one is invalid,
    /// wherever it comes from. Without it, no signature is asked for (the
    /// default). Several keys let the signing key be changed without
    /// stopping the programs: trust the new one, sign with it, then stop
    /// trusting the old one.
    pub fn signed_by(mut self, key: TrustedKey) -> StoreBuilder {
        self.trusted.push(key);
        self
    }

    /// For a [`Source::central`]: after its connection is lost, the store
    /// waits `shortest` before opening it again, and twice as long after
    /// each attempt that fails, up to `longest`; each wait is cut by a
    /// random part of up to half, so that a thousand programs do not all
    /// come back at once. [`RECONNECT_BETWEEN`] by default: 1 second to 5
    /// minutes, and zero is the default of each. `shortest` is at least
    /// [`SHORTEST_INTERVAL`], and `longest` at least `shortest`.
    pub fn reconnect_between(mut self, shortest: Duration, longest: Duration) -> StoreBuilder {
        let shortest = or_default(shortest, RECONNECT_BETWEEN.0).max(SHORTEST_INTERVAL);
        self.reconnect = (
            shortest,
            or_default(longest, RECONNECT_BETWEEN.1).max(shortest),
        );
        self
    }

    /// With [`signed_by`](StoreBuilder::signed_by): keeps in the file at
    /// `path` the highest serial taken of each policy, so that a program
    /// that starts again takes no older signed version than it had (and no
    /// other version with the same serial), and so that a policy it applied
    /// is not dropped because it is no longer given: unless its last version
    /// taken was a deprecation, the first guard fails then
    /// ([`StoreError::Unavailable`]). The file is JSON, written whole each
    /// time a serial rises, before the version is put in force: while it
    /// cannot be written, the versions in force stay, and the policies are
    /// [`Unavailable`](ChangeKind::Unavailable). A missing file is a first
    /// start, and one that cannot be read, or written the first time, makes
    /// the first guard fail. Off by default: the library writes no file it
    /// was not asked for.
    ///
    /// The highest serial of each key is kept apart (from 1.6.0 on), and only
    /// those of the keys trusted now count: once a key is trusted no more, what
    /// it signed says nothing of the versions of the others, whose own serials
    /// still do. Trusted again, its serial counts again. A file of a version
    /// before is read: the serials in it, of which it does not say the key,
    /// count whatever the keys, and stay when it is written.
    ///
    /// The processes of one program may give the same `path`: before each new
    /// version, a process reads the file again, takes nothing older than what the
    /// others took, and keeps their higher serials. They take turns with the file
    /// `<path>.lock`. Two programs give two paths: each asks for
    /// every policy of its file.
    pub fn remember_serials(mut self, path: impl Into<PathBuf>) -> StoreBuilder {
        self.serials = Some(path.into());
        self
    }

    /// What to do when a policy cannot be had; [`WhenUnavailable::KeepLast`]
    /// by default.
    pub fn when_unavailable(mut self, when: WhenUnavailable) -> StoreBuilder {
        self.when_unavailable = when;
        self
    }

    /// The store. It reads nothing yet: the first guard reads every policy
    /// of the source, and then, from a central server, the store listens.
    pub fn build(self) -> Store {
        let listened = self.source.listened();
        let shared = Arc::new(Shared {
            source: self.source,
            floor: self.floor,
            trusted: self.trusted,
            when_unavailable: self.when_unavailable,
            serials: self.serials,
            set: Mutex::new(Set::default()),
            reading: Mutex::new(()),
            listener: Mutex::new(None),
            checks: Mutex::default(),
            closed: AtomicBool::new(false),
        });
        let (stop, thread) = match self.every {
            None => (None, None),
            Some(interval) => {
                let (stop, stopped) = mpsc::channel::<()>();
                let shared = Arc::clone(&shared);
                let thread = std::thread::Builder::new()
                    .name("kmipkit-agility-store".into())
                    .spawn(move || {
                        while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(interval) {
                            // Nothing that fails in one refresh stops the
                            // next ones.
                            if std::panic::catch_unwind(AssertUnwindSafe(|| shared.refresh()))
                                .is_err()
                            {
                                log::error!(target: LOG_TARGET, "a refresh of the store panicked; the next one runs as planned");
                            }
                        }
                    })
                    .expect("a thread for the store");
                (Some(stop), Some(thread))
            }
        };
        Store {
            running: Arc::new(Running {
                shared: Arc::clone(&shared),
                stop: Mutex::new(stop),
                thread: Mutex::new(thread),
                channel: Mutex::new(None),
            }),
            shared,
            refreshes: self.every.is_some(),
            listened: listened.map(|connect| (connect, self.reconnect)),
        }
    }
}

/// Policies read from a [`Source`], kept up to date, and put in force in
/// the [`Guard`]s it gives. A guard of a store is a guard like any other:
/// give its [`hook`](Guard::hook) to clients and pools. Ask for it once and
/// clone it: each call of [`Store::guard`] makes a guard of its own, which
/// the store keeps up to date as long as the program holds it.
///
/// A store that is dropped while one of its guards, a clone of it or its hook is
/// in use goes on keeping them up to date, and ends with the last of them;
/// [`close`](Store::close) ends it at once. A listener ([`Store::on_change`]) that
/// has a guard of its own store is one of those that use it.
pub struct Store {
    pub(crate) shared: Arc<Shared>,
    running: Arc<Running>,
    refreshes: bool,
    /// How to connect to a central server, to listen once the first guard
    /// has read the policies.
    listened: Option<(Connect, (Duration, Duration))>,
}

/// What keeps a store up to date, until it is closed or nobody has it: the
/// store, and each of its guards.
pub(crate) struct Running {
    shared: Arc<Shared>,
    stop: Mutex<Option<Sender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Stops the thread of the connection to a central server.
    channel: Mutex<Option<Sender<()>>>,
}

impl Running {
    fn end(&self) {
        {
            // Not while a refresh puts in force what it read, nor before it looks.
            let _set = lock(&self.shared.set);
            self.shared.closed.store(true, Ordering::SeqCst);
        }
        // The thread of a central server's connection is not waited for: it
        // may be waiting for the server, and it ends by itself.
        drop(lock(&self.channel).take());
        drop(lock(&self.stop).take());
        let thread = lock(&self.thread).take();
        if let Some(thread) = thread
            // From a listener, or on the thread itself, which ends after this
            // refresh.
            && !TELLING.get()
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
        // Its guards may hold the rest for long: neither the connection nor the
        // listener, which may have one of them.
        self.shared.source.disconnect();
        let _listener = lock(&self.shared.listener).take();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.end();
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("source", &self.shared.source)
            .field("refreshes", &self.refreshes)
            .finish_non_exhaustive()
    }
}

impl Store {
    /// A store that reads from `source`.
    pub fn builder(source: Source) -> StoreBuilder {
        StoreBuilder {
            source,
            every: None,
            floor: None,
            trusted: Vec::new(),
            when_unavailable: WhenUnavailable::default(),
            reconnect: RECONNECT_BETWEEN,
            serials: None,
        }
    }

    /// A guard that applies every policy of the store as `mode` says, and
    /// that the store keeps up to date. The first guard reads every policy
    /// of the source, and fails if one cannot be had or put in force: a
    /// program does not start with part of its policies without knowing;
    /// the next ones get the policies in force. A folder with no policy is
    /// an error, and so, later, a folder emptied; a central server may give
    /// none.
    pub fn guard(&self, mode: Mode) -> Result<Guard, StoreError> {
        let reading = lock(&self.shared.reading);
        let first = !lock(&self.shared.set).read;
        let mut changes = Vec::new();
        if first {
            if let Some(path) = &self.shared.serials {
                if self.shared.trusted.is_empty() {
                    log::warn!(target: LOG_TARGET, "serials are remembered only for signed policies: {} is not used", path.display());
                } else {
                    let remembered = load_serials(path).map_err(StoreError::Unavailable)?;
                    for (name, seen) in &remembered {
                        if let Some(line) = passed_over(name, seen, &self.shared.trusted) {
                            log::warn!(target: LOG_TARGET, "{line} (in {})", path.display());
                        }
                    }
                    lock(&self.shared.set).remembered = remembered;
                }
            } else if !self.shared.trusted.is_empty() {
                log::warn!(target: LOG_TARGET, "the serials of signed policies are not remembered: after a restart, an older policy signed then is accepted (remember_serials keeps it out)");
            }
            let listing = self.shared.source.fetch(&HashMap::new());
            let mut set = lock(&self.shared.set);
            let read = self.shared.update(&mut set, listing, true);
            changes = match read {
                Ok(changes) => changes,
                Err(error) => {
                    *set = Set::default();
                    return Err(error);
                }
            };
            set.read = true;
        }
        let guard = {
            let mut set = lock(&self.shared.set);
            set.guards.retain(Guard::in_use);
            let combined = set.combined.clone().unwrap_or_else(|| {
                Arc::new(combine(&[], self.shared.floor.as_ref()).expect("no recipe to check"))
            });
            let mut guard = Guard::with_set(set.in_force.clone(), combined, set.deprecated(), mode);
            if let (Some(why), WhenUnavailable::Refuse) =
                (&set.unavailable, self.shared.when_unavailable)
            {
                guard.set_unavailable(why.clone());
            }
            set.guards.push(guard.clone());
            // Not in the store's own copy, which would keep it for ever.
            guard.store = Some(Arc::clone(&self.running));
            guard
        };
        drop(reading);
        self.shared.tell(&mut changes);
        if first && let Some((connect, reconnect)) = &self.listened {
            *lock(&self.running.channel) = Some(crate::channel::start(
                Arc::downgrade(&self.shared),
                Arc::clone(connect),
                *reconnect,
            ));
        }
        Ok(guard)
    }

    /// Every policy the store holds, deprecated ones too, by name: empty
    /// before the first guard.
    pub fn policies(&self) -> Vec<StoredPolicy> {
        lock(&self.shared.set)
            .members
            .iter()
            .map(|member| StoredPolicy {
                policy: Arc::clone(&member.policy),
                fingerprint: member.fingerprint.clone(),
            })
            .collect()
    }

    /// Reads the source again, and puts in force what changed and is valid,
    /// deprecates and withdraws. Nothing before the first guard. Returns what happened, as
    /// [`on_change`](Store::on_change) is told; nothing for a policy that
    /// did not change.
    pub fn refresh(&self) -> Vec<Change> {
        self.shared.refresh()
    }

    /// Calls `listener` with every [`Change`], besides the log line
    /// ([`LOG_TARGET`]): on the thread that read the policy (the store's,
    /// or the program's in [`refresh`](Store::refresh) and the first
    /// [`guard`](Store::guard) of a policy), with no lock of the store
    /// held. When the program refreshes while the store's thread does, the
    /// two may tell in either order. A listener that panics is logged at
    /// `error`, and the store goes on.
    pub fn on_change(&self, listener: impl Fn(&Change) + Send + Sync + 'static) {
        *lock(&self.shared.listener) = Some(Arc::new(listener));
    }

    /// Takes away the listener of [`on_change`](Store::on_change), if there is
    /// one. The log line stays.
    pub fn clear_listener(&self) {
        *lock(&self.shared.listener) = None;
    }

    /// Lets a central server ask whether the KMS of `connect` can make the
    /// keys of a policy ([`CentralServer::check`](crate::CentralServer::check)):
    /// `connect` is called for each check, on a thread of its own, and only a
    /// *Query* is sent on the connection ([`Policy::check`]). The server is
    /// told `name`, what the KMS says it is and what it can do; a program
    /// that registers none is reported as having none. The same name again
    /// replaces it. Only a [`Source::central`] is ever asked. The policy asked about
    /// is not applied, and a check changes nothing.
    pub fn check_with(
        &self,
        name: impl Into<String>,
        connect: impl Fn() -> Result<Client, Error> + Send + Sync + 'static,
    ) {
        lock(&self.shared.checks).register(name.into(), Arc::new(connect));
    }

    /// Ends the store although its guards are in use: its thread stops, once a
    /// refresh in progress ends (from a listener of changes, its own too,
    /// that is not waited for), its listener is told nothing more, and its guards keep the policies they have; one that
    /// refuses for want of a policy ([`WhenUnavailable::Refuse`]) goes on
    /// refusing. The connection to a [`Source::central`] is not waited for: from
    /// then on it refuses what the server sends, and closes at the server's
    /// next request or when its wait for one ends.
    pub fn close(self) {
        self.running.end();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kmipkit::protocol::attributes::Digest;
    use kmipkit::spec::HashingAlgorithm;

    #[test]
    fn a_digest_without_its_value_says_nothing_of_a_change() {
        let digest = |value: Option<Vec<u8>>| {
            Attribute::Digest(Digest {
                hashing_algorithm: HashingAlgorithm::Sha256.into(),
                digest_value: value,
                key_format_type: None,
            })
        };
        let changed = Attribute::LastChangeDate(7);
        assert_eq!(
            kept_fingerprint("id", &[digest(None), changed.clone()]).as_deref(),
            Some("id changed 7")
        );
        assert_eq!(
            kept_fingerprint("id", &[digest(Some(vec![0xab])), changed]).as_deref(),
            Some("id digest ab")
        );
        assert_eq!(kept_fingerprint("id", &[digest(None)]), None);
    }

    #[test]
    fn a_push_that_comes_late_brings_no_older_version_back() {
        let folder = std::env::temp_dir().join(format!("kmipkit-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let text = |serial| format!("format: 1\nname: payments\nserial: {serial}\n");
        std::fs::write(folder.join("pay.yaml"), text(3)).unwrap();
        let store = Store::builder(Source::folder(&folder)).build();
        let guard = store.guard(Mode::Enforce).unwrap();
        let deprecated = format!("{}deprecated: true\n", text(2));
        assert!(
            store
                .shared
                .pushed("payments", "2".into(), deprecated)
                .is_ok()
        );
        assert_eq!(guard.policies()[0].serial(), 3);
        assert!(store.shared.pushed("payments", "4".into(), text(4)).is_ok());
        assert_eq!(guard.policies()[0].serial(), 4);
        // Nor a policy the source no longer gives.
        let other = "format: 1\nname: other\nserial: 1\n".to_string();
        assert!(store.shared.pushed("other", "1".into(), other).is_ok());
        assert_eq!(guard.policies().len(), 1);
        // One of another policy is no late version of this one.
        let other = "format: 1\nname: other\nserial: 1\n".to_string();
        let told = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&told);
        store.on_change(move |change| lock(&sink).push(change.kind));
        // Pushed again, it has the same answer, and the program is told once.
        for _ in 0..2 {
            assert!(matches!(
                store.shared.pushed("payments", "5".into(), other.clone()),
                Err(Pushed::Invalid(why)) if why.contains("other")
            ));
        }
        assert_eq!(*lock(&told), [ChangeKind::Invalid]);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_policy_that_the_others_need_is_kept_and_the_server_is_told_why() {
        let folder = std::env::temp_dir().join(format!("kmipkit-needed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let rule = |name: &str, rule: &str| {
            let text = format!(
                "format: 1\nname: {name}\nrules:\n  - rule: r\n    operations: [Create]\n    field: Object Group\n    {rule}\n"
            );
            std::fs::write(folder.join(name).with_extension("yaml"), text).unwrap();
        };
        // `a` fills in what `b` requires of the key of `c`.
        rule("a", "fill: payments");
        rule("b", "require: true");
        let recipe = "format: 1\nname: c\nrecipes:\n  dek:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES}\n";
        std::fs::write(folder.join("c.yaml"), recipe).unwrap();
        let store = Store::builder(Source::folder(&folder)).build();
        let guard = store.guard(Mode::Enforce).unwrap();
        assert_eq!(store.shared.keeps("a-1"), None);
        std::fs::remove_file(folder.join("a.yaml")).unwrap();
        store.refresh();
        let why = store.shared.keeps("a-1").unwrap();
        assert!(why.contains("the others do not go together"), "{why}");
        assert_eq!(guard.policies().len(), 3);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_policy_not_given_waits_for_the_source_to_be_read() {
        let folder = std::env::temp_dir().join(format!("kmipkit-unread-{}", std::process::id()));
        let away = folder.with_extension("away");
        let _ = std::fs::remove_dir_all(&folder);
        let _ = std::fs::remove_dir_all(&away);
        std::fs::create_dir_all(&folder).unwrap();
        let text = |name| format!("format: 1\nname: {name}\nserial: 1\n");
        std::fs::write(folder.join("base.yaml"), text("base")).unwrap();
        let store = Store::builder(Source::folder(&folder)).build();
        let guard = store.guard(Mode::Enforce).unwrap();
        assert_eq!(guard.policies().len(), 1);

        // The read that would say whether it is new or was taken away fails,
        // and so does the next.
        std::fs::rename(&folder, &away).unwrap();
        let push = || {
            store
                .shared
                .pushed("payments", "1".into(), text("payments"))
        };
        for _ in 0..2 {
            assert!(matches!(push(), Err(Pushed::Unread)));
            assert_eq!(guard.policies().len(), 1);
        }
        // What a central server is told does not say why: here, the folder.
        let kept = store.shared.keeps("base-1").unwrap();
        assert!(
            kept.contains("cannot be had") && !kept.contains("kmipkit-unread"),
            "{kept}"
        );
        // Read again, it says so; and given again, the same push is taken.
        std::fs::rename(&away, &folder).unwrap();
        assert!(push().is_ok());
        assert_eq!(guard.policies().len(), 1);
        std::fs::write(folder.join("pay.yaml"), text("payments")).unwrap();
        assert!(push().is_ok());
        assert_eq!(guard.policies().len(), 2);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The keys that sign and that are trusted, and a folder with the policy
    /// `base` signed, in its version 1.
    fn signed(test: &str) -> (crate::SigningKey, TrustedKey, PathBuf) {
        let key = openssl::pkey::PKey::generate_ed25519().unwrap();
        let pem = key.private_key_to_pem_pkcs8().unwrap();
        let signing = crate::SigningKey::from_pem(&pem).unwrap();
        let trusted = TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap();
        let folder = std::env::temp_dir().join(format!("kmipkit-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let base = signing.sign("format: 1\nname: base\nserial: 1\n").unwrap();
        std::fs::write(folder.join("base.yaml"), base).unwrap();
        (signing, trusted, folder)
    }

    /// What is not signed, or is another policy, leaves nothing here. What waits
    /// for another policy is tried again.
    #[test]
    fn a_version_pushed_that_can_never_go_in_is_not_kept() {
        let (signing, trusted, folder) = signed("never");
        let store = Store::builder(Source::folder(&folder))
            .signed_by(trusted)
            .build();
        let guard = store.guard(Mode::Enforce).unwrap();
        let push = |name: &str, text: &str| {
            let pushed = store.shared.pushed(name, "1".into(), text.into());
            pushed.map_err(|refused| match refused {
                Pushed::Invalid(why) => why,
                Pushed::Unread => panic!("{name}"),
            })
        };
        let other = signing.sign("format: 1\nname: other\nserial: 1\n").unwrap();
        let long = "n".repeat(1025);
        for (name, text, says) in [
            ("a", "format: 1\nname: a\n", "not signed"),
            ("b", other.as_str(), "named \"other\" inside"),
            (long.as_str(), other.as_str(), "at most 1024 bytes"),
        ] {
            for _ in 0..2 {
                let why = push(name, text).unwrap_err();
                assert!(why.contains(says), "{why}");
            }
        }
        {
            let set = lock(&store.shared.set);
            assert!(set.refused.is_empty() && set.reported.is_empty());
        }
        // Of a policy that is given, it is reported once, and its text is not
        // kept either, nor a reason as long as it.
        let long = "a".repeat(100_000);
        let text = format!("format: 1\n# kmipkit-signature: {long}:YQ==\n");
        let why = push("base", &text).unwrap_err();
        assert!(why.contains("...; the previous one"), "{}", why.len());
        assert!(why.len() < 5000, "{}", why.len());
        assert!(lock(&store.shared.set).refused.is_empty());
        assert_eq!(lock(&store.shared.set).reported.len(), 1);

        let recipe = |algorithm: &str| {
            format!(
                "{{object_type: Symmetric Key, attributes: {{Cryptographic Algorithm: {algorithm}}}}}"
            )
        };
        let needs = format!(
            "format: 1\nname: needs\nserial: 1\nrecipes: {{k: {}}}\n",
            recipe("AES")
        );
        let first = format!(
            "format: 1\nname: first\nserial: 1\nrecipes: {{k: {}}}\n",
            recipe("AES")
        );
        push("first", &signing.sign(&first).unwrap()).unwrap();
        let why = push("needs", &signing.sign(&needs).unwrap()).unwrap_err();
        assert!(why.contains("both have a recipe"), "{why}");
        let gone = "format: 1\nname: first\nserial: 2\n";
        let gone = store
            .shared
            .pushed("first", "2".into(), signing.sign(gone).unwrap());
        assert!(gone.is_ok());
        assert_eq!(guard.policies().len(), 3);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// As in a refresh: with no place to keep the serial, the policies are
    /// unavailable.
    #[test]
    fn a_version_pushed_whose_serial_cannot_be_kept_makes_the_policies_unavailable() {
        use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
        use kmipkit::spec::Operation;
        let (signing, trusted, folder) = signed("no-serial");
        let kept = folder.join("kept");
        std::fs::create_dir(&kept).unwrap();
        let store = Store::builder(Source::folder(&folder))
            .signed_by(trusted)
            .remember_serials(kept.join("serials.json"))
            .when_unavailable(WhenUnavailable::Refuse)
            .build();
        let guard = store.guard(Mode::Enforce).unwrap();
        let told = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&told);
        store.on_change(move |change| lock(&sink).push(change.kind));
        let query = RequestBatchItem::new(Operation::Query, Vec::new());
        let message = RequestMessage::new(kmipkit::Version::V2_1, vec![query]);
        let refuses = || matches!(guard.decide(&message), kmipkit::client::Verdict::Refuse(_));
        assert!(!refuses());

        let away = folder.join("away");
        std::fs::rename(&kept, &away).unwrap();
        let next = signing.sign("format: 1\nname: base\nserial: 2\n").unwrap();
        let pushed = store.shared.pushed("base", "2".into(), next.clone());
        let Err(Pushed::Invalid(why)) = pushed else {
            panic!("taken");
        };
        // Where, only the program knows.
        assert!(
            why.contains("cannot keep") && !why.contains("serials.json"),
            "{why}"
        );
        assert!(refuses());
        assert!(
            store.shared.lost(),
            "the next message reads the source again"
        );
        assert_eq!(*lock(&told), [ChangeKind::Unavailable]);
        assert_eq!(guard.policies()[0].serial(), 1);

        std::fs::rename(&away, &kept).unwrap();
        store.refresh();
        assert!(!refuses());
        assert!(store.shared.pushed("base", "2".into(), next).is_ok());
        assert_eq!(guard.policies()[0].serial(), 2);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_server_has_so_long_to_give_its_policies() {
        assert!(in_time(Instant::now() + READ_WITHIN).is_ok());
        let Err(Failed::Answer(why)) = in_time(Instant::now()) else {
            panic!("still in time");
        };
        assert!(why.contains("in 600 seconds"), "{why}");
    }

    #[test]
    fn a_long_fingerprint_is_its_digest() {
        let long = "i".repeat(2000);
        let one = value_fingerprint(&long, b"a").unwrap();
        assert!(one.starts_with("sha256 ") && one.len() < 100, "{one}");
        assert_ne!(one, value_fingerprint(&long, b"b").unwrap());
        let changed = kept_fingerprint(&long, &[Attribute::LastChangeDate(7)]).unwrap();
        assert!(changed.len() < 100 && changed != one, "{changed}");
    }

    #[test]
    fn a_version_pushed_while_another_policy_is_lost_lifts_no_refusal() {
        use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
        use kmipkit::spec::Operation;
        let folder = std::env::temp_dir().join(format!("kmipkit-refuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let text = |serial| format!("format: 1\nname: payments\nserial: {serial}\n");
        std::fs::write(folder.join("pay.yaml"), text(1)).unwrap();
        let store = Store::builder(Source::folder(&folder))
            .when_unavailable(WhenUnavailable::Refuse)
            .build();
        let guard = store.guard(Mode::Enforce).unwrap();
        let query = RequestBatchItem::new(Operation::Query, Vec::new());
        let message = RequestMessage::new(kmipkit::Version::V2_1, vec![query]);
        let refuses =
            |guard: &Guard| matches!(guard.decide(&message), kmipkit::client::Verdict::Refuse(_));
        assert!(!refuses(&guard));

        let away = folder.with_extension("away");
        let _ = std::fs::remove_dir_all(&away);
        std::fs::rename(&folder, &away).unwrap();
        store.refresh();
        assert!(refuses(&guard));
        assert!(store.shared.pushed("payments", "2".into(), text(2)).is_ok());
        assert_eq!(guard.policies()[0].serial(), 2);
        assert!(refuses(&guard), "the source is still lost");

        std::fs::rename(&away, &folder).unwrap();
        store.refresh();
        assert!(!refuses(&guard));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
