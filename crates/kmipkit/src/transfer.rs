//! Moving the keys and other objects of one KMIP server to another: a change
//! of vendor, a consolidation, a copy for disaster recovery.
//!
//! [`transfer`] is the whole procedure. It reads every object of a server
//! (the *source*), makes it in another (the *target*) with its attributes,
//! its state and its links, and compares what both say of it. It can be
//! rehearsed, stopped and run again, and it writes nothing in the source.
//! Its [`TransferReport`] says what happened to each object, what was lost on
//! the way, and the table of old and new identifiers.
//!
//! ```no_run
//! # fn example(old: &mut kmipkit::Client, new: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
//! use std::path::Path;
//!
//! use kmipkit::transfer::{TransferOptions, transfer};
//!
//! // The same AES key, by its identifier in each server: what the keys are
//! // wrapped with on the way.
//! let options = TransferOptions::everything().wrapping_key("kek-in-old", "kek-in-new");
//! let journal = Path::new("old-hsm.journal");
//!
//! let rehearsal = transfer(old, new, "old-hsm", journal, &options.clone().dry_run(true))?;
//! print!("{}", rehearsal.to_text());
//! let report = transfer(old, new, "old-hsm", journal, &options)?;
//! std::fs::write("identifiers.csv", report.to_csv()).expect("a file");
//! # Ok(()) }
//! ```
//!
//! It is not the *migration* of the package `kmipkit-agility`, which moves
//! *data* from an old key to a new one under a policy, in one server. Here the
//! keys move and the data is not touched.
//!
//! [`docs/transfer.md`] has how to put the wrapping key in both servers, what
//! each way of moving an object loses, and what does not work. It is
//! synchronous only.
//!
//! [`docs/transfer.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/transfer.md

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde_json::{Value as Json, json};

use crate::client::{CallOptions, ErrorKind, UnreadableAttributes};
use crate::codec::OneLine;
use crate::envelope::gcm;
use crate::files::open_regular;
use crate::protocol::attributes::{
    AlternativeName, Attribute, CryptographicParameters, DeactivationReason, Digest, Link,
    RevocationReason,
};
use crate::protocol::objects::{KeyBlock, KeyInformation, KeyValue, ManagedObject};
use crate::protocol::operations::{
    AttributeReference, DeactivateRequest, ExportRequest, GetAttributesRequest, GetRequest,
    ImportRequest, KeyWrappingSpecification, LocateRequest, RegisterRequest, RevokeRequest,
};
use crate::protocol::{Enumerated, Identifier};
use crate::signing::{PublicKey, SigningKey};
use crate::spec::{
    AlternativeNameType, BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask,
    DeactivationReasonCode, EncodingOption, Enumeration, HashingAlgorithm, KeyFormatType,
    KeyWrapType, LinkType, Mask, ObjectType, Operation, PaddingMethod, QueryFunction, ResultReason,
    RevocationReasonCode, State, StorageStatusMask, Tag, WrappingMethod,
};
use crate::ttlv::TagId;
use crate::{Client, Error, Version, transport};

/// How an object that was moved says where it came from: this, the name of the
/// source and the old identifier, as an *Alternative Name*.
const MARK: &str = "kmipkit-transfer:";

/// What *Locate* gives only when it is asked for it by name.
fn not_on_line() -> StorageStatusMask {
    StorageStatusMask::ARCHIVAL_STORAGE | StorageStatusMask::DESTROYED_STORAGE
}

/// How many objects a page of *Locate* is asked for.
const PAGE: i32 = 500;

/// The most objects that are listed: a server that always gives others would
/// never end.
const MOST: usize = 1 << 20;

/// The most bytes that the identifiers of a list have in all, for the same
/// reason: 64 for each of [`MOST`].
const MOST_BYTES: usize = 64 * MOST;

/// How [`transfer`] moves the objects, which begins by saying which:
/// [`everything`](TransferOptions::everything) or
/// [`only`](TransferOptions::only) some. By default no secret material is
/// moved: say how it may travel with
/// [`wrapping_key`](TransferOptions::wrapping_key) or
/// [`allow_clear_material`](TransferOptions::allow_clear_material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferOptions {
    dry_run: bool,
    only: Option<Vec<String>>,
    wrapping_key: Option<(String, String)>,
    allow_clear_material: bool,
    register_only: bool,
    check_use: bool,
}

impl TransferOptions {
    /// All that the client of the source can see. From 2.0.0 on.
    pub fn everything() -> TransferOptions {
        TransferOptions {
            dry_run: false,
            only: None,
            wrapping_key: None,
            allow_clear_material: false,
            register_only: false,
            check_use: false,
        }
    }

    /// Only these objects, by their *Unique Identifier* in the source; an
    /// empty list moves none, and the report says so in its notes.
    pub fn only(ids: impl IntoIterator<Item = impl Into<String>>) -> TransferOptions {
        TransferOptions {
            only: Some(ids.into_iter().map(Into::into).collect()),
            ..TransferOptions::everything()
        }
    }

    /// A rehearsal: asks both servers, says what would happen to each object
    /// and what would be lost, and writes nothing in either, nor writes the
    /// journal. Off by default.
    pub fn dry_run(mut self, dry_run: bool) -> TransferOptions {
        self.dry_run = dry_run;
        self
    }

    /// The key that wraps the others on the way: the same AES key, by its
    /// *Unique Identifier* in the source and in the target. The source wraps
    /// each object with it (AES Key Wrap with Padding, RFC 5649) and the
    /// target unwraps it, so that this program never has a key in clear.
    pub fn wrapping_key(
        mut self,
        in_source: impl Into<String>,
        in_target: impl Into<String>,
    ) -> TransferOptions {
        self.wrapping_key = Some((in_source.into(), in_target.into()));
        self
    }

    /// Lets secret material pass through the memory of this program in clear:
    /// with no [`wrapping_key`](TransferOptions::wrapping_key), all of it; with
    /// one, only what KMIP cannot wrap (*Opaque Object*). Off by default:
    /// without it, those objects are not moved, and the report says so.
    pub fn allow_clear_material(mut self, allow: bool) -> TransferOptions {
        self.allow_clear_material = allow;
        self
    }

    /// Makes the objects with *Register* also where the target has *Import*:
    /// for a server whose *Import* does not do what KMIP says. Off by default.
    pub fn register_only(mut self, register_only: bool) -> TransferOptions {
        self.register_only = register_only;
        self
    }

    /// Uses each key that was moved: what the target encrypts or signs, the key
    /// of the source decrypts or verifies. Only Active AES keys and private keys
    /// that sign (RSA, P-256, P-384, P-521, Ed25519) whose *Cryptographic Usage
    /// Mask* allows it; and public keys are compared. Off by default.
    pub fn check_use(mut self, check_use: bool) -> TransferOptions {
        self.check_use = check_use;
        self
    }
}

/// What happened to an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u32)]
pub enum TransferOutcome {
    /// It is in the target, made by this run, and both servers say the same
    /// of it.
    Moved = 1,
    /// An earlier run moved it, and both servers say the same of it.
    AlreadyThere = 2,
    /// The rehearsal found nothing against moving it.
    WouldMove = 3,
    /// It is in the target, and the target says something else of it than the
    /// source, or it could not be compared: the reason says what.
    Differs = 4,
    /// It is not in the target: the reason says why.
    NotMoved = 5,
}

impl TransferOutcome {
    /// Its number, the same in every language.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Its name in the JSON and the CSV: `moved`, `already_there`,
    /// `would_move`, `differs` or `not_moved`.
    pub const fn name(self) -> &'static str {
        match self {
            TransferOutcome::Moved => "moved",
            TransferOutcome::AlreadyThere => "already_there",
            TransferOutcome::WouldMove => "would_move",
            TransferOutcome::Differs => "differs",
            TransferOutcome::NotMoved => "not_moved",
        }
    }
}

/// The operation that makes an object in the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u32)]
pub enum TransferWay {
    /// *Import*: with its identifier, its state and its dates.
    Import = 1,
    /// *Register*, and then the operations that bring it to its state.
    Register = 2,
}

impl TransferWay {
    /// Its number, the same in every language.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Its name in the JSON: `import` or `register`.
    pub const fn name(self) -> &'static str {
        match self {
            TransferWay::Import => "import",
            TransferWay::Register => "register",
        }
    }
}

/// How the material of an object travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u32)]
pub enum TransferMaterial {
    /// Wrapped by the source with the wrapping key.
    Wrapped = 1,
    /// Wrapped as the source stores it, with a key that is moved too.
    AsStored = 2,
    /// It is not secret: a certificate, a certificate request or a public key.
    Public = 3,
    /// In clear, through the memory of this program
    /// ([`TransferOptions::allow_clear_material`]).
    Clear = 4,
}

impl TransferMaterial {
    /// Its number, the same in every language.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Its name in the JSON: `wrapped`, `as_stored`, `public` or `clear`.
    pub const fn name(self) -> &'static str {
        match self {
            TransferMaterial::Wrapped => "wrapped",
            TransferMaterial::AsStored => "as_stored",
            TransferMaterial::Public => "public",
            TransferMaterial::Clear => "clear",
        }
    }
}

/// What [`transfer`] says of one object. It never has key material.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferredObject {
    /// Its *Unique Identifier* in the source.
    pub source_id: String,
    /// Its *Unique Identifier* in the target, once it is there.
    pub target_id: Option<String>,
    /// Its *Object Type*, as KMIP writes it: `Symmetric Key`.
    pub object_type: Option<String>,
    /// Its first *Name*.
    pub name: Option<String>,
    /// What happened to it.
    pub outcome: TransferOutcome,
    /// Why, of what was not moved or differs.
    pub reason: Option<String>,
    /// The operation that made it, or would. `None` if an earlier run did, or
    /// if it was not reached.
    pub way: Option<TransferWay>,
    /// How its material travelled, or would.
    pub material: Option<TransferMaterial>,
    /// What the target does not have of it, or would not: attributes, dates
    /// and links, each with why when it is known.
    pub lost: Vec<String>,
    /// What both servers say the same of: `Cryptographic Length`, `State`,
    /// `Digest`... and `Use`, of [`TransferOptions::check_use`]. Only the last
    /// two say that it is the same key.
    pub compared: Vec<String>,
    /// What could not be compared, and why.
    pub not_compared: Vec<String>,
}

/// What [`transfer`] did, object by object.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferReport {
    /// The name the caller gave the source.
    pub source: String,
    /// Whether it was a rehearsal.
    pub dry_run: bool,
    /// Every object, in the order the source gave them.
    pub objects: Vec<TransferredObject>,
    /// What there is to know of the run and is of no object.
    pub notes: Vec<String>,
    /// Why the run stopped before its end, if it did: a connection that was
    /// lost or a journal that could not be written, and then run it again; a
    /// source that gave in clear a key it was asked for wrapped, or that does
    /// not list all of its objects.
    pub stopped: Option<String>,
}

impl TransferReport {
    /// Whether the run got to its end, every object is in the target (or would
    /// be, in a rehearsal) and the servers say nothing different of any. What was
    /// lost on the way, and what could not be compared, is in each object.
    pub fn is_complete(&self) -> bool {
        self.stopped.is_none()
            && self.objects.iter().all(|object| {
                !matches!(
                    object.outcome,
                    TransferOutcome::Differs | TransferOutcome::NotMoved
                )
            })
    }

    /// The report for people.
    pub fn to_text(&self) -> String {
        // What the servers say cannot pass for a line of the report.
        let line = |text: String| format!("{}\n", OneLine(text));
        let mut text = format!(
            "{} from {}: {} objects",
            if self.dry_run {
                "rehearsal of a transfer"
            } else {
                "transfer"
            },
            self.source,
            self.objects.len()
        );
        for (outcome, words) in [
            (TransferOutcome::Moved, "moved"),
            (TransferOutcome::AlreadyThere, "already there"),
            (TransferOutcome::WouldMove, "would move"),
            (TransferOutcome::Differs, "differ"),
            (TransferOutcome::NotMoved, "not moved"),
        ] {
            let count = (self.objects.iter())
                .filter(|object| object.outcome == outcome)
                .count();
            if count > 0 {
                text.push_str(&format!(", {count} {words}"));
            }
        }
        text.push('\n');
        if let Some(why) = &self.stopped {
            text.push_str(&line(format!("STOPPED before the end: {why}")));
        }
        for note in &self.notes {
            text.push_str(&line(format!("note: {note}")));
        }
        for object in &self.objects {
            let mut title = object.source_id.clone();
            if let Some(id) = &object.target_id {
                title.push_str(&format!(" -> {id}"));
            }
            title.push_str(&format!(": {}", object.outcome.name().replace('_', " ")));
            let what: Vec<&str> = [&object.object_type, &object.name]
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            if !what.is_empty() {
                title.push_str(&format!(" ({})", what.join(", ")));
            }
            text.push_str(&format!("\n{}", line(title)));
            if let Some(reason) = &object.reason {
                text.push_str(&line(format!("  why: {reason}")));
            }
            if let Some(way) = object.way {
                let material = object.material.map_or(String::new(), |material| {
                    format!(", material {}", material.name().replace('_', " "))
                });
                text.push_str(&format!("  way: {}{material}\n", way.name()));
            }
            for (title, list) in [
                ("lost", &object.lost),
                ("the same in both", &object.compared),
                ("not compared", &object.not_compared),
            ] {
                if !list.is_empty() {
                    text.push_str(&line(format!("  {title}: {}", list.join("; "))));
                }
            }
        }
        text
    }

    /// The report as one JSON document.
    pub fn to_json(&self) -> String {
        let objects: Vec<Json> = (self.objects.iter())
            .map(|object| {
                json!({
                    "source_id": object.source_id,
                    "target_id": object.target_id,
                    "object_type": object.object_type,
                    "name": object.name,
                    "outcome": object.outcome.name(),
                    "reason": object.reason,
                    "way": object.way.map(TransferWay::name),
                    "material": object.material.map(TransferMaterial::name),
                    "lost": object.lost,
                    "compared": object.compared,
                    "not_compared": object.not_compared,
                })
            })
            .collect();
        format!(
            "{:#}\n",
            json!({
                "source": self.source,
                "dry_run": self.dry_run,
                "complete": self.is_complete(),
                "stopped": self.stopped,
                "notes": self.notes,
                "objects": objects,
            })
        )
    }

    /// The table of identifiers, for the applications that name the keys: a CSV
    /// with `source_id,target_id,object_type,name,outcome`, one line for each
    /// object that is in the target.
    ///
    /// What a spreadsheet would run as a formula has a `'` before it, at the
    /// start of a cell, after blanks, and after a `;`, a tab or the end of a
    /// line inside it: a program that needs identifiers like that byte by byte
    /// reads the JSON. An object with a zero byte in one of its identifiers has
    /// no line, since most programs would read another identifier: it is in the
    /// JSON.
    pub fn to_csv(&self) -> String {
        let mut csv = String::from("source_id,target_id,object_type,name,outcome\r\n");
        for object in &self.objects {
            let Some(target_id) = &object.target_id else {
                continue;
            };
            if object.source_id.contains('\0') || target_id.contains('\0') {
                continue;
            }
            let cells = [
                object.source_id.as_str(),
                target_id,
                object.object_type.as_deref().unwrap_or_default(),
                object.name.as_deref().unwrap_or_default(),
                object.outcome.name(),
            ];
            csv.push_str(&cells.map(cell).join(","));
            csv.push_str("\r\n");
        }
        csv
    }
}

/// A cell of a CSV row: quoted if it must be, and a text that a spreadsheet
/// would run as a formula (`=`, `+`, `-`, `@`, or one of them in full width,
/// after any blanks or quotes) begins with `'`. For the inventory of
/// `kmipkit-agility` too.
#[doc(hidden)]
pub fn cell(cell: &str) -> String {
    const SIGNS: [char; 8] = [
        '=', '+', '-', '@', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
    ];
    let mut text = String::with_capacity(cell.len());
    if cell.starts_with(['\t', '\r', '\n']) {
        text.push('\'');
    }
    // What follows a `;`, a tab or the end of a line may be a cell of its own,
    // whatever the quotes say: `;` is the separator where the comma is the
    // decimal point. There, a quote is one of that cell.
    for part in cell.split_inclusive([';', '\t', '\r', '\n']) {
        let blank = |c: char| c.is_whitespace() || c.is_control() || c == '"';
        if part.trim_start_matches(blank).starts_with(SIGNS) {
            text.push('\'');
        }
        text.push_str(part);
    }
    if text.contains([',', ';', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

/// Moves the objects of the server of `source` to that of `target`.
///
/// `source_name` is a name for the source, that you choose and keep: 1 to 64
/// letters, digits, `-`, `_` or `.`. It is written in every object that is
/// made, as an *Alternative Name*, `kmipkit-transfer:NAME:OLD-IDENTIFIER`,
/// which is how a later run knows it.
///
/// `journal` is a file with the identifiers of what was done, and nothing else:
/// give the same one to run it again after a stop. It is made if it does not
/// exist, for its owner alone on Unix. It is believed, so one that somebody else
/// may have written is an error: a link and, on Unix, a file of another user or
/// that others can write. An object that is in the target already is compared,
/// not made again. Each target has its own.
///
/// An object that cannot be moved does not stop the others: its reason is in
/// the report. The error is of what no object can go without: a name or a
/// journal that cannot be used ([`Error::Transfer`]), a wrapping key that is not
/// the same Active key in both servers, a target that has neither *Import* nor
/// *Register*, a source that cannot be listed.
///
/// Nothing is written in the source; a *Get* there makes a key not *Fresh*, as
/// any other. How each object is moved, and what each
/// way loses, is in [`docs/transfer.md`].
///
/// [`docs/transfer.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/transfer.md
pub fn transfer(
    source: &mut Client,
    target: &mut Client,
    source_name: &str,
    journal: &Path,
    options: &TransferOptions,
) -> Result<TransferReport, Error> {
    let before = (source.core.sent, target.core.sent);
    let report = transferred(source, target, source_name, journal, options);
    report.map_err(|error| error.having_sent((source.core.sent, target.core.sent) != before))
}

fn transferred(
    source: &mut Client,
    target: &mut Client,
    source_name: &str,
    journal: &Path,
    options: &TransferOptions,
) -> Result<TransferReport, Error> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte);
    if source_name.is_empty() || source_name.len() > 64 || !source_name.bytes().all(plain) {
        return Err(Error::Transfer(
            "the name of the source has to be 1 to 64 letters, digits, `-`, `_` or `.`".into(),
        ));
    }
    let journal = Journal::open(journal, source_name, options.dry_run)?;
    let source_can = Abilities::ask(source)?;
    let target_can = Abilities::ask(target)?;
    let way = if target_can.does(Operation::Import) && !options.register_only {
        TransferWay::Import
    } else if target_can.does(Operation::Register) {
        TransferWay::Register
    } else {
        return Err(Error::Transfer(
            "the target has no operation this can make an object with: its Query lists neither \
             Import nor Register for this client"
                .into(),
        ));
    };
    let mut run = Run {
        moved: journal.done.clone(),
        source,
        target,
        source_name,
        options,
        source_can,
        target_can,
        way,
        journal,
        marks_work: None,
        marks: None,
        finds_destroyed: true,
        source_unwraps: false,
        report: TransferReport {
            source: source_name.into(),
            dry_run: options.dry_run,
            objects: Vec::new(),
            notes: Vec::new(),
            stopped: None,
        },
    };
    run.check_wrapping_key()?;
    let unlisted = run.list()?;
    run.all();
    if let Some(why) = unlisted {
        run.report.stopped.get_or_insert(why);
    }
    Ok(run.report)
}

/// Why an object is not moved, or not finished.
enum Why {
    /// It is this object's.
    No(String),
    /// It is stored wrapped with this one, which has to go first.
    After(String),
    /// Nothing more can be done.
    Stop(String),
}

type Step<T> = Result<T, Why>;

/// The error of a request to `server`, of one object or of the whole run.
fn of(server: &'static str) -> impl Fn(Error) -> Why {
    move |error| {
        let text = format!("{server}: {error}");
        match error {
            // Every other object would fail in the same way.
            Error::Transport(
                transport::Error::Io(_)
                | transport::Error::Handshake(_)
                | transport::Error::Http(_),
            ) => Why::Stop(text),
            _ => Why::No(text),
        }
    }
}

/// As [`refused`], of a question whose refusal is taken for a no: whether an
/// object is there. One that was not answered, or only for now, is not.
fn asked<T>(server: &'static str, result: Result<T, Error>) -> Step<Result<T, String>> {
    let later = |reason: Enumerated<ResultReason>| reason == ResultReason::ServerLimitExceeded;
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(Error::Server { reason, .. }) if !reason.is_some_and(later) => refused(server, result),
        Err(error) => Err(of(server)(error)),
    }
}

/// As [`of`], where a refusal is an answer: its text.
fn refused<T>(server: &'static str, result: Result<T, Error>) -> Step<Result<T, String>> {
    match result.map_err(of(server)) {
        Ok(value) => Ok(Ok(value)),
        Err(Why::No(text)) => Ok(Err(text)),
        Err(why) => Err(why),
    }
}

/// What a server says it does, in its *Query*.
struct Abilities {
    operations: Option<Vec<Operation>>,
    types: Option<Vec<ObjectType>>,
}

impl Abilities {
    /// A server that does not answer is taken to do everything: each request
    /// says it then.
    fn ask(client: &mut Client) -> Result<Abilities, Error> {
        fn known<T: Enumeration>(all: Vec<Enumerated<T>>) -> Option<Vec<T>> {
            (!all.is_empty()).then(|| all.iter().filter_map(|one| one.known()).collect())
        }
        let asked = [QueryFunction::QueryOperations, QueryFunction::QueryObjects];
        match client.query(asked).send() {
            Ok(answer) => Ok(Abilities {
                operations: known(answer.operations),
                types: known(answer.object_types),
            }),
            Err(error) if error.is_server() => Ok(Abilities {
                operations: None,
                types: None,
            }),
            Err(error) => Err(error),
        }
    }

    fn does(&self, operation: Operation) -> bool {
        (self.operations.as_ref()).is_none_or(|all| all.contains(&operation))
    }

    fn keeps(&self, kind: ObjectType) -> bool {
        self.types.as_ref().is_none_or(|all| all.contains(&kind))
    }
}

/// The file with what was done: a JSON document a line, each written to the
/// disk before what follows it.
struct Journal {
    /// `None` in a rehearsal, which writes nothing.
    file: Option<File>,
    /// What a run began to make and nothing says it ended.
    started: HashSet<String>,
    /// What was made: the old identifier and the new one.
    done: HashMap<String, String>,
    /// Those of them, by the old identifier, that the target kept the mark of.
    marked: HashSet<String>,
}

impl Journal {
    fn open(path: &Path, source: &str, dry_run: bool) -> Result<Journal, Error> {
        let failed = |what: String| Error::Transfer(format!("{}: {what}", path.display()).into());
        let io = |error: io::Error| failed(format!("the journal cannot be used: {error}"));
        let mut journal = Journal {
            file: None,
            started: HashSet::new(),
            done: HashMap::new(),
            marked: HashSet::new(),
        };
        let mut opening = OpenOptions::new();
        (opening.read(true).write(!dry_run))
            .create(!dry_run)
            .truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opening, 0o600);
        let mut file = match open_regular(&mut opening, path, false) {
            Err(error) if dry_run && error.kind() == io::ErrorKind::NotFound => {
                return Ok(journal);
            }
            opened => opened.map_err(io)?,
        };
        #[cfg(unix)]
        if let Some(why) = crate::files::not_private(&file.metadata().map_err(io)?) {
            return Err(failed(format!("the journal cannot be used: {why}")));
        }
        if !dry_run {
            // A program that this one starts has the lock of a run that ended,
            // for an instant, between its fork and its exec: that is not
            // another run, and a fifth of a second tells them apart.
            let mut tries = 0;
            loop {
                match file.try_lock() {
                    Err(TryLockError::WouldBlock) if tries < 20 => {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(TryLockError::WouldBlock) => {
                        return Err(failed("another run is using this journal".into()));
                    }
                    // A file system without locks: the caller has to see to it.
                    Err(TryLockError::Error(_)) | Ok(()) => break,
                }
            }
        }
        let mut text = Vec::new();
        file.read_to_end(&mut text).map_err(io)?;
        // A line that a cut left in half is as if it had not been written.
        let whole = (text.iter().rposition(|byte| *byte == b'\n')).map_or(0, |last| last + 1);
        for (index, line) in text[..whole]
            .split_inclusive(|byte| *byte == b'\n')
            .enumerate()
        {
            if index > 0 && line == b"\n" {
                continue;
            }
            let line: Json = serde_json::from_slice(line).unwrap_or_default();
            let said = |key: &str| line[key].as_str().map(str::to_string);
            if index == 0 {
                match said("kmipkit_transfer") {
                    Some(of) if of == source => {}
                    Some(of) => {
                        return Err(failed(format!(
                            "this journal is of the source `{of}`, not `{source}`"
                        )));
                    }
                    None => return Err(failed("this file is not a journal of a transfer".into())),
                }
            } else if let Some(id) = said("start") {
                journal.started.insert(id);
            } else if let Some(id) = said("failed") {
                journal.started.remove(&id);
            } else if let (Some(id), Some(to)) = (said("done"), said("to")) {
                if line["marked"] == true {
                    journal.marked.insert(id.clone());
                }
                journal.done.insert(id, to);
            } else {
                return Err(failed(format!("line {} cannot be read", index + 1)));
            }
        }
        let first = json!({"kmipkit_transfer": source});
        if whole == 0 && !format!("{first}\n").as_bytes().starts_with(&text) {
            return Err(failed("this file is not a journal of a transfer".into()));
        }
        if !dry_run {
            file.set_len(whole as u64).map_err(io)?;
            file.seek(SeekFrom::End(0)).map_err(io)?;
            journal.file = Some(file);
            if whole == 0 {
                (journal.write(first))
                    .map_err(|_| failed("the journal cannot be written".into()))?;
            }
        }
        Ok(journal)
    }

    fn write(&mut self, line: Json) -> Step<()> {
        let Some(file) = &mut self.file else {
            return Ok(());
        };
        (file.write_all(format!("{line}\n").as_bytes()))
            .and_then(|()| file.sync_data())
            .map_err(|error| Why::Stop(format!("the journal cannot be written: {error}")))
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        // Closing it is not enough: a program that this one starts has it open too,
        // for an instant, and would keep the lock.
        if let Some(file) = &self.file {
            let _ = file.unlock();
        }
    }
}

/// An object as its server says it is.
struct Described {
    attributes: Vec<Attribute>,
    /// Attributes that came and are not as KMIP defines them.
    unread: Vec<TagId>,
}

impl Described {
    fn get<T>(&self, read: impl Fn(&Attribute) -> Option<T>) -> Option<T> {
        self.attributes.iter().find_map(read)
    }

    fn state(&self) -> Option<Enumerated<State>> {
        self.get(|attribute| match attribute {
            Attribute::State(state) => Some(*state),
            _ => None,
        })
    }

    fn kind(&self) -> Option<Enumerated<ObjectType>> {
        self.get(|attribute| match attribute {
            Attribute::ObjectType(kind) => Some(*kind),
            _ => None,
        })
    }

    fn algorithm(&self) -> Option<CryptographicAlgorithm> {
        self.get(|attribute| match attribute {
            Attribute::CryptographicAlgorithm(algorithm) => algorithm.known(),
            _ => None,
        })
    }

    /// Whether its usage mask has `usage`. One it does not say allows nothing.
    fn may(&self, usage: CryptographicUsageMask) -> bool {
        self.get(|attribute| match attribute {
            Attribute::CryptographicUsageMask(mask) => Some(mask.contains(usage)),
            _ => None,
        })
        .unwrap_or(false)
    }

    fn is(&self, state: State) -> bool {
        self.state().is_some_and(|its| its == state)
    }

    fn links(&self) -> impl Iterator<Item = (&Attribute, String)> {
        (self.attributes.iter())
            .filter_map(|attribute| linked(attribute).map(|to| (attribute, to.to_string())))
    }

    /// The Digests of both with the same hash and of the same format: whether
    /// one is equal. `None` if there is none to compare.
    fn same_digest(&self, other: &Described) -> Option<bool> {
        let digests = |of: &Described| -> Vec<Digest> {
            (of.attributes.iter())
                .filter_map(|attribute| match attribute {
                    Attribute::Digest(digest) if digest.digest_value.is_some() => {
                        Some(digest.clone())
                    }
                    _ => None,
                })
                .collect()
        };
        let theirs = digests(other);
        let mut found = None;
        for own in digests(self) {
            for their in &theirs {
                if own.hashing_algorithm == their.hashing_algorithm
                    && own.key_format_type == their.key_format_type
                {
                    found = Some(found == Some(true) || own.digest_value == their.digest_value);
                }
            }
        }
        found
    }
}

/// The object an attribute links to, if it is a link.
fn linked(attribute: &Attribute) -> Option<Identifier> {
    use Attribute as A;
    match attribute {
        A::CertificateRequestLink(id)
        | A::CredentialLink(id)
        | A::GroupLink(id)
        | A::JoinedSplitKeyPartsLink(id)
        | A::PasswordLink(id)
        | A::SplitKeyBaseLink(id) => Some(id.clone()),
        other => other.as_link().map(|link| link.linked_object),
    }
}

/// What kind of link it is, the same in every version.
fn kind_of_link(attribute: &Attribute) -> String {
    match attribute.as_link() {
        Some(link) => link.link_type.to_string(),
        None => attribute.tag().to_string(),
    }
}

/// The same link to `id`, as `version` writes it.
fn relinked(attribute: &Attribute, id: &str, version: Version) -> Option<Attribute> {
    use Attribute as A;
    let to = Identifier::from(id);
    let link = match attribute {
        A::CertificateRequestLink(_) => A::CertificateRequestLink(to),
        A::CredentialLink(_) => A::CredentialLink(to),
        A::GroupLink(_) => A::GroupLink(to),
        A::JoinedSplitKeyPartsLink(_) => A::JoinedSplitKeyPartsLink(to),
        A::PasswordLink(_) => A::PasswordLink(to),
        A::SplitKeyBaseLink(_) => A::SplitKeyBaseLink(to),
        other => {
            let link = Link {
                linked_object: to,
                ..other.as_link()?
            };
            link.to_attribute(version).ok()?
        }
    };
    link.encode(version).is_ok().then_some(link)
}

/// Attributes that say what the server does with an object, or what is
/// compared or given apart, and are neither sent nor missed.
fn is_of_the_place(tag: Tag) -> bool {
    matches!(
        tag,
        Tag::ObjectType
            | Tag::UniqueIdentifier
            | Tag::ShortUniqueIdentifier
            | Tag::LastChangeDate
            | Tag::LeaseTime
            | Tag::KeyValuePresent
    )
}

/// Attributes only the server sets (*Initially set by*: Server, in KMIP 2.1
/// and 3.0 §4), so that *Register* cannot be given them.
fn is_of_the_server(tag: Tag) -> bool {
    matches!(
        tag,
        Tag::AlwaysSensitive
            | Tag::ArchiveDate
            | Tag::CompromiseDate
            | Tag::CompromiseOccurrenceDate
            | Tag::CertifyCounter
            | Tag::DecryptCounter
            | Tag::EncryptCounter
            | Tag::SignCounter
            | Tag::SignatureVerifyCounter
            | Tag::CredentialType
            | Tag::DeactivationReason
            | Tag::DestroyDate
            | Tag::Digest
            | Tag::DigitalSignatureAlgorithm
            | Tag::InitialDate
            | Tag::KeyFormatType
            | Tag::NeverExtractable
            | Tag::OpaqueDataType
            | Tag::OtpCounter
            | Tag::ProtectionStorageMask
            | Tag::RevocationReason
            | Tag::RotateDate
            | Tag::RotateGeneration
            | Tag::RotateLatest
            | Tag::State
            | Tag::X509CertificateIdentifier
            | Tag::X509CertificateIssuer
            | Tag::X509CertificateSubject
    ) || is_of_the_certificate(tag)
}

/// *Certificate Type*, *Certificate Length* and the *Certificate Attributes*:
/// the server reads them in the certificate.
fn is_of_the_certificate(tag: Tag) -> bool {
    (tag.name().starts_with("Certificate ") && !tag.name().ends_with(" Link"))
        || tag.name().starts_with("X.509 Certificate ")
        || tag == Tag::DigitalSignatureAlgorithm
}

/// Attributes that a client may add once the object is made: a target that
/// refuses one still has the object, and the report says which.
///
/// INTEROP 2026-12-17, Cosmian KMS 5.30.0: a request with two instances of an
/// attribute is refused as a "duplicate field" (docs/interop, D30), so that only
/// the first *Name* and the first *Cryptographic Parameters* go with the object,
/// and the rest one by one. KMIP allows both ways.
fn comes_later(attribute: &Attribute, first: bool) -> bool {
    match attribute {
        Attribute::Name(_) | Attribute::CryptographicParameters(_) => !first,
        Attribute::Vendor(_)
        | Attribute::Other(_)
        | Attribute::AlternativeName(_)
        | Attribute::ApplicationSpecificInformation(_)
        | Attribute::Comment(_)
        | Attribute::ContactInformation(_)
        | Attribute::Description(_)
        | Attribute::KeyValueLocation(_)
        | Attribute::ObjectGroup(_)
        | Attribute::Pkcs12FriendlyName(_)
        | Attribute::ProtectionLevel(_)
        | Attribute::ProtectionPeriod(_)
        | Attribute::QuantumSafe(_)
        | Attribute::RotateName(_) => true,
        _ => false,
    }
}

/// Whether it is the name that a transfer gives to what it moves: one of the
/// source is never written in the target, where it would say that the object is
/// another one that was moved.
fn is_mark(attribute: &Attribute) -> bool {
    matches!(attribute, Attribute::AlternativeName(name) if name.value.starts_with(MARK))
}

/// Says in `object` that the marks of the source stay there, if it has any.
fn marks_stay(object: &mut TransferredObject, its: &Described) {
    if its.attributes.iter().any(is_mark) {
        object.lost.push(format!(
            "Alternative Name: one that begins with `{MARK}` is of another transfer, and is not \
             copied"
        ));
    }
}

/// The formats of a private key that are structures.
fn is_structure_of_a_private_key(format: KeyFormatType) -> bool {
    matches!(
        format,
        KeyFormatType::TransparentRsaPrivateKey
            | KeyFormatType::TransparentEcPrivateKey
            | KeyFormatType::TransparentDsaPrivateKey
            | KeyFormatType::TransparentDhPrivateKey
            | KeyFormatType::SeedPrivateKey
    )
}

/// The dates that decide the state of an object.
fn is_date_of_state(attribute: &Attribute) -> bool {
    matches!(
        attribute,
        Attribute::ActivationDate(_)
            | Attribute::DeactivationDate(_)
            | Attribute::ProcessStartDate(_)
            | Attribute::ProtectStopDate(_)
    )
}

/// The parameters of the wrapping key: AES Key Wrap with Padding (RFC 5649),
/// said by name because the default of a server may be another.
fn key_wrap() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding.into()),
        ..Default::default()
    }
}

/// A random UUID (RFC 9562, version 4).
fn uuid() -> Step<String> {
    let mut bytes = [0; 16];
    openssl::rand::rand_bytes(&mut bytes)
        .map_err(|error| Why::Stop(format!("OpenSSL gives no random bytes: {error}")))?;
    let number = u128::from_be_bytes(bytes) & !(0xf << 76 | 0x3 << 62) | 0x4 << 76 | 0x2 << 62;
    let hex = format!("{number:032x}");
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// Whether `id` is written as a UUID: the form a server of KMIP 3.0 has to
/// accept from a client (§6.1.50).
fn is_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn attributes_of(client: &mut Client, id: &str) -> Result<Described, Error> {
    ask_attributes(client, id, Vec::new())
}

/// Those that `references` name, or all of them if there is none.
fn ask_attributes(
    client: &mut Client,
    id: &str,
    references: Vec<AttributeReference>,
) -> Result<Described, Error> {
    let request = GetAttributesRequest {
        unique_identifier: Some(id.into()),
        attribute_references: references,
    };
    let answer = client.send_with(&request, &keep_unreadable())?;
    Ok(Described {
        attributes: answer.attributes,
        unread: (answer.unread_attributes.iter())
            .map(|item| item.tag)
            .collect(),
    })
}

/// An attribute that cannot be read is no reason to leave a key behind.
fn keep_unreadable() -> CallOptions {
    CallOptions::new().unreadable_attributes(UnreadableAttributes::Keep)
}

/// Every object the client can see and, if they are not all, how that is known.
/// `storage` is for those that are not on line.
fn locate(
    client: &mut Client,
    storage: Option<StorageStatusMask>,
) -> Result<(Vec<String>, Option<String>), Error> {
    every_page(|offset| {
        let page = client.send(&page(storage, offset))?;
        Ok((page.unique_identifiers, page.located_items))
    })
}

/// The request for the page of every object that comes after `offset` of them.
fn page(storage: Option<StorageStatusMask>, offset: i32) -> LocateRequest {
    LocateRequest {
        maximum_items: Some(PAGE),
        offset_items: (offset > 0).then_some(offset),
        storage_status_mask: storage,
        object_group_member: None,
        object_class_mask: None,
        attributes: Vec::new(),
    }
}

/// The pages that `page` gives, each from how many came before it.
fn every_page(
    mut page: impl FnMut(i32) -> Result<(Vec<Identifier>, Option<i32>), Error>,
) -> Result<(Vec<String>, Option<String>), Error> {
    let (mut found, mut known) = (Vec::new(), HashSet::new());
    let (mut offset, mut total, mut bytes) = (0, 0, 0);
    loop {
        let (ids, located) = page(offset)?;
        total = total.max(located.unwrap_or(0));
        let count = i32::try_from(ids.len()).unwrap_or(i32::MAX);
        offset = i32::saturating_add(offset, count);
        let (before, is_empty) = (found.len(), ids.is_empty());
        for id in ids {
            let id = id.to_string();
            if known.insert(id.clone()) {
                bytes += id.len();
                found.push(id);
            }
        }
        // A short page may be a limit of the server's: the end is a page with
        // nothing new, which is also what one that ignores Offset Items gives.
        if found.len() == before {
            let more = if usize::try_from(total).is_ok_and(|total| before < total) {
                Some(format!("says it has {total} objects, and lists {before}"))
            } else if !is_empty && total == 0 {
                Some(format!(
                    "gave the same {before} again when it was asked for those after them \
                     (Offset Items), and may have more"
                ))
            } else {
                None
            };
            return Ok((found, more));
        }
        if found.len() > MOST {
            return Err(Error::Transfer(format!(
                "it lists more than {MOST} objects, and does not end: name those to move (`only`)"
            ).into()));
        }
        if bytes > MOST_BYTES {
            return Err(Error::Transfer(format!(
                "the identifiers it lists have more than {MOST_BYTES} bytes in all: name those to \
                 move (`only`)"
            ).into()));
        }
    }
}

struct Run<'a> {
    source: &'a mut Client,
    target: &'a mut Client,
    source_name: &'a str,
    options: &'a TransferOptions,
    source_can: Abilities,
    target_can: Abilities,
    way: TransferWay,
    journal: Journal,
    /// The old identifiers whose object is in the target, and the new ones. In
    /// a rehearsal, also those that would be.
    moved: HashMap<String, String>,
    /// Whether the target finds an object by its mark, once it is known.
    marks_work: Option<bool>,
    /// The Alternative Names of the target and whose they are, of one whose
    /// Locate does not look at them, and whether they are all.
    marks: Option<(Vec<(Attribute, String)>, bool)>,
    /// Whether the target looks for what is not on line, as far as is known.
    finds_destroyed: bool,
    /// Whether the source gave in clear a key that it stores wrapped.
    source_unwraps: bool,
    report: TransferReport,
}

impl Run<'_> {
    /// The wrapping key has to be the same Active key in both servers.
    fn check_wrapping_key(&mut self) -> Result<(), Error> {
        let Some((in_source, in_target)) = &self.options.wrapping_key else {
            return Ok(());
        };
        let wrong = |what: String| Err(Error::Transfer(what.into()));
        let read = |client: &mut Client, place: &str, id: &str| {
            attributes_of(client, id).map_err(|error| match error.is_server() {
                true => Error::Transfer(
                    format!("the wrapping key `{id}` of the {place}: {error}").into(),
                ),
                false => error,
            })
        };
        let own = read(self.source, "source", in_source)?;
        let other = read(self.target, "target", in_target)?;
        for (place, id, key, usage, name) in [
            (
                "source",
                in_source,
                &own,
                CryptographicUsageMask::WRAP_KEY,
                "Wrap Key",
            ),
            (
                "target",
                in_target,
                &other,
                CryptographicUsageMask::UNWRAP_KEY,
                "Unwrap Key",
            ),
        ] {
            if key.unread.iter().any(|tag| *tag == Tag::State) {
                return wrong(format!(
                    "the wrapping key `{id}` of the {place} has a State that cannot be read: it \
                     may not be Active"
                ));
            }
            if key.state().is_some() && !key.is(State::Active) {
                return wrong(format!(
                    "the wrapping key `{id}` of the {place} is not Active"
                ));
            }
            if key.algorithm() != Some(CryptographicAlgorithm::Aes) {
                return wrong(format!(
                    "the wrapping key `{id}` of the {place} is not an AES key"
                ));
            }
            // Of a Register, the target stores what comes wrapped.
            if !key.may(usage) && (place == "source" || self.way == TransferWay::Import) {
                return wrong(format!(
                    "the wrapping key `{id}` of the {place} is not for {name} (its Cryptographic \
                     Usage Mask)"
                ));
            }
        }
        let length = own.get(|attribute| match attribute {
            Attribute::CryptographicLength(bits) => Some(*bits),
            _ => None,
        });
        if let Some(bits) = length.filter(|bits| *bits < 256) {
            self.report.notes.push(format!(
                "the wrapping key is of {bits} bits: a longer key is no better protected on the \
                 way than by it"
            ));
        }
        match own.same_digest(&other) {
            Some(true) => {}
            // INTEROP
            // Date:     2026-12-23
            // Server:   Cosmian KMS 5.30.0
            // Change:   with Import, a wrapping key whose Digest differs is noted and
            //           not refused.
            // Reason:   the Digest of an AES key it made is not that of its Key
            //           Material, and the source making the wrapping key is what
            //           docs/transfer.md advises.
            // Standard: KMIP 2.1 section 4.21, 3.0 section 4.24: it is calculated
            //           on the Key Material. AES Key Wrap with Padding has its own
            //           check (RFC 5649 section 3): with another key the target
            //           unwraps nothing. Of a Register it does not unwrap, and
            //           the Digest is all there is.
            // Tested:   `a_wrapping_key_with_another_digest` in tests/transfer.rs.
            Some(false) if self.way == TransferWay::Import => self.report.notes.push(
                "the Digest of the wrapping key is not the same in both servers: if it is not the \
                 same key, the target refuses what it wraps; if it is, a server does not compute \
                 the Digest of the key, and only the use of a key tells that it is the same"
                    .into(),
            ),
            Some(false) => {
                return wrong(format!(
                    "the wrapping key `{in_source}` of the source and `{in_target}` of the target \
                     are not the same key: their Digest differs"
                ));
            }
            None => self.report.notes.push(
                "the servers give no Digest that can be compared, so that the wrapping key is the \
                 same in both is not known until the target unwraps an object"
                    .into(),
            ),
        }
        self.moved.insert(in_source.clone(), in_target.clone());
        Ok(())
    }

    /// Lists the objects of the source. Gives why they are not all, if so.
    fn list(&mut self) -> Result<Option<String>, Error> {
        let mut ids = self.options.only.clone().unwrap_or_default();
        let (mut archived, mut unlisted) = (Vec::new(), None);
        if self.options.only.is_none() {
            let (all, more) = locate(self.source, None).map_err(|error| match error {
                Error::Transfer(why) => Error::Transfer(format!("source: {why}").into()),
                error => error,
            })?;
            unlisted = more;
            let known: HashSet<&String> = all.iter().collect();
            // KMIP lists only what is on line unless it is asked (2.1 §6.1.28).
            match locate(self.source, Some(StorageStatusMask::ARCHIVAL_STORAGE)) {
                Ok((found, more)) => {
                    unlisted = unlisted.or(more);
                    archived = (found.into_iter())
                        .filter(|id| !known.contains(id))
                        .collect();
                }
                Err(error) if error.is_connection_failure() => return Err(error),
                Err(error) => self.report.notes.push(format!(
                    "whether the source has archived objects is not known: source: {error}"
                )),
            }
            ids = all;
        } else if ids.is_empty() {
            self.report
                .notes
                .push("no object was chosen, so nothing is moved".into());
        }
        let mut known = HashSet::new();
        ids.retain(|id| known.insert(id.clone()));
        let on_line = ids.into_iter().map(|id| (id, None));
        let archived = archived.into_iter().map(|id| {
            let why = "it is archived in the source: Recover it there first";
            (id, Some(why.to_string()))
        });
        self.report.objects = on_line
            .chain(archived)
            .map(|(source_id, reason)| TransferredObject {
                source_id,
                target_id: None,
                object_type: None,
                name: None,
                outcome: TransferOutcome::NotMoved,
                reason,
                way: None,
                material: None,
                lost: Vec::new(),
                compared: Vec::new(),
                not_compared: Vec::new(),
            })
            .collect();
        Ok(unlisted.map(|why| {
            format!("the source {why}: move those that are missing by their identifiers")
        }))
    }

    /// Every object, those that wait for another after it, and then the links,
    /// which need the new identifiers of all.
    fn all(&mut self) {
        let mut links = Vec::new();
        let mut queue: Vec<usize> = (0..self.report.objects.len())
            .filter(|index| self.report.objects[*index].reason.is_none())
            .collect();
        // What an earlier run was cut at goes last: the others show whether the
        // target keeps the marks, which is how it is known if it was made.
        queue.sort_by_key(|index| {
            (self.journal.started).contains(&self.report.objects[*index].source_id)
        });
        let mut waits = true;
        while !queue.is_empty() && self.report.stopped.is_none() {
            let mut later = Vec::new();
            for index in &queue {
                let mut object = self.report.objects[*index].clone();
                if let Some(why) = &self.report.stopped {
                    let why = Why::No(format!("the run stopped before it: {why}"));
                    self.failed(&mut object, why);
                    self.report.objects[*index] = object;
                    continue;
                }
                let described = match self.object(&mut object) {
                    Ok(described) => Some(described),
                    Err(Why::After(_)) if waits => {
                        later.push(*index);
                        continue;
                    }
                    Err(why) => {
                        self.failed(&mut object, why);
                        None
                    }
                };
                if self.options.dry_run && object.outcome == TransferOutcome::WouldMove {
                    self.moved
                        .insert(object.source_id.clone(), object.source_id.clone());
                }
                if let Some(id) = &object.target_id {
                    self.moved.insert(object.source_id.clone(), id.clone());
                }
                if let Some(described) = described {
                    links.push((*index, described));
                }
                self.report.objects[*index] = object;
            }
            // Two that wait for each other: neither can go first.
            waits = later.len() < queue.len();
            queue = later;
        }
        for index in queue {
            let mut object = self.report.objects[index].clone();
            self.failed(&mut object, Why::No("the run stopped before it".into()));
            self.report.objects[index] = object;
        }
        for (index, described) in links {
            let mut object = self.report.objects[index].clone();
            if self.report.stopped.is_some() {
                if described.links().next().is_some() {
                    let left = "its links: the run stopped before them";
                    object.lost.push(left.into());
                    self.report.objects[index] = object;
                }
                continue;
            }
            if let Err(why) = self.link(&mut object, &described) {
                self.failed(&mut object, why);
            }
            self.report.objects[index] = object;
        }
    }

    /// Says in `object` why it is not moved, or not finished.
    fn failed(&mut self, object: &mut TransferredObject, why: Why) {
        let text = match why {
            Why::No(text) => text,
            Why::After(id) => {
                format!("it is stored wrapped with `{id}`, which was not moved")
            }
            Why::Stop(text) => {
                self.report.stopped.get_or_insert(text.clone());
                text
            }
        };
        // What an earlier run moved is there, though this one did not see it.
        if object.target_id.is_none() {
            object.target_id = self.moved.get(&object.source_id).cloned();
        }
        object.outcome = match object.target_id {
            Some(_) => TransferOutcome::Differs,
            None => TransferOutcome::NotMoved,
        };
        object.reason = Some(match object.reason.take() {
            Some(before) => format!("{before}; {text}"),
            None => text,
        });
    }

    /// Moves one object, or finds it moved. Gives what the source says of it.
    fn object(&mut self, object: &mut TransferredObject) -> Step<Described> {
        let id = object.source_id.clone();
        let its = attributes_of(self.source, &id).map_err(of("source"))?;
        let kind = its.kind();
        object.object_type = kind.map(|kind| kind.to_string());
        object.name = its.get(|attribute| match attribute {
            Attribute::Name(name) => Some(name.value.clone()),
            _ => None,
        });
        if its.is(State::Destroyed) || its.is(State::DestroyedCompromised) {
            return Err(Why::No(
                "it is destroyed: the source has only its record".into(),
            ));
        }
        if its.unread.iter().any(|tag| *tag == Tag::State) {
            object.lost.push(
                "State: it cannot be read in the source, where the object may be revoked or \
                 destroyed"
                    .into(),
            );
        }
        if let Some((in_source, in_target)) = &self.options.wrapping_key
            && *in_source == id
        {
            object.target_id = Some(in_target.clone());
            object.outcome = TransferOutcome::AlreadyThere;
            self.compare(object, &its);
            return Ok(its);
        }

        let done = self.journal.done.get(&id).cloned();
        let started = done.is_none() && self.journal.started.contains(&id);
        let found = match &done {
            Some(to) => {
                let wrong = match asked("target", attributes_of(self.target, to))? {
                    Err(why) => Some(format!(
                        "which the target does not give now, and it is not made again: {why}"
                    )),
                    // The record that KMIP keeps of what is destroyed.
                    Ok(there)
                        if there.is(State::Destroyed) || there.is(State::DestroyedCompromised) =>
                    {
                        Some("which is destroyed in the target, and it is not made again".into())
                    }
                    Ok(there)
                        if self.journal.marked.contains(&id)
                            && !there.attributes.contains(&self.mark(&id)) =>
                    {
                        Some(
                            "and that object of the target does not have its Alternative Name: \
                             the journal is of another target, or the name was deleted"
                                .into(),
                        )
                    }
                    Ok(_) => None,
                };
                if let Some(wrong) = wrong {
                    self.moved.remove(&id);
                    return Err(Why::No(format!(
                        "the journal says it was moved to `{to}`, {wrong}"
                    )));
                }
                done.clone()
            }
            None => {
                let found = match self.find(&id)? {
                    Some(found) => Some(found),
                    None => match self.kept(&id)? {
                        None if started => self.find_started(&id, &its)?,
                        found => found,
                    },
                };
                if let Some(to) = &found
                    && let Ok(there) = asked("target", attributes_of(self.target, to))?
                    && (there.is(State::Destroyed) || there.is(State::DestroyedCompromised))
                {
                    return Err(Why::No(format!(
                        "an earlier run moved it to `{to}`, which is destroyed in the target, and \
                         it is not made again"
                    )));
                }
                found
            }
        };
        if let Some(to) = found {
            object.target_id = Some(to.clone());
            object.outcome = TransferOutcome::AlreadyThere;
            // What an earlier run ended is only looked at: since then, it is the
            // target's.
            let mut marked = true;
            if started && !self.options.dry_run {
                object.outcome = TransferOutcome::Moved;
                marked = self.finish(object, &its)?;
            }
            let line = json!({"done": id, "to": to, "marked": marked});
            if started {
                self.journal.write(line.clone())?;
            }
            if done.is_some() && !self.journal.marked.contains(&id) {
                object.not_compared.push(
                    "whether it is the object that was moved: only the journal says it, since the \
                     target did not keep the Alternative Name"
                        .into(),
                );
            }
            self.compare(object, &its);
            // With nothing in the journal there is only its name, that whoever
            // can make an object in the target can give: the key has to show
            // that it is the same.
            if done.is_none() && !started {
                let shows = [Tag::Digest.name(), "Use"];
                if (object.compared.iter()).any(|same| shows.contains(&same.as_str())) {
                    self.journal.write(line)?;
                } else if object.outcome == TransferOutcome::AlreadyThere {
                    self.failed(
                        object,
                        Why::No(
                            "the journal does not have it, and nothing shows that the object of \
                             the target with its Alternative Name is the same: use it \
                             (`check_use`), or compare it by hand"
                                .into(),
                        ),
                    );
                }
            }
            return Ok(its);
        }

        let kind = kind.and_then(|kind| kind.known());
        let material = self.material(&its)?;
        object.way = Some(self.way);
        object.material = Some(material);
        if let Some(kind) = kind.filter(|kind| !self.target_can.keeps(*kind)) {
            return Err(Why::No(format!(
                "the target does not have objects of the type {}",
                kind.name()
            )));
        }
        let as_id = self.identifier(&id)?;
        let kept = as_id.as_deref() == Some(&id);
        if !kept {
            object
                .lost
                .push(match (self.way, self.target.version() < Version::V3_0) {
                    (TransferWay::Register, true) => {
                        "Unique Identifier: Register gives a new one".into()
                    }
                    (TransferWay::Register, false) if !is_uuid(&id) => {
                        "Unique Identifier: it is not a UUID, so that Register gives a new one"
                            .into()
                    }
                    _ => "Unique Identifier: another object of the target has it".to_string(),
                });
        }
        if self.options.dry_run {
            // In clear, the material is not asked for to say what would happen.
            if material != TransferMaterial::Clear {
                object.material = Some(self.fetch(&id, &its, material)?.2);
            } else {
                object.not_compared.push(
                    "whether the source gives the material: it was not asked for in clear".into(),
                );
            }
            self.foresee(object, &its);
            object.outcome = TransferOutcome::WouldMove;
            return Ok(its);
        }
        let (value, wrap, material) = self.fetch(&id, &its, material)?;
        object.material = Some(material);
        let to = self.make(object, &its, as_id, value, wrap)?;
        object.outcome = TransferOutcome::Moved;
        if kept && to != id {
            object
                .lost
                .push("Unique Identifier: the target gave another".into());
        }
        object.target_id = Some(to.clone());
        let marked = self.finish(object, &its)?;
        if marked && matches!(self.marks, Some((_, true))) {
            // Every mark it had was read, and it keeps those it is given.
            self.marks_work = Some(true);
        }
        (self.journal).write(json!({"done": id, "to": to, "marked": marked}))?;
        // What this run moves shows it too, for one that was cut (find_started).
        self.journal.done.insert(id, to);
        self.compare(object, &its);
        Ok(its)
    }

    /// How the material of an object can travel, or why it cannot. Nothing else
    /// says that it may go in clear.
    fn material(&self, its: &Described) -> Step<TransferMaterial> {
        let no = |why: &str| Err(Why::No(why.into()));
        let has = |wanted: Attribute| its.attributes.contains(&wanted);
        let Some(kind) = its.kind().and_then(|kind| kind.known()) else {
            return no("the source does not say its Object Type");
        };
        let can_wrap = match kind {
            ObjectType::Certificate | ObjectType::CertificateRequest | ObjectType::PublicKey => {
                return Ok(TransferMaterial::Public);
            }
            ObjectType::SymmetricKey
            | ObjectType::PrivateKey
            | ObjectType::SecretData
            | ObjectType::SplitKey
            | ObjectType::PgpKey => true,
            ObjectType::OpaqueObject => false,
            _ => {
                return Err(Why::No(format!(
                    "this does not move objects of the type {}",
                    kind.name()
                )));
            }
        };
        if has(Attribute::KeyValuePresent(false)) {
            return no("the source does not have its material (Key Value Present is false)");
        }
        if has(Attribute::Extractable(false)) {
            return no("it was made to never leave the source (Extractable is false)");
        }
        let stored_wrapped = (its.attributes.iter())
            .filter_map(Attribute::as_link)
            .any(|link| link.link_type == LinkType::WrappingKeyLink);
        // What the source unwraps is as if it were not stored wrapped.
        if can_wrap && stored_wrapped && !self.source_unwraps {
            return Ok(TransferMaterial::AsStored);
        }
        if can_wrap && self.options.wrapping_key.is_some() {
            return Ok(TransferMaterial::Wrapped);
        }
        if has(Attribute::Sensitive(true)) {
            return no(
                "it only leaves the source wrapped (Sensitive is true): give a wrapping key",
            );
        }
        if its.unread.iter().any(|tag| *tag == Tag::Sensitive) {
            return no(
                "it may be one that only leaves the source wrapped, which does not write Sensitive \
                 as KMIP says: give a wrapping key",
            );
        }
        if self.options.allow_clear_material {
            return Ok(TransferMaterial::Clear);
        }
        if can_wrap {
            no("it would leave the source in clear: give a wrapping key, or allow clear material")
        } else {
            no("KMIP cannot wrap an Opaque Object, so that it goes in clear, which is not allowed")
        }
    }

    /// The object from the source, how it is wrapped, for the target, and how
    /// it came.
    fn fetch(
        &mut self,
        id: &str,
        its: &Described,
        material: TransferMaterial,
    ) -> Step<(ManagedObject, Option<KeyWrapType>, TransferMaterial)> {
        let wrapping = (material == TransferMaterial::Wrapped)
            .then_some(self.options.wrapping_key.as_ref())
            .flatten();
        let specification = wrapping.map(|(in_source, _)| KeyWrappingSpecification {
            wrapping_method: WrappingMethod::Encrypt.into(),
            encryption_key_information: Some(KeyInformation {
                unique_identifier: in_source.as_str().into(),
                cryptographic_parameters: Some(key_wrap()),
            }),
            mac_signature_key_information: None,
            attribute_names: Vec::new(),
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        });
        // What is wrapped with No Encoding is a Byte String (KMIP 2.1 §11.18), and
        // a private key that is stored as a structure is not one.
        let key_format_type = its
            .get(|attribute| match attribute {
                Attribute::KeyFormatType(format) => format.known(),
                _ => None,
            })
            .filter(|format| wrapping.is_some() && is_structure_of_a_private_key(*format))
            .map(|_| KeyFormatType::Pkcs8.into());
        let as_registered = (material == TransferMaterial::AsStored)
            .then_some(Enumerated::Known(KeyWrapType::AsRegistered));
        let exported = if self.source_can.does(Operation::Export) {
            let request = ExportRequest {
                unique_identifier: Some(id.into()),
                key_format_type,
                key_wrap_type: as_registered,
                key_wrapping_specification: specification.clone(),
                ..Default::default()
            };
            let answer = self.source.send_with(&request, &keep_unreadable());
            refused("source", answer)?.ok().map(|answer| answer.object)
        } else {
            None
        };
        let mut object = match exported {
            Some(object) => object,
            None => {
                let request = GetRequest {
                    unique_identifier: Some(id.into()),
                    key_format_type,
                    key_wrap_type: as_registered,
                    key_wrapping_specification: specification,
                    ..Default::default()
                };
                let answer = self.source.send_with(&request, &keep_unreadable());
                answer.map_err(of("source"))?.object
            }
        };
        // Those that travel inside the key have its links to other objects of the
        // source. All are read with Get Attributes, and go in the request.
        if let Some(KeyBlock {
            key_value: Some(KeyValue::Plain { attributes, .. }),
            ..
        }) = object.key_block_mut()
        {
            attributes.clear();
        }
        let public = material == TransferMaterial::Public;
        let how = match object.key_block_mut() {
            Some(KeyBlock {
                key_value: Some(KeyValue::Wrapped(_)),
                key_wrapping_data: Some(how),
                ..
            }) if how.wrapping_method != WrappingMethod::MacSign => Some(how),
            _ => None,
        };
        let Some(how) = how else {
            // Signed or with a MAC, by a key that the target does not have, and over the
            // attributes that were taken out.
            let signed = (object.key_block()).is_some_and(|key| key.key_wrapping_data.is_some());
            let in_clear = |object, material| match signed {
                true => Err(Why::No(
                    "the source gave it signed, or with a MAC, by a key of its own, and not \
                     encrypted: the target could not check it, so that it is not sent"
                        .into(),
                )),
                false => Ok((object, None, material)),
            };
            // It is erased when it is dropped, here. What the source did with one
            // it does with all, and they are not asked for.
            return match material {
                TransferMaterial::Wrapped => Err(Why::Stop(format!(
                    "the source gave `{id}` in clear, and it was asked for wrapped: it was erased \
                     from the memory of this program and is not sent, and no other is asked for"
                ))),
                TransferMaterial::AsStored => {
                    // A server that unwraps what it is given wrapped.
                    self.source_unwraps = true;
                    let came = format!(
                        "the source says that `{id}` is stored wrapped and gave it in clear: it \
                         was erased from the memory of this program and is not sent"
                    );
                    match self.material(its) {
                        Ok(TransferMaterial::Wrapped) => {
                            self.fetch(id, its, TransferMaterial::Wrapped)
                        }
                        Ok(material) => in_clear(object, material),
                        Err(Why::No(why)) if self.options.allow_clear_material => {
                            Err(Why::No(format!("{came}: {why}")))
                        }
                        Err(_) => Err(Why::Stop(format!(
                            "{came}, and no other is asked for. Give a wrapping key"
                        ))),
                    }
                }
                _ => in_clear(object, material),
            };
        };
        if let Some((in_source, in_target)) = wrapping {
            // Said of another key or mode, the target would keep what nobody opens.
            let with = how.encryption_key_information.as_ref();
            let mode = with
                .and_then(|with| with.cryptographic_parameters.as_ref()?.block_cipher_mode)
                .filter(|mode| *mode != BlockCipherMode::AESKeyWrapPadding);
            if how.wrapping_method != WrappingMethod::Encrypt
                || with.is_some_and(|with| !with.unique_identifier.is(in_source))
                || mode.is_some()
            {
                return Err(Why::No(format!(
                    "source: it did not wrap it as it was asked, with the key `{in_source}` and \
                     AES Key Wrap with Padding alone, so that it is not sent"
                )));
            }
            how.encryption_key_information = Some(KeyInformation {
                unique_identifier: in_target.as_str().into(),
                cryptographic_parameters: Some(key_wrap()),
            });
            return Ok((object, Some(KeyWrapType::NotWrapped), material));
        }
        for key in [
            how.encryption_key_information.as_mut(),
            how.mac_signature_key_information.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            let old = key.unique_identifier.to_string();
            match self.moved.get(&old) {
                Some(new) => key.unique_identifier = new.as_str().into(),
                None if public => {}
                None => return Err(Why::After(old)),
            }
        }
        // Also one that was asked for in clear.
        let material = match public {
            true => material,
            false => TransferMaterial::AsStored,
        };
        Ok((object, Some(KeyWrapType::AsRegistered), material))
    }

    /// The identifier to ask the target for: the old one if it is free.
    /// `None` when *Register* gives its own.
    fn identifier(&mut self, id: &str) -> Step<Option<String>> {
        let kept = match self.way {
            TransferWay::Import => true,
            // KMIP 3.0 §6.1.50: Register takes it if it is a UUID.
            _ => self.target.version() >= Version::V3_0 && is_uuid(id),
        };
        if !kept {
            return Ok(None);
        }
        let taken = asked("target", attributes_of(self.target, id))?.is_ok();
        Ok(match (taken, self.way) {
            (false, _) => Some(id.into()),
            (true, TransferWay::Import) => Some(uuid()?),
            (true, _) => None,
        })
    }

    fn mark(&self, id: &str) -> Attribute {
        Attribute::AlternativeName(AlternativeName {
            value: format!("{MARK}{}:{id}", self.source_name),
            name_type: AlternativeNameType::UninterpretedTextString.into(),
        })
    }

    /// The object of the target that says it came from `id`.
    fn find(&mut self, id: &str) -> Step<Option<String>> {
        let mark = self.mark(id);
        if self.marks.is_some() {
            return self.find_in_all(&mark);
        }
        let request = |storage| LocateRequest {
            maximum_items: Some(2),
            offset_items: None,
            storage_status_mask: storage,
            object_group_member: None,
            object_class_mask: None,
            attributes: vec![mark.clone()],
        };
        let Ok(mut answer) = asked("target", self.target.send(&request(None)))? else {
            return Ok(None);
        };
        // KMIP gives only what is on line unless it is asked (2.1 §6.1.28), and
        // what was moved may be archived or destroyed since then.
        if answer.unique_identifiers.is_empty() && self.finds_destroyed {
            match asked("target", self.target.send(&request(Some(not_on_line()))))? {
                Ok(others) => answer = others,
                Err(why) => self.does_not_find_destroyed(&why),
            }
        }
        match &answer.unique_identifiers[..] {
            [] => return Ok(None),
            [id] => {
                let id = id.to_string();
                // One that cannot be read is counted below, among all.
                if self.has_mark(&id, &mark)? == Ok(true) {
                    self.marks_work = Some(true);
                    return Ok(Some(id));
                }
            }
            _ => {}
        }
        // INTEROP 2026-12-23, Cosmian KMS 5.30.0 (docs/interop): its Locate does
        // not look at the Alternative Name and gives any objects, where KMIP
        // gives those that have it (2.1 §6.1.28). That the object is not among
        // them says nothing, so the marks are read in all the objects, once.
        self.find_in_all(&mark)
    }

    /// Notes that what the target does not have on line is not all looked at, and
    /// `why`. It is not asked for it again.
    fn does_not_find_destroyed(&mut self, why: &str) {
        self.finds_destroyed = false;
        self.report.notes.push(format!(
            "the archived and destroyed objects of the target were not all looked at ({why}): without \
             the journal, one that an earlier run moved and is destroyed there since then is not \
             found, and is moved again"
        ));
    }

    /// The object with `mark`, among all of the target.
    fn find_in_all(&mut self, mark: &Attribute) -> Step<Option<String>> {
        if self.marks.is_none() {
            let (mut all, more) = locate(self.target, None).map_err(|error| match error {
                // It would be the same for every other object.
                Error::Transfer(_) => Why::Stop(format!("target: {error}")),
                error => of("target")(error),
            })?;
            if self.finds_destroyed {
                // Each is a request, and a server keeps the record of all it
                // ever destroyed: there may be hundreds for each of the others.
                let mut many = false;
                let others = every_page(|offset| {
                    many = offset >= PAGE;
                    if many {
                        return Ok((Vec::new(), None));
                    }
                    let page = self.target.send(&page(Some(not_on_line()), offset))?;
                    Ok((page.unique_identifiers, page.located_items))
                });
                match asked("target", others)? {
                    Ok(_) if many => {
                        self.does_not_find_destroyed(&format!("it has {PAGE} or more"));
                    }
                    Ok((others, more)) => {
                        let known: HashSet<String> = all.iter().cloned().collect();
                        all.extend(others.into_iter().filter(|id| !known.contains(id)));
                        if let Some(why) = more {
                            self.does_not_find_destroyed(&format!("it {why}"));
                        }
                    }
                    Err(why) => self.does_not_find_destroyed(&why),
                }
            }
            let mut marks = Vec::new();
            let mut unread: Vec<(&String, String)> = Vec::new();
            for only_names in [true, false] {
                unread.clear();
                for id in &all {
                    match self.names_of(id, only_names)? {
                        Ok(names) => marks.extend(names.into_iter().map(|its| (its, id.clone()))),
                        Err(why) => unread.push((id, why)),
                    }
                }
                // None at all: the target may not give them when only they are asked for.
                if !marks.is_empty() {
                    break;
                }
            }
            if let Some((id, why)) = unread.first() {
                self.report.notes.push(format!(
                    "the target does not find by Alternative Name, and what it answers about {} of \
                     its objects cannot be read (the first is `{id}`: {why}): without the journal, \
                     what an earlier run moved may not be found, and is moved again",
                    unread.len()
                ));
            }
            if let Some(why) = &more {
                self.report.notes.push(format!(
                    "the target does not find by Alternative Name, and {why}: without the journal, \
                     what an earlier run moved may not be found, and is moved again"
                ));
            }
            self.marks = Some((marks, more.is_none() && unread.is_empty()));
        }
        let (marks, whole) = self.marks.as_ref().expect("just read");
        let found = (marks.iter()).find_map(|(its, id)| (its == mark).then(|| id.clone()));
        if !whole {
            self.marks_work = Some(false);
        } else if found.is_some() {
            self.marks_work = Some(true);
        }
        Ok(found)
    }

    /// The Alternative Names of an object of the target, none if it does not
    /// give the object, or why its answer cannot be read. `only` asks for
    /// nothing else: the rest is much more, and may be what cannot be read.
    fn names_of(&mut self, id: &str, only: bool) -> Step<Result<Vec<Attribute>, String>> {
        let references = match only {
            true => vec![Tag::AlternativeName.into()],
            false => Vec::new(),
        };
        let described = match ask_attributes(self.target, id, references) {
            Err(error) if error.kind() == ErrorKind::InvalidResponse => {
                return Ok(Err(format!("target: {error}")));
            }
            answer => asked("target", answer)?,
        };
        let Ok(described) = described else {
            return Ok(Ok(Vec::new()));
        };
        if (described.unread.iter()).any(|tag| *tag == Tag::AlternativeName) {
            return Ok(Err(
                "target: its Alternative Name is not as KMIP says".into()
            ));
        }
        let mut names = described.attributes;
        names.retain(|its| matches!(its, Attribute::AlternativeName(_)));
        Ok(Ok(names))
    }

    /// Whether an object of the target has the mark, or why its answer cannot
    /// be read.
    fn has_mark(&mut self, id: &str, mark: &Attribute) -> Step<Result<bool, String>> {
        // The second is for a target that does not give the names alone.
        for only in [true, false] {
            match self.names_of(id, only)? {
                Ok(names) if names.contains(mark) => return Ok(Ok(true)),
                Err(why) if !only => return Ok(Err(why)),
                _ => {}
            }
        }
        Ok(Ok(false))
    }

    /// As [`Run::find`], by the identifier, which *Import* keeps: of a target
    /// that has the mark and whose *Locate* does not find by it.
    fn kept(&mut self, id: &str) -> Step<Option<String>> {
        let mark = self.mark(id);
        match self.has_mark(id, &mark)? {
            Ok(has) => Ok(has.then(|| id.into())),
            // It may be the object itself.
            Err(why) => Err(Why::No(why)),
        }
    }

    /// As [`Run::find`], of an object a run began to make and was cut at, that
    /// is not found by its mark: it may be there and the target not say it.
    fn find_started(&mut self, id: &str, its: &Described) -> Step<Option<String>> {
        if self.marks_work.is_none() {
            let one =
                (self.journal.done.iter().next()).map(|(old, new)| (old.clone(), new.clone()));
            if let Some((old, new)) = one {
                // What finds it says whether that is known of all.
                if self.find(&old)? != Some(new) {
                    self.marks_work = Some(false);
                }
            }
        }
        if self.marks_work == Some(true) {
            return Ok(None);
        }
        if self.way == TransferWay::Import {
            match asked("target", attributes_of(self.target, id))? {
                // Import keeps the identifier, so that it was not made; unless
                // the target gives its own, as KMIP lets it (2.1 §6.1.25).
                Err(_) if self.journal.done.iter().any(|(old, new)| old == new) => {
                    return Ok(None);
                }
                Err(_) => {}
                Ok(there) if its.same_digest(&there) == Some(true) => return Ok(Some(id.into())),
                Ok(_) => {}
            }
        }
        Err(Why::No(format!(
            "a run was cut while it made this object, and the target does not say whether it did: \
             look for it there. If it is not there, delete the line {} of the journal and run it \
             again",
            json!({"start": id})
        )))
    }

    /// The attributes of the source that go with the object.
    fn attributes(&self, its: &Described) -> Vec<Attribute> {
        let version = self.target.version();
        let mut firsts = HashSet::new();
        let mut all: Vec<Attribute> = (its.attributes.iter())
            .filter(|attribute| {
                let first = firsts.insert(attribute.tag());
                attribute.tag().known().is_some_and(|tag| {
                    // Import would keep the Digest of the source, and the target's own
                    // is what says that the key is the same. The Key Block says its
                    // Key Format Type, which is not always the one it is stored in.
                    !is_of_the_place(tag)
                        && !matches!(tag, Tag::Digest | Tag::KeyFormatType)
                        && (self.way == TransferWay::Import || !is_of_the_server(tag))
                }) && linked(attribute).is_none()
                    // True is what a new object is; what was served is not.
                    && **attribute != Attribute::Fresh(true)
                    && !comes_later(attribute, first)
                    && attribute.encode(version).is_ok()
            })
            .cloned()
            .collect();
        // Import is given the Initial Date itself.
        let has_original =
            (all.iter()).any(|attribute| matches!(attribute, Attribute::OriginalCreationDate(_)));
        let made = its.get(|attribute| match attribute {
            Attribute::InitialDate(date) => Some(*date),
            _ => None,
        });
        if let Some(made) = made.filter(|_| self.way == TransferWay::Register && !has_original) {
            all.push(Attribute::OriginalCreationDate(made));
        }
        all
    }

    /// Makes the object in the target: its new identifier.
    fn make(
        &mut self,
        object: &mut TransferredObject,
        its: &Described,
        as_id: Option<String>,
        value: ManagedObject,
        wrap: Option<KeyWrapType>,
    ) -> Step<String> {
        let id = object.source_id.as_str();
        let mut attributes = self.attributes(its);
        attributes.push(self.mark(id));
        self.journal.write(json!({"start": id}))?;
        let made = match self.way {
            TransferWay::Import => {
                let request = ImportRequest {
                    unique_identifier: as_id.unwrap_or_else(|| id.into()).into(),
                    object_type: value.object_type().into(),
                    replace_existing: None,
                    key_wrap_type: wrap.map(Into::into),
                    attributes,
                    object: value,
                };
                (self.target.send(&request)).map(|made| made.unique_identifier)
            }
            TransferWay::Register => {
                attributes.extend(as_id.map(|id| Attribute::UniqueIdentifier(id.into())));
                if wrap == Some(KeyWrapType::NotWrapped) {
                    object.not_compared.push(
                        "whether the target can use it: Register keeps it wrapped with the \
                         wrapping key, which has to stay there"
                            .into(),
                    );
                }
                let mut request = RegisterRequest {
                    object_type: value.object_type().into(),
                    attributes,
                    object: value,
                    protection_storage_masks: None,
                };
                let mut made = self.target.send(&request);
                // KMIP lets a server refuse a date that is past (2.1 §4.57), and
                // has it take Fresh (§4.24), which one may not. What it takes is
                // not left out: each goes alone before both.
                let is_fresh = |attribute: &Attribute| matches!(attribute, Attribute::Fresh(_));
                let all = request.attributes.clone();
                let (fresh, dates) = (all.iter().any(is_fresh), all.iter().any(is_date_of_state));
                for (no_fresh, no_dates) in [(true, false), (false, true), (true, true)] {
                    if !made.as_ref().is_err_and(Error::is_refusal)
                        || (no_fresh && !fresh)
                        || (no_dates && !dates)
                    {
                        continue;
                    }
                    request.attributes = (all.iter())
                        .filter(|its| {
                            !(no_fresh && is_fresh(its) || no_dates && is_date_of_state(its))
                        })
                        .cloned()
                        .collect();
                    made = match (made, self.target.send(&request)) {
                        (Err(first), Err(again)) if again.is_refusal() => Err(first),
                        // What is not a refusal may have made it, and is told.
                        (_, again) => again,
                    };
                }
                made.map(|made| made.unique_identifier)
            }
        };
        match made {
            Ok(id) => Ok(id.to_string()),
            Err(error) => {
                // Only when it is certain that nothing was made.
                if error.is_refusal() || error.nothing_was_sent() {
                    self.journal.write(json!({"failed": id}))?;
                }
                Err(of("target")(error))
            }
        }
    }

    /// Brings the object of the target to the state of the source, and adds
    /// the attributes that did not go with it. Gives whether it has the mark.
    fn finish(&mut self, object: &mut TransferredObject, its: &Described) -> Step<bool> {
        let Some(to) = object.target_id.clone() else {
            return Ok(false);
        };
        let there = attributes_of(self.target, &to).map_err(of("target"))?;
        let mut firsts = HashSet::new();
        for attribute in &its.attributes {
            let first = firsts.insert(attribute.tag());
            if !comes_later(attribute, first)
                || is_mark(attribute)
                || there.attributes.contains(attribute)
            {
                continue;
            }
            let what = attribute.tag();
            if attribute.encode(self.target.version()).is_err() {
                continue; // compare() says it
            }
            let added = self
                .target
                .add_attribute(to.as_str(), attribute.clone())
                .send();
            if let Err(why) = refused("target", added)? {
                object.lost.push(format!("{what}: {why}"));
            }
        }
        if let (Some(now), Some(want)) = (there.state(), its.state())
            && let (Some(now), Some(want)) = (now.known(), want.known())
            && let Err(why) = self.reach(&to, its, now, want)?
        {
            object.lost.push(format!("State: {why}"));
        }
        Ok(there.attributes.contains(&self.mark(&object.source_id)))
    }

    /// The operations that take an object from the state `now` to `want`.
    fn reach(
        &mut self,
        id: &str,
        its: &Described,
        now: State,
        want: State,
    ) -> Step<Result<(), String>> {
        use State::{Active, Compromised, Deactivated, PreActive};
        let reason = its.get(|attribute| match attribute {
            Attribute::RevocationReason(reason) => Some(reason.clone()),
            _ => None,
        });
        let is_compromise = |reason: &RevocationReason| {
            matches!(
                reason.code.known(),
                Some(
                    RevocationReasonCode::KeyCompromise
                        | RevocationReasonCode::CaCompromise
                        | RevocationReasonCode::AaCompromise
                )
            )
        };
        match (now, want) {
            (now, want) if now == want => return Ok(Ok(())),
            (PreActive, Active) | (PreActive | Active, Deactivated) => {
                if now == PreActive {
                    let activated = self.target.activate(id).send();
                    if let Err(why) = refused("target", activated)? {
                        return Ok(Err(why));
                    }
                }
                if want == Active {
                    return Ok(Ok(()));
                }
            }
            (_, Compromised) => {}
            _ => {
                return Ok(Err(format!(
                    "the target made it {}, and KMIP has no way from there to {}",
                    now.name(),
                    want.name()
                )));
            }
        }
        // A reason that cannot go as a code goes in the message, as in
        // `Client::retire`.
        let words = |message: Option<String>, code: String| {
            message.or((code != RevocationReasonCode::Unspecified.name()).then_some(code))
        };
        let deactivation = its.get(|attribute| match attribute {
            Attribute::DeactivationReason(reason) => Some(reason.clone()),
            _ => None,
        });
        let version = self.target.version();
        // KMIP 3.0 deactivates with an operation of its own; Revoke is for a
        // compromise (§6.1.14 and §6.1.51).
        if want == Deactivated && version >= Version::V3_0 {
            let request = DeactivateRequest {
                unique_identifier: id.into(),
                deactivation_reason: Some(deactivation.unwrap_or_else(|| DeactivationReason {
                    code: DeactivationReasonCode::Unspecified.into(),
                    message:
                        reason.and_then(|reason| words(reason.message, reason.code.to_string())),
                })),
                deactivation_date: None,
            };
            return Ok(refused("target", self.target.send(&request))?.map(|_| ()));
        }
        let compromised = want == Compromised;
        let other = match compromised {
            true => RevocationReasonCode::KeyCompromise,
            false => RevocationReasonCode::Unspecified,
        };
        // INTEROP 2026-12-23, Utimaco ESKM 8.54.9 and PQCToday 0.17.0: over KMIP
        // 3.0 too, a Revoke whose reason is not a compromise deactivates
        // (docs/interop, Revoke). The standard says both things: any Revoke makes
        // the object Compromised (3.0 §6.1.51), and one with the reason of a
        // compromise does (3.0 §4.67). A reason of a compromise is right for all.
        let mut reason = match reason {
            Some(reason) if is_compromise(&reason) == compromised => reason,
            Some(reason) if compromised => RevocationReason {
                code: other.into(),
                message: words(reason.message, reason.code.to_string()),
            },
            _ => RevocationReason {
                code: other.into(),
                message: (deactivation.filter(|_| !compromised))
                    .and_then(|reason| words(reason.message, reason.code.to_string())),
            },
        };
        if (reason.code.known()).is_some_and(|code| !code.is_defined_in(version)) {
            reason.message = words(reason.message, reason.code.to_string());
            reason.code = other.into();
        }
        let request = RevokeRequest {
            unique_identifier: Some(id.into()),
            revocation_reason: Some(reason),
            compromise_occurrence_date: its
                .get(|attribute| match attribute {
                    Attribute::CompromiseOccurrenceDate(date) => Some(*date),
                    _ => None,
                })
                .filter(|_| compromised),
        };
        Ok(refused("target", self.target.send(&request))?.map(|_| ()))
    }

    /// Compares what both servers say of an object, and uses it if asked to.
    /// One that cannot be compared is there, and its links are written.
    fn compare(&mut self, object: &mut TransferredObject, its: &Described) {
        if let Err(why) = self.differences(object, its) {
            self.failed(object, why);
        }
    }

    fn differences(&mut self, object: &mut TransferredObject, its: &Described) -> Step<()> {
        let Some(to) = object.target_id.clone() else {
            return Ok(());
        };
        let there = attributes_of(self.target, &to).map_err(of("target"))?;
        // It was not moved: `check_wrapping_key` looked at what it has to be.
        let wraps = (self.options.wrapping_key.as_ref())
            .is_some_and(|(in_source, _)| *in_source == object.source_id);
        let mut differences = Vec::new();
        for tag in [
            Tag::ObjectType,
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
            Tag::CryptographicUsageMask,
            Tag::Sensitive,
            Tag::Extractable,
            Tag::State,
        ] {
            let of = |described: &Described| described.get(|a| (a.tag() == tag).then(|| a.clone()));
            match (of(its), of(&there)) {
                (Some(own), Some(other)) if own == other => {
                    object.compared.push(tag.name().into());
                }
                (Some(_), Some(_)) if wraps && tag == Tag::CryptographicUsageMask => {
                    object.not_compared.push(format!(
                        "{}: one wraps with it and the other unwraps",
                        tag.name()
                    ));
                }
                (Some(own), Some(other)) => differences.push(format!(
                    "{}: {} in the source and {} in the target",
                    tag.name(),
                    shown(&own),
                    shown(&other)
                )),
                (Some(_), None) if there.unread.iter().any(|unread| *unread == tag) => object
                    .not_compared
                    .push(format!("{}: it cannot be read in the target", tag.name())),
                (Some(_), None) => object
                    .not_compared
                    .push(format!("{}: the target does not say it", tag.name())),
                (None, _) => {}
            }
        }
        let other_digest = its.same_digest(&there) == Some(false);
        match its.same_digest(&there) {
            Some(true) => object.compared.push(Tag::Digest.name().into()),
            Some(false) => {}
            None => object
                .not_compared
                .push("the material: the servers give no Digest that can be compared".into()),
        }
        let version = self.target.version();
        // The names of what `lost` says already, and of what is added.
        let mut told: HashSet<String> = (object.lost.iter())
            .filter_map(|lost| Some(lost.split_once(':')?.0.to_string()))
            .collect();
        for attribute in its.attributes.iter().filter(|its| !is_mark(its)) {
            let tag = attribute.tag();
            let apart = tag.known().is_some_and(|tag| {
                is_of_the_place(tag)
                    || is_of_the_certificate(tag)
                    || matches!(
                        tag,
                        Tag::CryptographicAlgorithm
                            | Tag::CryptographicLength
                            | Tag::CryptographicUsageMask
                            | Tag::Sensitive
                            | Tag::Extractable
                            | Tag::State
                            | Tag::Digest
                    )
            });
            let name = tag.to_string();
            if apart
                || told.contains(&name)
                || linked(attribute).is_some()
                || there.attributes.contains(attribute)
            {
                continue;
            }
            told.insert(name.clone());
            object.lost.push(if attribute.encode(version).is_err() {
                format!("{name}: KMIP {version} does not have it")
            } else if (there.attributes.iter()).any(|other| other.tag() == tag) {
                format!("{name}: the target has another value")
            } else {
                format!("{name}: the target does not say it")
            });
        }
        marks_stay(object, its);
        self.unread(object, its);
        let used = (self.options.check_use && !self.options.dry_run)
            .then(|| self.used(its, &there, &object.source_id, &to));
        if other_digest {
            // INTEROP
            // Date:     2026-12-23
            // Server:   Cosmian KMS 5.30.0
            // Change:   a Digest that differs is not told as another key when
            //           what the target protected was opened with the source's.
            // Reason:   of an AES or RSA key it made, and of one it keeps wrapped,
            //           its Digest is not that of the Key Material.
            // Standard: KMIP 2.1 section 4.21, 3.0 section 4.24: it is calculated
            //           on the Key Material.
            // Tested:   `a_digest_of_something_else_is_not_another_key` in
            //           tests/transfer.rs.
            if matches!(used, Some(Ok(Ok(())))) {
                object.not_compared.push(
                    "Digest: it is another, and the key is the same, since its use was checked"
                        .into(),
                );
            } else if wraps {
                // Refused at the start, or told in a note.
                object
                    .not_compared
                    .push("Digest: it is another: see the notes of the report".into());
            } else {
                differences.push(
                    "Digest: it is not the same key, or a server does not compute it of the key"
                        .into(),
                );
            }
        }
        if !differences.is_empty() {
            object.outcome = TransferOutcome::Differs;
            object.reason = Some(differences.join("; "));
        }
        match used.transpose()? {
            Some(Ok(())) => object.compared.push("Use".into()),
            Some(Err(Unused::Skipped(why))) => object.not_compared.push(format!("Use: {why}")),
            Some(Err(Unused::Failed(why))) => return Err(Why::No(format!("Use: {why}"))),
            None => {}
        }
        Ok(())
    }

    /// Attributes that the source writes against KMIP are not sent. Of the
    /// *State*, `object` says it before it asks for anything.
    fn unread(&self, object: &mut TransferredObject, its: &Described) {
        for tag in &its.unread {
            if *tag != Tag::State && !tag.known().is_some_and(is_of_the_place) {
                object
                    .lost
                    .push(format!("{tag}: the source does not write it as KMIP says"));
            }
        }
    }

    /// What a rehearsal says would be lost.
    fn foresee(&self, object: &mut TransferredObject, its: &Described) {
        let version = self.target.version();
        let mut missed = HashSet::new();
        for attribute in &its.attributes {
            let Some(tag) = attribute.tag().known() else {
                continue;
            };
            let set = self.way == TransferWay::Register
                && is_of_the_server(tag)
                && !is_of_the_certificate(tag)
                && !matches!(tag, Tag::State | Tag::Digest | Tag::KeyFormatType);
            let why = if linked(attribute).is_some() || is_of_the_place(tag) {
                continue;
            } else if attribute.encode(version).is_err() {
                format!("KMIP {version} does not have it")
            } else if set {
                "the target sets it itself".into()
            } else if tag == Tag::UsageLimits && self.way == TransferWay::Register {
                "the count begins again at the total".into()
            } else {
                continue;
            };
            if missed.insert(tag) {
                object.lost.push(format!("{}: {why}", tag.name()));
            }
        }
        marks_stay(object, its);
        self.unread(object, its);
    }

    /// Writes the links of an object with the new identifiers.
    fn link(&mut self, object: &mut TransferredObject, its: &Described) -> Step<()> {
        let version = self.target.version();
        let there: HashSet<(String, String)> = match &object.target_id {
            Some(to) if !self.options.dry_run && its.links().next().is_some() => {
                let there = attributes_of(self.target, to).map_err(of("target"))?;
                (there.links())
                    .map(|(link, to)| (kind_of_link(link), to))
                    .collect()
            }
            _ => HashSet::new(),
        };
        for (link, old) in its.links() {
            let kind = kind_of_link(link);
            let Some(new) = self.moved.get(&old) else {
                object
                    .lost
                    .push(format!("{kind} to `{old}`: that object was not moved"));
                continue;
            };
            let Some(link) = relinked(link, new, version) else {
                object.lost.push(format!(
                    "{kind} to `{old}`: KMIP {version} does not have it"
                ));
                continue;
            };
            let Some(to) = object.target_id.as_deref() else {
                continue;
            };
            if self.options.dry_run || there.contains(&(kind.clone(), new.clone())) {
                continue;
            }
            let added = self.target.add_attribute(to, link).send();
            if let Err(why) = refused("target", added)? {
                object.lost.push(format!("{kind} to `{old}`: {why}"));
            }
        }
        Ok(())
    }

    /// Protects something with the key of the target and opens or verifies it
    /// with that of the source, which its owner may still use.
    fn used(
        &mut self,
        its: &Described,
        there: &Described,
        old: &str,
        new: &str,
    ) -> Step<Result<(), Unused>> {
        let skip = |why: &str| Ok(Err(Unused::Skipped(why.into())));
        let fail = |why: String| Ok(Err(Unused::Failed(why)));
        let kind = its.get(|attribute| match attribute {
            Attribute::ObjectType(kind) => kind.known(),
            _ => None,
        });
        // A public key is used where it is read, in any state.
        if kind == Some(ObjectType::PublicKey) {
            let mut keys = Vec::new();
            for (server, client, id) in [
                ("source", &mut *self.source, old),
                ("target", &mut *self.target, new),
            ] {
                match PublicKey::read(client, &id.into()) {
                    Err(Error::Key(why)) => return skip(&format!("{server}: {why}")),
                    key => match refused(server, key)? {
                        Ok(key) => keys.push(key.der),
                        Err(why) => return skip(&why),
                    },
                }
            }
            return match keys[0] == keys[1] {
                true => Ok(Ok(())),
                false => fail("it is not the same public key".into()),
            };
        }
        if !its.is(State::Active) || !there.is(State::Active) {
            return skip("it is not Active in both servers");
        }
        let not_tried = "the target refused to use it, which does not say that it is another key";
        let mut data = [0; 32];
        openssl::rand::rand_bytes(&mut data)
            .map_err(|error| Why::Stop(format!("OpenSSL gives no random bytes: {error}")))?;
        match (kind, its.algorithm()) {
            (Some(ObjectType::SymmetricKey), Some(CryptographicAlgorithm::Aes)) => {
                if !there.may(CryptographicUsageMask::ENCRYPT)
                    || !its.may(CryptographicUsageMask::DECRYPT)
                {
                    return skip("its Cryptographic Usage Mask is not for Encrypt and Decrypt");
                }
                // As the envelope does, which every server of docs/interop takes.
                let iv = data[20..].to_vec();
                let sealed = (self.target.encrypt(new, &data[..]))
                    .parameters(gcm(&iv))
                    .iv(iv.clone())
                    .send();
                let sealed = match refused("target", sealed)? {
                    Ok(sealed) => sealed,
                    Err(why) => return fail(format!("{not_tried}: {why}")),
                };
                let iv = sealed.iv_counter_nonce.unwrap_or(iv);
                let mut open = (self.source)
                    .decrypt(
                        old,
                        sealed.data.map(|data| data.to_vec()).unwrap_or_default(),
                    )
                    .parameters(gcm(&iv))
                    .iv(iv);
                if let Some(tag) = sealed.authenticated_encryption_tag {
                    open = open.tag(tag);
                }
                match refused("source", open.send())? {
                    Ok(opened) if opened.data.as_deref().is_some_and(|got| got[..] == data) => {
                        Ok(Ok(()))
                    }
                    Ok(_) => fail("the source decrypts something else".into()),
                    Err(why) => fail(why),
                }
            }
            (Some(ObjectType::PrivateKey), _) => {
                if !there.may(CryptographicUsageMask::SIGN) {
                    return skip("its Cryptographic Usage Mask is not for Sign");
                }
                let public = (its.links())
                    .find(|(link, _)| {
                        (link.as_link())
                            .is_some_and(|link| link.link_type == LinkType::PublicKeyLink)
                    })
                    .map(|(_, id)| id);
                let Some(public) = public else {
                    return skip("the source does not link it to its public key");
                };
                let key = match SigningKey::read(self.source, new, &public) {
                    Err(Error::Key(why)) => return skip(&why.message),
                    key => key,
                };
                let key = match refused("source", key)? {
                    Ok(key) => key,
                    Err(why) => return skip(&why),
                };
                // A server may take only the Cryptographic Parameters of the key.
                let own = its.get(|attribute| match attribute {
                    Attribute::CryptographicParameters(own) => Some(own.clone()),
                    _ => None,
                });
                let own = own.unwrap_or_default();
                let (mut hash, mut padding) = key.usual();
                if let Some(own @ (HashingAlgorithm::Sha384 | HashingAlgorithm::Sha512)) =
                    own.hashing_algorithm.and_then(|own| own.known())
                {
                    hash = hash.map(|_| own);
                }
                if own.padding_method == Some(PaddingMethod::Pss.into()) {
                    padding = padding.map(|_| PaddingMethod::Pss);
                }
                match key.sign(self.target, hash, padding, &data) {
                    // It signed, and not as the public key of the source says.
                    Err(Error::UnexpectedResponse(why)) => fail(format!("target: {why}")),
                    signed => match refused("target", signed)? {
                        Ok(_) => Ok(Ok(())),
                        Err(why) => fail(format!("{not_tried}: {why}")),
                    },
                }
            }
            _ => skip("only AES keys and private keys that sign are used"),
        }
    }
}

/// Why the use of a key did not go well.
enum Unused {
    /// It was not tried.
    Skipped(String),
    /// It was, and it is not the same key, or a server refused.
    Failed(String),
}

/// The value of an attribute that is compared, for people.
fn shown(attribute: &Attribute) -> String {
    match attribute {
        Attribute::ObjectType(value) => value.to_string(),
        Attribute::State(value) => value.to_string(),
        Attribute::CryptographicAlgorithm(value) => value.to_string(),
        Attribute::CryptographicLength(value) => value.to_string(),
        Attribute::Sensitive(value) | Attribute::Extractable(value) => value.to_string(),
        Attribute::CryptographicUsageMask(value) => format!("{:#x}", value.bits()),
        other => other.tag().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_without_an_end_is_an_error() {
        let endless = |offset: i32| {
            let ids = (offset..offset + PAGE).map(|id| id.to_string().into());
            Ok((ids.collect(), None))
        };
        let why = every_page(endless).unwrap_err().to_string();
        assert!(why.contains("does not end"), "{why}");
    }

    #[test]
    fn a_journal_that_ended_is_not_locked() {
        let name = format!("kmipkit-journal-{}", uuid().ok().unwrap());
        let path = std::env::temp_dir().join(name);
        let journal = Journal::open(&path, "old", false).unwrap();
        // What a program started now has, until its exec.
        let inherited = journal.file.as_ref().unwrap().try_clone().unwrap();
        let again = File::open(&path).unwrap();
        assert!(again.try_lock().is_err());
        drop(journal);
        again.try_lock().unwrap();
        drop(inherited);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn identifiers_of_import_are_uuids() {
        let id = uuid().ok().unwrap();
        assert!(is_uuid(&id), "{id}");
        assert_eq!(&id[14..15], "4");
        assert!("89ab".contains(&id[19..20]), "{id}");
        assert!(!is_uuid("fake-1"));
        assert_ne!(uuid().ok().unwrap(), id);
    }

    #[test]
    fn a_cell_is_never_a_formula() {
        assert_eq!(cell("plain"), "plain");
        assert_eq!(cell("a,b"), "\"a,b\"");
        assert_eq!(cell("ok;=1+1; @x;y"), "\"ok;'=1+1;' @x;y\"");
        assert_eq!(cell(" =1+1"), "' =1+1");
        assert_eq!(cell("\u{a0}\u{ff1d}1+1"), "'\u{a0}\u{ff1d}1+1");
        assert_eq!(cell("a=1-1"), "a=1-1");
        assert_eq!(cell("say \"x\""), "\"say \"\"x\"\"\"");
        assert_eq!(cell("=1+1"), "'=1+1");
        assert_eq!(cell("@x\n"), "\"'@x\n\"");
        assert_eq!(cell("\n=1+1"), "\"'\n'=1+1\"");
        assert_eq!(cell("ok;\"=1+1"), "\"ok;'\"\"=1+1\"");
    }

    #[test]
    fn an_identifier_with_a_zero_byte_is_not_in_the_table() {
        let object = |source_id: &str, target_id: &str| TransferredObject {
            source_id: source_id.into(),
            target_id: Some(target_id.into()),
            object_type: None,
            name: None,
            outcome: TransferOutcome::Moved,
            reason: None,
            way: None,
            material: None,
            lost: Vec::new(),
            compared: Vec::new(),
            not_compared: Vec::new(),
        };
        let report = TransferReport {
            source: "old".into(),
            dry_run: false,
            objects: vec![object("a\0b", "1"), object("a", "2\0"), object("c", "3")],
            notes: Vec::new(),
            stopped: None,
        };
        let csv = report.to_csv();
        assert_eq!(csv.lines().skip(1).collect::<Vec<_>>(), ["c,3,,,moved"]);
        assert!(report.to_json().contains(r"a\u0000b"));
    }

    #[test]
    fn a_list_of_long_identifiers_ends_too() {
        let mut pages = 0;
        let long = |offset: i32| {
            pages += 1;
            let id = format!("{offset}{}", "x".repeat(MOST_BYTES / 4));
            Ok((vec![id.into()], None))
        };
        let why = every_page(long).unwrap_err().to_string();
        assert!(why.contains("bytes in all"), "{why}");
        assert_eq!(pages, 4);
    }
}
