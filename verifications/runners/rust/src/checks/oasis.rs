//! The test cases that OASIS publishes with KMIP, played on the server with
//! `kmipkit-oasis-player` (docs/oasis-player.md).
//!
//! The cases are not ours, and they were written for a server of their own:
//! some change what a *Locate* finds, by a name or a type that the objects of
//! others may have too, and some change what every client gets. So there is a
//! [`Guard`] between the player and the server, which lets through only what
//! it knows: a request that names an object the cases did not make is never
//! sent, whatever the options.

use std::cell::OnceCell;
use std::path::{Path, PathBuf};

use kmipkit::codec::Naming;
use kmipkit::protocol::Identifier;
use kmipkit::spec::{Enumeration, InteropFunction, Operation, ResultStatus, Tag};
use kmipkit::transport;
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit_oasis_player::{Case, case_files, play, play_with_any_correlation};

use super::operations::{OF_THE_SERVER, keeping_constraints, keeping_defaults};
use crate::catalogue::table;
use crate::harness::{self, Area, Checked, Fail, Outcome, Session, Transport, Way};
use crate::options;

/// Where the cases are. This program is run from the repository.
const CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../tests/vectors/oasis");

/// How the player says that the server refused what the case expects done.
const REFUSED: &str =
    "ResultStatus: expected Enumeration(Success), got Enumeration(OperationFailed)";

pub fn run(s: &mut Session) {
    for area in [Area::OasisProfiles, Area::OasisCases] {
        for row in table(area).rows {
            if options::asks(area, row) {
                group(s, area, row);
            }
        }
    }
}

/// The cases of a row.
fn group(s: &mut Session, area: Area, row: &str) {
    let version = s.version();
    let folder = Path::new(CASES).join(version.to_string());
    let mut cases: Vec<PathBuf> = match case_files(&folder) {
        Ok(files) => files,
        Err(error) => {
            let why = format!("{}: {error}", folder.display());
            return s.not_run(area, row, "the cases", "", why);
        }
    };
    cases.retain(|file| prefix_of(&name_of(file)) == prefix_of_row(row));
    if cases.is_empty() {
        let none = format!("OASIS has no such cases for KMIP {version}");
        return s.check(area, row, "the cases", "", |_| {
            Err(Fail(Outcome::NotInVersion(none.clone())))
        });
    }
    cases.retain(|file| asked(&name_of(file)));
    play_all(s, area, row, cases);
}

/// Plays the cases of a row in their order. What one leaves in the server is for
/// the ones after it (SASED-M-3 finds what SASED-M-2 registered): it is destroyed
/// after the last.
pub(super) fn play_all(s: &mut Session, area: Area, row: &str, mut cases: Vec<PathBuf>) {
    cases.sort_by_key(|file| order(&name_of(file)));
    let mut made = Made::default();
    for file in &cases {
        one(s, area, row, file, &mut made);
    }
    clean_up(s, &made.alive);
}

/// Every case, once whatever the versions that have it, with its row.
#[cfg(test)]
pub fn every_case() -> Vec<(Area, &'static str, String)> {
    let mut found = Vec::new();
    for area in [Area::OasisProfiles, Area::OasisCases] {
        for row in table(area).rows {
            let mut cases = case_files(Path::new(CASES)).expect("the cases are in the repository");
            cases.retain(|file| prefix_of(&name_of(file)) == prefix_of_row(row));
            cases.sort_by_key(|file| order(&name_of(file)));
            for file in cases {
                let case = (area, *row, without_version(&name_of(&file)));
                if !found.contains(&case) {
                    found.push(case);
                }
            }
        }
    }
    found
}

fn one(s: &mut Session, area: Area, row: &str, file: &Path, made: &mut Made) {
    let name = name_of(file);
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let variant = without_version(&name);
    let sent = format!("the requests of the case {name}");
    if let Some((what, transport)) = MESSAGE_ENCODING
        .iter()
        .find(|(prefix, _)| name.starts_with(prefix))
        && s.config.transport != *transport
    {
        let why = format!("{what} is only for {}", transport.label());
        return s.not_run(area, row, &variant, &sent, why);
    }
    let case = match Case::parse(&name, &text) {
        Ok(case) => case,
        Err(error) => {
            let why = format!("KMIPKit cannot read the case, not the server: {error}");
            return s.not_run(area, row, &variant, &sent, why);
        }
    };
    if let Some(version) = case.version()
        && version != s.version().to_string()
    {
        return s.check(area, row, &variant, &sent, |_| {
            let why = format!("the case is of KMIP {version}");
            Err(Fail(Outcome::NotInVersion(why)))
        });
    }
    let whole = |operation: &str| text.contains(&format!("value=\"{operation}\""));
    let (defaults, constraints) = (whole("SetDefaults"), whole("SetConstraints"));
    let needs = if defaults || constraints {
        OF_THE_SERVER
    } else {
        &[]
    };
    // Played again, the flexible way, only for a difference in the header, which
    // hides what the rest of the case says, or in JSON and XML, where the names
    // are written in another way; the second time the harness asks for anything
    // else it gets the same result.
    let made = std::cell::RefCell::new(made);
    let played: OnceCell<Checked> = OnceCell::new();
    let before = made.borrow().alive.clone();
    // [oasis/case]
    // A case of OASIS, or of a maker in the same form: the requests of its file are sent in order,
    // and each answer has to be that of the file, but for what the KMIP Profiles let vary.
    // It makes 255 checks: Those of the product: AES-GCM-SIV-1 | Those of --vendor-cases:
    // DESTROYED-1 | BL-M: Baseline: BL-M-1 | BL-M: Baseline: BL-M-2 | and more.
    // No message here: the messages are those of the file: tests/vectors/oasis, or the folder of
    // --vendor-cases.
    s.check_if(area, row, &variant, &sent, needs, |s| {
        let made = &mut *made.borrow_mut();
        if let Some(result) = played.get() {
            // It cannot be played again without what it took from the cases before.
            let same = before.iter().all(|id| made.alive.contains(id));
            let in_text = matches!(
                s.config.transport,
                Transport::JsonHttps | Transport::XmlHttps
            );
            if !(same && (is_of_the_header(result) || in_text)) {
                return result.clone();
            }
            // What the first time left would be found by the second.
            let left: Vec<String> = made
                .alive
                .iter()
                .filter(|id| !before.contains(id))
                .cloned()
                .collect();
            clean_up(s, &left);
            made.alive.clone_from(&before);
            s.note("the flexible way takes any correlation value in the header of a response");
            if in_text {
                s.note("and it writes values as numbers, and what is of the vendor by its name");
            }
        }
        let result = match (defaults, constraints) {
            (true, _) => keeping_defaults(s, |s| on_the_server(s, &case, made, true)),
            (_, true) => keeping_constraints(s, |s| on_the_server(s, &case, made, true)),
            _ => on_the_server(s, &case, made, false),
        };
        let _ = played.set(result.clone());
        result
    });
}

/// Whether what failed is the header of a response, which says nothing of what
/// the case is about.
fn is_of_the_header(result: &Checked) -> bool {
    matches!(result, Err(Fail(Outcome::Wrong(what)))
        if what.contains("ResponseHeader/ClientCorrelationValue")
            || what.contains("ResponseHeader/ServerCorrelationValue")
            || what.contains("ClientCorrelationValue is there")
            || what.contains("ServerCorrelationValue is there"))
}

/// Plays a case on a connection of its own.
fn on_the_server(s: &mut Session, case: &Case, made: &mut Made, settings: bool) -> Checked {
    let way = if s.flexible() {
        Way::Flexible
    } else {
        Way::Standard
    };
    let server = s.config.transport.raw(way).map_err(|error| {
        Fail(Outcome::Transport {
            step: "connect".into(),
            error: error.to_string(),
        })
    })?;
    let one_each = options::option("connection").as_deref() == Some("per-request");
    let mut guard = Guard {
        server,
        again: one_each.then_some((s.config.transport, way)),
        made,
        settings,
        stopped: None,
        lost: None,
    };
    let result = if s.flexible() {
        play_with_any_correlation(case, &mut guard)
    } else {
        play(case, &mut guard)
    };
    let (stopped, lost) = (guard.stopped, guard.lost);
    result.map_err(|difference| {
        // The first difference is the one that counts: what the guard stops
        // after a failure is only what comes of it.
        if let Some(error) = lost.filter(|error| difference.contains(error.as_str())) {
            let step = difference.split(':').next().unwrap_or_default().into();
            return Fail(Outcome::Transport { step, error });
        }
        if let Some(why) = stopped.filter(|why| difference.contains(why.as_str())) {
            return Fail(Outcome::NotRun(why));
        }
        match difference.split_once(REFUSED) {
            Some((place, why)) => {
                let (reason, message) = why.split_once(", ResultMessage: ").unwrap_or((why, ""));
                let reason = reason.trim_start_matches(", ResultReason: Enumeration(");
                Fail(Outcome::Refused {
                    step: place.split(':').next().unwrap_or_default().into(),
                    reason: reason.trim_end_matches(')').into(),
                    message: message.into(),
                })
            }
            None => Fail::wrong(shortened(&difference)),
        }
    })
}

/// A difference with the first bytes of what is long, a key or a ciphertext.
fn shortened(difference: &str) -> String {
    const FIRST: usize = 32;
    let mut short = String::new();
    for part in difference.split_inclusive(|c: char| !c.is_ascii_hexdigit()) {
        let digits = part.trim_end_matches(|c: char| !c.is_ascii_hexdigit());
        if digits.len() > 2 * FIRST {
            let (first, end) = (&part[..FIRST], &part[digits.len()..]);
            short += &format!("{first}... of {} bytes{end}", digits.len() / 2);
        } else {
            short += part;
        }
    }
    short
}

/// Destroys what the cases left.
fn clean_up(s: &mut Session, alive: &[String]) {
    if alive.is_empty() {
        return;
    }
    let ids: Vec<Identifier> = alive.iter().map(|id| id.as_str().into()).collect();
    let mut client = match s.another_client(Way::Flexible) {
        Ok(client) => client,
        Err(_) => return s.left_behind.extend(alive.iter().cloned()),
    };
    match harness::destroy(&mut client, &ids) {
        // KMIP does not say that Destroy takes a user, a group or a
        // credential away.
        Ok(left) => s.left_behind.extend(
            left.into_iter()
                .filter(|id| client.obliterate(id.as_str()).send().is_err()),
        ),
        Err(left) => s.left_behind.extend(left),
    }
}

/// The cases of the encodings, which say something of a server only in theirs.
const MESSAGE_ENCODING: [(&str, Transport); 3] = [
    ("MSGENC-HTTPS", Transport::TtlvHttps),
    ("MSGENC-JSON", Transport::JsonHttps),
    ("MSGENC-XML", Transport::XmlHttps),
];

// --- The names of the cases ------------------------------------------------------------

fn name_of(file: &Path) -> String {
    let name = file.file_stem().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// `BL-M-1` for `BL-M-1-21`, so that a case is the same in every version.
pub(crate) fn without_version(name: &str) -> String {
    for version in ["-20", "-21", "-30"] {
        for step in ["", "-SETUP", "-CLEANUP"] {
            if let Some(start) = name.strip_suffix(&format!("{version}{step}")) {
                return format!("{start}{step}");
            }
        }
    }
    name.into()
}

/// The profile of a case, `BL-M` for `BL-M-1-21`; of a test case that is of no
/// profile, what it is about: `TC-REKEY` for `TC-REKEY-10-21`.
fn prefix_of(name: &str) -> String {
    let parts: Vec<&str> = name.split('-').collect();
    let mandatory = parts.iter().position(|part| matches!(*part, "M" | "O"));
    let length = match mandatory {
        Some(at) if parts[0] != "TC" => at + 1,
        _ => 2.min(parts.len()),
    };
    parts[..length].join("-")
}

/// The prefix of the cases of a row, which starts with it.
fn prefix_of_row(row: &str) -> &str {
    row.split(':').next().unwrap_or(row)
}

/// The order the cases are played in: by their numbers, each after what
/// prepares it. TC-OTP-3 to 5 use what TC-OTP-2 prepared, which is taken away
/// after them.
fn order(name: &str) -> (Vec<(u32, String)>, u8) {
    let (name, rank) = match (name.strip_suffix("-SETUP"), name.strip_suffix("-CLEANUP")) {
        (Some(name), _) => (name, 0),
        (_, Some("TC-OTP-2-30")) => ("TC-OTP-9-30", 2),
        (_, Some(name)) => (name, 2),
        _ => (name, 1),
    };
    let part = |part: &str| match part.parse() {
        Ok(number) => (number, String::new()),
        Err(_) => (0, part.to_string()),
    };
    (name.split('-').map(part).collect(), rank)
}

/// Whether `--oasis-profiles` asks for a case.
fn asked(name: &str) -> bool {
    options::list("oasis-profiles")
        .is_none_or(|starts| starts.iter().any(|start| name.starts_with(start.as_str())))
}

/// Whether some case may have a name that starts so, for the options.
pub fn is_a_start(start: &str) -> bool {
    let rows = [Area::OasisProfiles, Area::OasisCases].map(|area| table(area).rows);
    rows.concat().iter().any(|row| {
        let prefix = prefix_of_row(row);
        !start.is_empty() && (prefix.starts_with(start) || start.starts_with(prefix))
    })
}

// --- The guard ---------------------------------------------------------------------------

/// What the cases made in the server.
#[derive(Default)]
struct Made {
    /// The identifier of each object.
    ever: Vec<String>,
    /// Those not destroyed yet.
    alive: Vec<String>,
}

/// The connection of a case to the server. What it does not let through is
/// not sent, and nothing after it.
struct Guard<'a> {
    server: Box<dyn transport::Transport>,
    /// With `--connection per-request`, how to open one for each request.
    again: Option<(Transport, Way)>,
    made: &'a mut Made,
    /// Whether *Set Defaults* and *Set Constraints* may be sent: somebody
    /// puts them back after.
    settings: bool,
    /// Why a request was stopped.
    stopped: Option<String>,
    /// How the exchange that had no answer failed.
    lost: Option<String>,
}

/// The operations that make an object, whose answer says its identifier.
const MAKE: &[Operation] = &[
    Operation::Create,
    Operation::CreateKeyPair,
    Operation::Register,
    Operation::ReKey,
    Operation::ReKeyKeyPair,
    Operation::DeriveKey,
    Operation::Certify,
    Operation::ReCertify,
    Operation::CreateSplitKey,
    Operation::JoinSplitKey,
    Operation::Import,
    Operation::CreateUser,
    Operation::CreateGroup,
    Operation::CreateCredential,
    Operation::Encapsulate,
    Operation::Decapsulate,
];

/// Of those, the ones that do not start from an object that is there.
const FROM_NOTHING: &[Operation] = &[
    Operation::Create,
    Operation::CreateKeyPair,
    Operation::Register,
    Operation::Import,
    Operation::CreateUser,
    Operation::CreateGroup,
    Operation::CreateCredential,
];

/// Those that name no object, and leave what others have as it was.
const NAME_NOTHING: &[Operation] = &[
    Operation::Query,
    Operation::DiscoverVersions,
    Operation::Ping,
    Operation::Log,
    Operation::Hash,
    Operation::RngRetrieve,
    Operation::RngSeed,
    Operation::Login,
    Operation::Logout,
    Operation::DelegatedLogin,
    Operation::Poll,
    Operation::Process,
    Operation::Cancel,
    Operation::QueryAsynchronousRequests,
    Operation::GetConstraints,
    // Names an object only to find it.
    Operation::Locate,
];

/// Those that work on an object that is there.
const ON_AN_OBJECT: &[Operation] = &[
    Operation::Get,
    Operation::GetAttributes,
    Operation::GetAttributeList,
    Operation::AddAttribute,
    Operation::ModifyAttribute,
    Operation::SetAttribute,
    Operation::AdjustAttribute,
    Operation::DeleteAttribute,
    Operation::Activate,
    Operation::Deactivate,
    Operation::Revoke,
    Operation::Destroy,
    Operation::Obliterate,
    Operation::Archive,
    Operation::Recover,
    Operation::Export,
    Operation::Check,
    Operation::ObtainLease,
    Operation::GetUsageAllocation,
    Operation::Validate,
    Operation::Encrypt,
    Operation::Decrypt,
    Operation::Sign,
    Operation::SignatureVerify,
    Operation::Mac,
    Operation::MacVerify,
];

const OF_OTHERS: &str = "it works with what a Locate finds, and the server has objects that the \
                         cases did not make";

impl Guard<'_> {
    /// Whether a request may be sent, and if not, why.
    fn allows(&mut self, request: &Ttlv) -> Result<(), String> {
        let mut located = false;
        for item in request.children_with(Tag::BatchItem) {
            let operation = operation_of(item).ok_or("an operation KMIPKit does not know")?;
            let payload = item.child(Tag::RequestPayload);
            let named = payload.map_or(Vec::new(), named);
            if MAKE.contains(&operation) {
                // Below, what it names.
            } else if NAME_NOTHING.contains(&operation) {
                located |= operation == Operation::Locate;
                continue;
            } else if operation == Operation::Interop {
                let function = payload.and_then(|p| enumeration(p, Tag::InteropFunction));
                let known = function.and_then(InteropFunction::from_value);
                if matches!(known, Some(InteropFunction::Begin | InteropFunction::End)) {
                    continue;
                }
                return Err("it asks the server to reset itself".into());
            } else if matches!(
                operation,
                Operation::SetDefaults | Operation::SetConstraints
            ) && self.settings
            {
                continue;
            } else if !ON_AN_OBJECT.contains(&operation) {
                return Err(format!("{} is not sent", operation.name()));
            }
            let new = operation == Operation::Import
                && payload
                    .and_then(|p| p.child(Tag::ReplaceExisting))
                    .map(|r| &r.value)
                    != Some(&Value::Boolean(true));
            // With no identifier it is the ID Placeholder: what a Locate of
            // the same batch found.
            let direct = payload.is_some_and(|p| p.children().iter().any(is_identifier));
            let mut placeholder = !direct && !FROM_NOTHING.contains(&operation);
            for identifier in named {
                match text(identifier) {
                    Some(id) if self.made.ever.iter().any(|made| made == id) => {}
                    // The identifier the new object asks for.
                    Some(_) if new => {}
                    // What BL-M-4 asks for, to be told that it is not there.
                    Some("AAABBBCCC") if operation == Operation::Get => {}
                    Some(_) => {
                        return Err(format!(
                            "{} names an object that the cases did not make",
                            operation.name()
                        ));
                    }
                    None => placeholder = true,
                }
            }
            if placeholder && located {
                self.finds_only_ours(request)?;
            }
        }
        Ok(())
    }

    /// Whether each *Locate* of a batch, sent by itself, finds only what the
    /// cases made: the rest of the batch works with what it finds.
    fn finds_only_ours(&mut self, request: &Ttlv) -> Result<(), String> {
        for item in request.children_with(Tag::BatchItem) {
            if operation_of(item) != Some(Operation::Locate) {
                continue;
            }
            let header = request.child(Tag::RequestHeader).ok_or("no header")?;
            let mut header = header.children().to_vec();
            for field in &mut header {
                if field.tag == Tag::BatchCount {
                    field.value = Value::Integer(1);
                }
            }
            let header = Ttlv::structure(Tag::RequestHeader, header);
            let alone = Ttlv::structure(Tag::RequestMessage, vec![header, item.clone()]);
            let bytes = ttlv::encode(&alone).map_err(|error| error.to_string())?;
            let answer = self.ask(&bytes).map_err(|error| error.to_string())?;
            self.look(&alone, &answer)?;
        }
        Ok(())
    }

    /// Remembers what an answer says that was made and destroyed. An error if
    /// a *Locate* found what is of others.
    fn look(&mut self, request: &Ttlv, answer: &[u8]) -> Result<(), String> {
        // The player says what is wrong with an answer that cannot be read.
        let Ok(answer) = ttlv::decode(answer) else {
            return Ok(());
        };
        let asked: Vec<&Ttlv> = request.children_with(Tag::BatchItem).collect();
        let mut others = false;
        for (index, item) in answer.children_with(Tag::BatchItem).enumerate() {
            let done = enumeration(item, Tag::ResultStatus) == Some(ResultStatus::Success.value());
            // That of a Poll is the one that was pending.
            let operation = operation_of(item)
                .or_else(|| asked.get(index).and_then(|asked| operation_of(asked)));
            let (true, Some(operation), Some(payload)) =
                (done, operation, item.child(Tag::ResponsePayload))
            else {
                continue;
            };
            let ids = payload.children().iter().filter(|item| is_identifier(item));
            for id in ids.filter_map(text) {
                let known = self.made.ever.iter().any(|made| made == id);
                if MAKE.contains(&operation) {
                    if !known {
                        self.made.ever.push(id.into());
                    }
                    if !self.made.alive.iter().any(|alive| alive == id) {
                        self.made.alive.push(id.into());
                    }
                } else if matches!(operation, Operation::Destroy | Operation::Obliterate) {
                    self.made.alive.retain(|alive| alive != id);
                } else if operation == Operation::Locate {
                    others |= !known;
                }
            }
        }
        if others {
            return Err(OF_OTHERS.into());
        }
        Ok(())
    }

    /// One exchange with the server.
    fn ask(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let answer = self.server.exchange(request);
        let answer = answer.inspect_err(|error| self.lost = Some(error.to_string()))?;
        if let Some((transport, way)) = self.again {
            let open = transport.raw(way);
            self.server = open.inspect_err(|error| self.lost = Some(error.to_string()))?;
        }
        Ok(answer)
    }

    fn stop(&mut self, why: String) -> transport::Error {
        self.stopped = Some(why.clone());
        transport::Error::Configuration(why)
    }
}

impl transport::Transport for Guard<'_> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let tree = ttlv::decode(request).map_err(transport::Error::Framing)?;
        self.allows(&tree).map_err(|why| self.stop(why))?;
        let answer = self.ask(request)?;
        self.look(&tree, &answer).map_err(|why| self.stop(why))?;
        Ok(answer)
    }
}

fn enumeration(item: &Ttlv, tag: Tag) -> Option<u32> {
    match item.child(tag)?.value {
        Value::Enumeration(value) => Some(value),
        _ => None,
    }
}

fn operation_of(item: &Ttlv) -> Option<Operation> {
    enumeration(item, Tag::Operation).and_then(Operation::from_value)
}

fn is_identifier(item: &Ttlv) -> bool {
    [
        Tag::UniqueIdentifier,
        Tag::PrivateKeyUniqueIdentifier,
        Tag::PublicKeyUniqueIdentifier,
    ]
    .iter()
    .any(|tag| item.tag == *tag)
}

/// Every identifier in an item, however deep: that of the key that wraps
/// another is inside.
fn named(item: &Ttlv) -> Vec<&Ttlv> {
    let mut found = Vec::new();
    for child in item.children() {
        if is_identifier(child) {
            found.push(child);
        }
        found.extend(named(child));
    }
    found
}

/// The identifier as text; `None` for the *ID Placeholder* and for the number
/// of another request of the batch.
fn text(item: &Ttlv) -> Option<&str> {
    match &item.value {
        Value::TextString(text)
        | Value::Identifier(text)
        | Value::Reference(text)
        | Value::NameReference(text) => Some(text),
        _ => None,
    }
}

impl Transport {
    /// A connection as the options say, for messages that are already
    /// written.
    fn raw(self, way: Way) -> Result<Box<dyn transport::Transport>, transport::Error> {
        let reach = harness::Reach::default();
        let (host, tls) = harness::tls(&reach);
        if self == Transport::TtlvTls {
            let open = transport::tls::TlsTransport::connect(&host, self.port(), &tls)?;
            return Ok(Box::new(open));
        }
        let open = transport::https::HttpsTransport::connect(&host, self.port(), &tls)?;
        let open = open.with_path(harness::https_path());
        // As every other check of the program writes them.
        let mut names = Naming::default();
        if way == Way::Flexible {
            let vendor = options::vendor().ok().flatten();
            names.vendors = vendor.into_iter().collect();
            names.vendor_names = true;
            (names.hexadecimal_enumerations, names.mask_numbers) = (true, true);
        }
        let open = open.with_naming(names);
        Ok(Box::new(match self {
            Transport::JsonHttps => open.with_encoding(transport::Encoding::Json),
            Transport::XmlHttps => open.with_encoding(transport::Encoding::Xml),
            _ => open,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, VecDeque};
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A server that answers what it is given, and keeps what it was sent.
    struct Scripted {
        answers: VecDeque<Ttlv>,
        sent: Arc<Mutex<Vec<Operation>>>,
    }

    impl transport::Transport for Scripted {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            let request = ttlv::decode(request).expect("a request");
            let mut sent = self.sent.lock().expect("one thread");
            sent.extend(
                request
                    .children_with(Tag::BatchItem)
                    .filter_map(operation_of),
            );
            let answer = self.answers.pop_front().expect("an answer for it");
            Ok(ttlv::encode(&answer).expect("an answer"))
        }
    }

    fn enumerated(tag: Tag, value: u32) -> Ttlv {
        Ttlv::new(tag, Value::Enumeration(value))
    }

    fn id(id: &str) -> Ttlv {
        Ttlv::new(Tag::UniqueIdentifier, Value::TextString(id.into()))
    }

    fn message(request: bool, items: Vec<(Operation, Vec<Ttlv>)>) -> Ttlv {
        let (whole, header, payload) = if request {
            (Tag::RequestMessage, Tag::RequestHeader, Tag::RequestPayload)
        } else {
            (
                Tag::ResponseMessage,
                Tag::ResponseHeader,
                Tag::ResponsePayload,
            )
        };
        let count = i32::try_from(items.len()).expect("a few");
        let count = Ttlv::new(Tag::BatchCount, Value::Integer(count));
        let mut children = vec![Ttlv::structure(header, vec![count])];
        for (operation, inside) in items {
            let mut item = vec![enumerated(Tag::Operation, operation.value())];
            if !request {
                item.push(enumerated(Tag::ResultStatus, ResultStatus::Success.value()));
            }
            item.push(Ttlv::structure(payload, inside));
            children.push(Ttlv::structure(Tag::BatchItem, item));
        }
        Ttlv::structure(whole, children)
    }

    /// Sends the requests through a guard to a server that gives the answers:
    /// how each ended, and the operations the server was sent.
    fn guarded(
        requests: Vec<Vec<(Operation, Vec<Ttlv>)>>,
        answers: Vec<Vec<(Operation, Vec<Ttlv>)>>,
        settings: bool,
    ) -> (Vec<Result<(), String>>, Vec<Operation>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let answers = answers.into_iter().map(|items| message(false, items));
        let mut made = Made::default();
        let mut guard = Guard {
            server: Box::new(Scripted {
                answers: answers.collect(),
                sent: sent.clone(),
            }),
            again: None,
            made: &mut made,
            settings,
            stopped: None,
            lost: None,
        };
        let ended = requests.into_iter().map(|items| {
            let bytes = ttlv::encode(&message(true, items)).expect("a request");
            let done = transport::Transport::exchange(&mut guard, &bytes);
            done.map(|_| ()).map_err(|error| error.to_string())
        });
        let ended = ended.collect();
        let sent = sent.lock().expect("one thread").clone();
        (ended, sent)
    }

    #[test]
    fn only_what_the_cases_made_is_changed() {
        use Operation::{Create, Destroy, Get, Locate, ReKey, Register};
        // Its own object, and then one that nobody said was its own.
        let (ended, sent) = guarded(
            vec![
                vec![(Create, vec![])],
                vec![(Destroy, vec![id("mine")])],
                vec![(Destroy, vec![id("theirs")])],
                vec![(Get, vec![id("theirs")])],
            ],
            vec![
                vec![(Create, vec![id("mine")])],
                vec![(Destroy, vec![id("mine")])],
            ],
            false,
        );
        assert!(ended[0].is_ok() && ended[1].is_ok(), "{ended:?}");
        assert!(ended[2].is_err() && ended[3].is_err(), "{ended:?}");
        assert_eq!(sent, [Create, Destroy]);

        // What a Locate of the same batch finds: asked alone first.
        for operation in [Destroy, Get, ReKey] {
            for placeholder in [None, Some(Value::Enumeration(1)), Some(Value::Integer(-1))] {
                let named = placeholder.map(|value| Ttlv::new(Tag::UniqueIdentifier, value));
                let batch = vec![(Locate, vec![]), (operation, named.into_iter().collect())];
                let found = vec![(Locate, vec![id("mine"), id("theirs")])];
                let (ended, sent) = guarded(vec![batch], vec![found], false);
                assert!(ended[0].is_err(), "{operation:?}");
                assert_eq!(sent, [Locate], "{operation:?}");
            }
        }
        let batch = vec![(Locate, vec![]), (Destroy, vec![])];
        let (ended, sent) = guarded(
            vec![vec![(Create, vec![])], batch],
            vec![
                vec![(Create, vec![id("mine")])],
                vec![(Locate, vec![id("mine")])],
                vec![(Locate, vec![id("mine")]), (Destroy, vec![id("mine")])],
            ],
            false,
        );
        assert!(ended[1].is_ok(), "{ended:?}");
        assert_eq!(sent, [Create, Locate, Locate, Destroy]);

        // A key that wraps, which is inside another structure.
        let wrapping = Ttlv::structure(Tag::EncryptionKeyInformation, vec![id("theirs")]);
        let (ended, sent) = guarded(vec![vec![(Register, vec![wrapping])]], vec![], false);
        assert!(ended[0].is_err() && sent.is_empty());
    }

    #[test]
    fn what_is_of_the_whole_server_is_not_sent() {
        use Operation::{Import, Interop, Pkcs11, ReProvision, SetConstraints, SetDefaults};
        let reset = enumerated(Tag::InteropFunction, InteropFunction::Reset.value());
        for (operation, inside) in [
            (SetDefaults, vec![]),
            (SetConstraints, vec![]),
            (ReProvision, vec![]),
            (Pkcs11, vec![]),
            (Interop, vec![reset]),
            (
                Import,
                vec![
                    id("theirs"),
                    Ttlv::new(Tag::ReplaceExisting, Value::Boolean(true)),
                ],
            ),
        ] {
            let (ended, sent) = guarded(vec![vec![(operation, inside)]], vec![], false);
            assert!(ended[0].is_err() && sent.is_empty(), "{operation:?}");
        }
        let answer = vec![vec![(SetDefaults, vec![])]];
        let (ended, _) = guarded(vec![vec![(SetDefaults, vec![])]], answer, true);
        assert!(ended[0].is_ok());
    }

    #[test]
    fn every_case_is_of_one_row() {
        let rows = [Area::OasisProfiles, Area::OasisCases].map(|area| table(area).rows);
        let rows: Vec<&str> = rows.concat().iter().map(|row| prefix_of_row(row)).collect();
        let files = case_files(Path::new(CASES)).expect("the cases");
        assert_eq!(files.len(), 609);
        let used: BTreeSet<String> = files.iter().map(|file| prefix_of(&name_of(file))).collect();
        assert_eq!(used, rows.iter().map(|row| row.to_string()).collect());
        assert!(is_a_start("BL") && is_a_start("SKLC") && is_a_start("TC-REKEY-1"));
        assert!(!is_a_start("Baseline") && !is_a_start(""));
    }

    #[test]
    fn what_is_long_is_cut() {
        let bytes = "AB".repeat(256);
        assert_eq!(
            shortened(&format!("step 1: got ByteString({bytes}), abc")),
            "step 1: got ByteString(ABABABABABABABABABABABABABABABAB... of 256 bytes), abc"
        );
    }

    #[test]
    fn a_case_goes_after_what_prepares_it() {
        let mut names = vec![
            "TC-OTP-2-30-CLEANUP",
            "TC-OTP-10-30",
            "TC-OTP-3-30",
            "TC-OTP-2-30",
            "TC-OTP-1-30-CLEANUP",
            "TC-OTP-1-30",
            "TC-OTP-2-30-SETUP",
            "TC-OTP-1-30-SETUP",
        ];
        names.sort_by_key(|name| order(name));
        assert_eq!(
            names,
            [
                "TC-OTP-1-30-SETUP",
                "TC-OTP-1-30",
                "TC-OTP-1-30-CLEANUP",
                "TC-OTP-2-30-SETUP",
                "TC-OTP-2-30",
                "TC-OTP-3-30",
                "TC-OTP-2-30-CLEANUP",
                "TC-OTP-10-30",
            ]
        );
        assert_eq!(without_version("TC-OTP-1-30-SETUP"), "TC-OTP-1-SETUP");
        assert_eq!(without_version("BL-M-21-30"), "BL-M-21");
    }
}
