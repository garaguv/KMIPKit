//! What the KMSs of the programs can do of a policy, asked by the central
//! server (decision 0038): on the connection of each program that listens,
//! and, for the command `check`, through the server's state folder.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::{Payload, QueryRequest};
use kmipkit::spec::{Operation, QueryFunction};
use kmipkit::ttlv;
use kmipkit::{Secret, Version};
use serde_json::{Value as Json, json};

use super::{CentralServer, Order, Reversed, State, cut, lock, received};
use crate::LOG_TARGET;
use crate::admin::write_whole;
use crate::check::{self, Capability, CheckOutcome, KmsCheck};
use crate::folder::{read_file, read_no_link};
use crate::names::glob;
use crate::policy::{Policy, PolicyError};
use crate::store::hex;

/// The folder of the questions and answers of the command, in the state
/// folder.
pub(super) const FOLDER: &str = "checks";

const QUESTION: &str = ".question.json";
const ANSWER: &str = ".answer.json";

/// The longest a check waits for its answers.
const LONGEST_WAIT: Duration = Duration::from_secs(3600);

/// How old a file of [`FOLDER`] is when nobody waits for it any more.
const LEFTOVER: Duration = Duration::from_secs(2 * 3600);

/// How many questions of [`FOLDER`] are asked at once: each has a thread that
/// waits. The others stay where they are until one ends.
const AT_ONCE: usize = 8;

/// The largest the answers of all the programs to one check may be, as JSON:
/// those past it say so in their place.
const MAX_ANSWERS: usize = 16 * 1024 * 1024;

/// How soon a program is asked again: twice as long each time, up to the
/// second.
const ASK_AGAIN: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(1));

/// What one program answered to [`CentralServer::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckAnswer {
    /// The Common Name of the program's certificate.
    pub cn: String,
    /// The number of its connection ([`ClientReport::number`](crate::ClientReport::number)):
    /// two programs may have one name. `None` if it is not connected.
    pub connection: Option<u64>,
    /// What it answered.
    pub outcome: CheckOutcome,
}

impl CheckAnswer {
    /// Whether the program did not answer, or one of its KMSs could not be
    /// asked or cannot make the key of a recipe. A recipe not known, or a
    /// program without connections to check, is not trouble: read them in
    /// the answer.
    pub fn has_trouble(&self) -> bool {
        match &self.outcome {
            CheckOutcome::Checked(checks) => checks.iter().any(|check| {
                check.result.as_ref().map_or(true, |report| {
                    report
                        .recipes
                        .iter()
                        .any(|recipe| recipe.can == Capability::No)
                })
            }),
            CheckOutcome::NoConnections => false,
            _ => true,
        }
    }

    /// As JSON: what the C library gives its callers, with
    /// [`has_trouble`](CheckAnswer::has_trouble) as `trouble`, and what the
    /// central server answers the command `check`. Its format is in
    /// `kmipkit_agility.h`: a key may be added, not changed.
    pub fn to_json(&self) -> String {
        self.to_value().to_string()
    }

    fn to_value(&self) -> Json {
        json!({
            "cn": self.cn,
            "connection": self.connection,
            "outcome": self.outcome.to_json(),
            "trouble": self.has_trouble(),
        })
    }

    fn from_json(value: &Json) -> Option<CheckAnswer> {
        Some(CheckAnswer {
            cn: value["cn"].as_str()?.to_string(),
            connection: value["connection"].as_u64(),
            outcome: CheckOutcome::from_json(&value["outcome"])?,
        })
    }
}

/// Text of a program or of a KMS, without what would break a line or the
/// terminal.
pub fn shown(text: &str) -> String {
    text.chars()
        .flat_map(|c| match c {
            '"' | '\'' | '\\' => vec![c],
            c => c.escape_debug().collect(),
        })
        .collect()
}

/// As `kmipkit-agility-server check` shows it: a line for the program, one
/// for each of its KMSs, and one for each recipe.
impl std::fmt::Display for CheckAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", shown(&self.cn))?;
        if let Some(number) = self.connection {
            write!(f, "  connection {number}")?;
        }
        match &self.outcome {
            CheckOutcome::Checked(checks) => {
                writeln!(f)?;
                checks.iter().try_for_each(|check| show_kms(f, check))
            }
            CheckOutcome::NoConnections => writeln!(f, "  registers no KMS to check"),
            CheckOutcome::Invalid(why) => {
                writeln!(f, "  cannot read the policy: {}", shown(why))
            }
            CheckOutcome::Unsupported => writeln!(f, "  does not know how to check"),
            CheckOutcome::NotConnected => writeln!(f, "  not connected"),
            CheckOutcome::NoAnswer => writeln!(f, "  no answer"),
            CheckOutcome::Failed(why) => writeln!(f, "  could not answer: {}", shown(why)),
        }
    }
}

fn show_kms(f: &mut std::fmt::Formatter<'_>, check: &KmsCheck) -> std::fmt::Result {
    write!(f, "  {}: ", shown(&check.name))?;
    let report = match &check.result {
        Ok(report) => report,
        Err(why) => return writeln!(f, "not checked: {}", shown(why)),
    };
    let said: Vec<String> = [
        report.server_name.as_ref().or(report.product_name.as_ref()),
        report.server_version.as_ref(),
    ]
    .into_iter()
    .flatten()
    .map(|text| shown(text))
    .collect();
    let server = match (&said[..], &report.vendor_identification) {
        ([], Some(vendor)) => shown(vendor),
        ([], None) => "a server that does not say what it is".into(),
        _ => said.join(" "),
    };
    write!(f, "{server}, KMIP {}", report.version)?;
    match &report.measured {
        Some(on) => writeln!(
            f,
            ", compared with {} {}",
            shown(&on.product),
            shown(&on.version)
        )?,
        None => writeln!(f, ", compared with no verified product")?,
    }
    let width = |recipe: &str| shown(recipe).chars().count();
    let widest = report.recipes.iter().map(|recipe| width(&recipe.recipe));
    // A program says the names: one long one does not widen every line.
    let widest = widest.max().unwrap_or(0).min(40);
    for recipe in &report.recipes {
        let name = shown(&recipe.recipe);
        writeln!(
            f,
            "    {name:widest$}  {:7}  {}",
            recipe.can,
            shown(&recipe.why)
        )?;
    }
    Ok(())
}

/// A question for the program of one connection.
#[derive(Clone)]
pub(super) struct Question {
    /// Its number, which no one can guess, and the policy.
    body: Arc<Json>,
    until: Instant,
    answers: Sender<(u64, CheckOutcome)>,
}

/// A question being asked on a connection, again until it is answered.
pub(super) struct Asked {
    question: Question,
    next: Instant,
    pause: Duration,
}

impl Asked {
    pub(super) fn new(question: Question) -> Asked {
        Asked {
            question,
            next: Instant::now(),
            pause: ASK_AGAIN.0,
        }
    }

    /// Whether somebody still waits for the answer.
    pub(super) fn in_time(&self) -> bool {
        Instant::now() < self.question.until
    }

    /// How long until it is asked again.
    pub(super) fn wait(&self) -> Duration {
        self.next.saturating_duration_since(Instant::now())
    }

    /// Asks once: whether it was answered. An error ends the connection.
    /// A program that `clients.yaml` names no longer is not asked: it is
    /// given no policy, and this is one.
    pub(super) fn ask(
        &mut self,
        state: &State,
        number: u64,
        named: bool,
        connection: &mut Reversed,
        version: Version,
    ) -> Result<bool, String> {
        let outcome = match named {
            true => exchange(state, connection, version, &self.question.body)?,
            false => Some(CheckOutcome::Failed(
                "not asked: no line of clients.yaml names it any more".into(),
            )),
        };
        let Some(outcome) = outcome else {
            self.next = Instant::now() + self.pause;
            self.pause = (self.pause * 2).min(ASK_AGAIN.1);
            return Ok(false);
        };
        match &outcome {
            // The program's words, quoted and cut: they may hold anything.
            CheckOutcome::Failed(why) | CheckOutcome::Invalid(why) => {
                let why = cut(why);
                log::warn!(target: LOG_TARGET, "connection {number}: check {}: {why:?}", outcome.word());
            }
            _ => log::info!(target: LOG_TARGET, "connection {number}: check: {}", outcome.word()),
        }
        let _ = self.question.answers.send((number, outcome));
        Ok(true)
    }
}

/// Sends a *Query* with `question` in a *Message Extension*, and reads the
/// answer: `None` if it is not ready. Nothing of it is trusted.
fn exchange(
    state: &State,
    connection: &mut Reversed,
    version: Version,
    question: &Json,
) -> Result<Option<CheckOutcome>, String> {
    let query = QueryRequest {
        query_functions: vec![QueryFunction::QueryOperations.into()],
        ..Default::default()
    };
    let payload = query.encode(version).map_err(|error| error.to_string())?;
    let mut item = RequestBatchItem::new(Operation::Query, payload);
    item.message_extensions.push(check::extension(question));
    let request = RequestMessage::new(version, vec![item])
        .encode()
        .map_err(|error| error.to_string())?;
    let request = ttlv::encode(&request).map_err(|error| error.to_string())?;
    let limits = received(connection.listener, usize::MAX);
    let reply = connection
        .ask(&request, limits)
        .map(Secret::new)
        .map_err(|error| error.to_string())?;
    let _share = state.reading_now.start(reply.len());
    let tree = ttlv::decode_with(&reply, &limits).map_err(|error| error.to_string())?;
    let response = ResponseMessage::decode(&tree).map_err(|error| error.to_string())?;
    let [item] = &response.batch_items[..] else {
        return Err("not the answer to one request".into());
    };
    if !item.is_success() {
        let why = item.result_message.as_deref().unwrap_or_default();
        return Ok(Some(CheckOutcome::Failed(cut(why))));
    }
    let Some(extension) = item
        .message_extensions
        .iter()
        .find(|extension| extension.vendor_identification == check::VENDOR)
    else {
        return Ok(Some(CheckOutcome::Unsupported));
    };
    let read = check::carried(extension, check::MAX_ANSWER).and_then(|answer| {
        if answer["state"] == check::PENDING {
            return Ok(None);
        }
        CheckOutcome::from_json(&answer)
            .map(Some)
            .ok_or_else(|| "not an answer to a check".into())
    });
    Ok(read.unwrap_or_else(|why| {
        let why = format!("its answer cannot be read: {why}");
        Some(CheckOutcome::Failed(why))
    }))
}

/// A number no one can guess.
fn number() -> std::io::Result<String> {
    let mut random = [0u8; 16];
    openssl::rand::rand_bytes(&mut random)?;
    Ok(hex(&random))
}

impl CentralServer {
    /// Asks the programs whose Common Name matches `cn` (where `*` stands
    /// for any text, as in `clients.yaml`) whether their KMSs can make the
    /// keys of the recipes of `policy`, the text of a policy that need not
    /// be published nor signed. Each program that listens checks the
    /// connections it registered ([`Store::check_with`](crate::Store::check_with))
    /// and answers; `wait`, at most an hour, is how long the answers are
    /// waited for. The answers are in the order of the names: one for each connection that listens,
    /// and one, [`NotConnected`](CheckOutcome::NotConnected), for each name the server knows
    /// (a connection it had, or a line of `clients.yaml` without `*`) with none.
    ///
    /// It is only information: no program applies the policy, and one that
    /// is sent later is applied whatever was answered. New versions of
    /// policies are sent meanwhile.
    ///
    /// Fails if the policy is invalid, before anything is asked.
    pub fn check(
        &self,
        policy: &str,
        cn: &str,
        wait: Duration,
    ) -> Result<Vec<CheckAnswer>, PolicyError> {
        self.state.check_programs(policy, cn, wait)
    }
}

impl State {
    fn check_programs(
        &self,
        policy: &str,
        cn: &str,
        wait: Duration,
    ) -> Result<Vec<CheckAnswer>, PolicyError> {
        Policy::from_yaml(policy)?;
        let body = json!({ "check": number().map_err(PolicyError::Io)?, "policy": policy });
        let (sender, answers) = mpsc::channel();
        let question = Question {
            body: Arc::new(body),
            until: Instant::now() + wait.min(LONGEST_WAIT),
            answers: sender,
        };
        let until = question.until;
        let mut known: BTreeSet<String> = lock(&self.clients)
            .common_names()
            .map(ToString::to_string)
            .collect();
        let mut asked: Vec<CheckAnswer> = Vec::new();
        for entry in lock(&self.entries).iter() {
            let Some(name) = &entry.cn else { continue };
            // One without a line is refused: it is no program of this server.
            if entry.report.policies.is_some() {
                known.insert(name.clone());
            }
            if let Some(orders) = &entry.orders
                && glob(cn, name)
                && orders.send(Order::Check(question.clone())).is_ok()
            {
                asked.push(CheckAnswer {
                    cn: name.clone(),
                    connection: Some(entry.report.number),
                    outcome: CheckOutcome::NoAnswer,
                });
            }
        }
        // The connections hold the only senders left: once each answered or
        // ended, there is nothing to wait for.
        drop(question);
        let mut room = MAX_ANSWERS;
        while let Ok((number, outcome)) =
            answers.recv_timeout(until.saturating_duration_since(Instant::now()))
        {
            if let Some(answer) = asked
                .iter_mut()
                .find(|answer| answer.connection == Some(number))
            {
                let left = room.checked_sub(outcome.to_json().to_string().len());
                answer.outcome = match left {
                    Some(_) => outcome,
                    None => CheckOutcome::Failed(format!(
                        "the answers to this check are over {MAX_ANSWERS} bytes"
                    )),
                };
                room = left.unwrap_or(room);
            }
        }
        known.retain(|name| glob(cn, name) && !asked.iter().any(|answer| answer.cn == *name));
        asked.extend(known.into_iter().map(|cn| CheckAnswer {
            cn,
            connection: None,
            outcome: CheckOutcome::NotConnected,
        }));
        asked.sort_by(|a, b| (&a.cn, a.connection).cmp(&(&b.cn, b.connection)));
        Ok(asked)
    }
}

// --- The command, through the state folder ----------------------------------------

/// Asks the central server that runs with the state folder `state` to
/// [`check`](CentralServer::check) `policy` with the programs `cn`, as
/// `kmipkit-agility-server check` does: the server takes no orders over the
/// network, so the question is left in its folder, and the answers are read
/// from it. Whoever runs it must be able to write there. Fails, with why,
/// if the policy is invalid for the server, if no server takes the question
/// within `wait`, or if it leaves no answer.
pub fn check_with_server(
    state: impl AsRef<Path>,
    policy: &str,
    cn: &str,
    wait: Duration,
) -> Result<Vec<CheckAnswer>, String> {
    let state = state.as_ref();
    let said = |error: std::io::Error| format!("{}: {error}", state.display());
    let wait = wait.min(LONGEST_WAIT);
    let question = json!({ "policy": policy, "cn": cn, "wait": wait.as_secs_f64() }).to_string();
    if question.len() > check::MAX_QUESTION {
        return Err(format!(
            "the question is over {} bytes",
            check::MAX_QUESTION
        ));
    }
    let path = state.join(FOLDER).join(number().map_err(said)? + QUESTION);
    write_whole(&path, question.as_bytes()).map_err(|error| {
        format!(
            "{error}: no central server keeps its state in {}, or it cannot be written in",
            state.display()
        )
    })?;
    let answer = answer_of(&path);
    let read = wait_for(&path, &answer, wait);
    // Whatever came of it, nothing is left behind.
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&answer);
    let read = read?;
    if let Some(why) = read["invalid"].as_str() {
        return Err(why.to_string());
    }
    read["answers"]
        .as_array()
        .and_then(|answers| answers.iter().map(CheckAnswer::from_json).collect())
        .ok_or_else(|| "the server's answer cannot be read".into())
}

/// The answer in `answer`, once the server took `question` and wrote it.
fn wait_for(question: &Path, answer: &Path, wait: Duration) -> Result<Json, String> {
    let started = Instant::now();
    // The server looks for questions ten times a second, and writes the
    // answer after its own wait.
    let (taken_by, answered_by) = (
        wait.max(Duration::from_secs(2)),
        wait + Duration::from_secs(10),
    );
    loop {
        // Twice: the names of the programs go with their answers.
        match read_file(answer, 2 * MAX_ANSWERS) {
            Ok(text) => return serde_json::from_slice(&text).map_err(|error| error.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", answer.display())),
        }
        let elapsed = started.elapsed();
        if elapsed > taken_by && question.exists() {
            return Err(format!(
                "no central server took the question: is one running with that state folder, and with fewer than {AT_ONCE} checks under way?"
            ));
        }
        if elapsed > answered_by {
            return Err(
                "the central server took the question and left no answer: see its log".into(),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Where the answer to the question in `path` goes.
fn answer_of(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!("{}{ANSWER}", name.trim_end_matches(QUESTION)))
}

/// Takes the questions left in the state folder, each answered on a thread
/// of its own, and removes what nobody waits for any more. `seen` are the
/// questions taken that are still there: they could not be removed, and are
/// not taken again.
pub(super) fn take(state: &Arc<State>, seen: &mut HashSet<PathBuf>) {
    let folder = state.state.join(FOLDER);
    // Whoever can write beside it may have put a link in its place, and what
    // is removed would be another's.
    if !std::fs::symlink_metadata(&folder).is_ok_and(|metadata| metadata.is_dir()) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    let mut there = HashSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if is_of_a_check(&entry) && is_leftover(&entry) {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        if !path.to_string_lossy().ends_with(QUESTION) {
            continue;
        }
        there.insert(path.clone());
        if seen.contains(&path) || state.checking.load(Ordering::SeqCst) >= AT_ONCE {
            continue;
        }
        seen.insert(path.clone());
        let question = read_question(&path);
        if let Err(error) = std::fs::remove_file(&path) {
            log::warn!(target: LOG_TARGET, "{}: it cannot be removed: {error}", shown(&path.to_string_lossy()));
        }
        let (policy, cn, wait) = match question {
            Ok(question) => question,
            Err(why) => {
                log::warn!(target: LOG_TARGET, "{}: not a question for a check: {why}; left out", shown(&path.to_string_lossy()));
                continue;
            }
        };
        let checking = Checking::new(state);
        let spawned = std::thread::Builder::new()
            .name("kmipkit-agility-central-check".into())
            .spawn(move || {
                let answers = match checking.0.check_programs(&policy, &cn, wait) {
                    Ok(answers) => {
                        json!({ "answers": answers.iter().map(CheckAnswer::to_value).collect::<Vec<_>>() })
                    }
                    Err(error) => json!({ "invalid": error.to_string() }),
                };
                let answer = answer_of(&path);
                if let Err(error) = write_whole(&answer, answers.to_string().as_bytes()) {
                    log::error!(target: LOG_TARGET, "{}: {error}", shown(&answer.to_string_lossy()));
                }
            });
        if let Err(error) = spawned {
            log::error!(target: LOG_TARGET, "no thread for a check: {error}");
        }
    }
    seen.retain(|path| there.contains(path));
}

/// One of the [`AT_ONCE`], until it is dropped.
struct Checking(Arc<State>);

impl Checking {
    fn new(state: &Arc<State>) -> Checking {
        state.checking.fetch_add(1, Ordering::SeqCst);
        Checking(Arc::clone(state))
    }
}

impl Drop for Checking {
    fn drop(&mut self) {
        self.0.checking.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether it is a file with a name that a check gives: a question, an answer,
/// or either half written ([`write_whole`]).
fn is_of_a_check(entry: &std::fs::DirEntry) -> bool {
    let name = entry.file_name();
    let name = name.to_string_lossy();
    let whole = match name.strip_suffix(".new") {
        Some(half) => half.rsplit_once('.').map_or("", |(whole, _)| whole),
        None => &name,
    };
    (whole.ends_with(QUESTION) || whole.ends_with(ANSWER))
        && entry.file_type().is_ok_and(|kind| kind.is_file())
}

fn is_leftover(entry: &std::fs::DirEntry) -> bool {
    entry
        .metadata()
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|changed| changed.elapsed().is_ok_and(|age| age > LEFTOVER))
}

/// The policy, the Common Names and the wait of the question in `path`.
fn read_question(path: &Path) -> Result<(String, String, Duration), String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    // Nor a link to one, nor then if it is put there now.
    if !metadata.is_file() {
        return Err("not a file".into());
    }
    let bytes = read_no_link(path, check::MAX_QUESTION).map_err(|error| error.to_string())?;
    let question: Json = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    let text = |key: &str| question[key].as_str().map(ToString::to_string);
    text("policy")
        .zip(text("cn"))
        .zip(
            question["wait"]
                .as_f64()
                .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok()),
        )
        .map(|((policy, cn), wait)| (policy, cn, wait))
        .ok_or_else(|| "it has no policy, cn and wait".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kms_that_could_not_be_asked_is_trouble_and_no_kms_is_not() {
        let answer = |outcome| CheckAnswer {
            cn: "pay-01".into(),
            connection: Some(1),
            outcome,
        };
        let unreachable = KmsCheck {
            name: "main".into(),
            result: Err("connection refused".into()),
        };
        assert!(answer(CheckOutcome::Checked(vec![unreachable])).has_trouble());
        assert!(!answer(CheckOutcome::NoConnections).has_trouble());
    }

    /// The format `kmipkit_agility.h` promises, and the bindings read.
    #[test]
    fn the_json_of_an_answer() {
        let report = check::KmsReport {
            vendor_identification: Some("cosmian".into()),
            server_name: None,
            product_name: None,
            server_version: Some("5.30.0".into()),
            version: Version::V2_1,
            measured: Some(check::MeasuredOn {
                product: "Cosmian KMS".into(),
                version: "5.30.0".into(),
            }),
            recipes: vec![check::RecipeCheck {
                recipe: "dek".into(),
                can: Capability::No,
                why: "because".into(),
            }],
        };
        let mut expected = json!({
            "vendor": "cosmian", "server": null, "product": null, "server_version": "5.30.0",
            "kmip": "2.1", "measured": {"product": "Cosmian KMS", "version": "5.30.0"},
            "recipes": [{"recipe": "dek", "can": "no", "why": "because"}],
        });
        let read = |text: String| serde_json::from_str::<Json>(&text).unwrap();
        assert_eq!(read(report.to_json()), expected);

        let checked = |name: &str, result| KmsCheck {
            name: name.into(),
            result,
        };
        let answer = CheckAnswer {
            cn: "pay-01".into(),
            connection: Some(2),
            outcome: CheckOutcome::Checked(vec![
                checked("main", Ok(report)),
                checked("backup", Err("refused".into())),
            ]),
        };
        expected["name"] = "main".into();
        let value = read(answer.to_json());
        let connections = json!([expected, {"name": "backup", "error": "refused"}]);
        assert_eq!(
            value,
            json!({
                "cn": "pay-01", "connection": 2, "trouble": true,
                "outcome": {"state": "checked", "connections": connections},
            })
        );
        assert_eq!(CheckAnswer::from_json(&value), Some(answer));
    }
}
