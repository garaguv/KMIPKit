//! Measures what a KMIP server needs beyond the standard, setting by
//! setting, and writes it as a KMIPKit profile (in the format of
//! `docs/profiles/format.md`) with a report of everything it tried,
//! leaving the server as it found it.
//!
//! ```no_run
//! use kmipkit::transport::tls::TlsConfig;
//! use kmipkit_probe::{Exit, Options};
//!
//! let mut options = Options::new("kms.example.com");
//! options.tls = TlsConfig::new()
//!     .ca_file("ca.pem")
//!     .identity_files("client.pem", "client.key");
//! let probe = kmipkit_probe::run(&options);
//! if let Some(profile) = &probe.profile {
//!     std::fs::write("profile.yaml", profile)?;
//! }
//! std::fs::write("report.md", &probe.report)?;
//! assert!(matches!(probe.exit, Exit::Done | Exit::NeedsPerson | Exit::Failed));
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! The command, `kmipkit-probe`, does the same from its options
//! (`kmipkit-probe --help`); `docs/probe.md` is its guide.
//!
//! **How a setting is measured.** By requests that create and change
//! nothing (*Query*, *Discover Versions*, *Locate* of a name no object has,
//! *Get* and *Get Attributes* of an object that does not exist), each sent
//! in TTLV and in JSON or XML in each form: a form is read when the server
//! answers it as it answers TTLV. The settings of reading are measured on
//! every answer. Two settings cannot be measured without an object:
//! `unreadable_attributes` (the attributes of an object of the probe's own)
//! and `extension_names` (a certificate, with `--vendor`).
//!
//! **Nothing is left.** Only where a setting needs an object does the
//! probe make one, named `kmipkit-probe-<run>-<n>`: its name is written in
//! a ledger before the request, and its identifier when the server gives
//! it. It never acts on an object it did not make: one found by its name,
//! because the answer to the request that made it was lost, counts only
//! when the server says that object has that name. Whatever happens (an
//! error, a panic, Ctrl-C or SIGTERM in the command), its cleanup destroys
//! every object of the ledger, newest first (revoking one the server will
//! not destroy while active), and then checks that none can still be used;
//! what it cannot know is in [`Probe::lost`]. [`Options::read_only`]
//! sends nothing that creates or changes anything. What KMIP cannot erase
//! (a record of a destroyed object, the server's own logs) is said in the
//! report.

#![forbid(unsafe_code)]

mod cases;
pub mod command;
mod files;
mod knobs;
mod ledger;
mod method;
mod objects;
mod observe;
pub mod options;
mod output;
mod session;
mod vendor;
mod wire;

use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use kmipkit::Version;
use kmipkit::client::TextReading;
use kmipkit::profiles::Setting;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::QueryRequest;
use kmipkit::spec::QueryFunction;
use kmipkit::transport::tls::TlsConfig;

use crate::knobs::{Choice, Knob};
use crate::ledger::{Held, Ledger, RUN_ID_RULE, is_run_id, server_text, without_digest};
use crate::method::{Asked, Cell, Measure};
use crate::objects::{Cleaned, Place, ToClean};
use crate::output::for_terminal;
use crate::session::{Answer, Session};

pub use crate::ledger::{LedgerFile, MAX_OBJECTS, is_probe_name, ledger_file};
pub use crate::method::Outcome;
pub use crate::objects::{Checked, Lost, Made, Remains};
pub use crate::observe::{Observation, Verdict};
pub use crate::session::Progress;
pub use crate::wire::{Channel, Transcript};

/// What a run is told: where the server is, how to reach it, and what to
/// measure. [`Options::new`] has the defaults; `options::parse` makes it
/// from the command line.
#[derive(Clone)]
#[non_exhaustive]
pub struct Options {
    /// The server.
    pub host: String,
    /// The channels to measure: all four by default. One the server does
    /// not answer on is said in the report, and is not an error.
    pub channels: Vec<Channel>,
    /// The KMIP versions to measure; empty for every one the server
    /// answers in.
    pub versions: Vec<Version>,
    /// The port of KMIP over TLS: 5696.
    pub tls_port: u16,
    /// The port of KMIP over HTTPS: 5696, as over TLS.
    pub https_port: u16,
    /// The path of KMIP over HTTPS: `/kmip`.
    pub https_path: String,
    /// TLS: the CA, the client's identity, the timeouts.
    pub tls: TlsConfig,
    /// The credentials of every request, in this order, if the server wants
    /// them.
    pub credentials: Vec<Credential>,
    /// Open a connection for each request, for a server that closes it after
    /// its answer: with one kept, the next request would be measured as failed.
    pub per_request: bool,
    /// The vendor tables of the product, by the name of their directory in
    /// `vendors/` (`cosmian`): its items are declared on every connection,
    /// `extension_names` is measured with them when the probe knows how,
    /// and the profile says `vendor:`.
    pub vendor: Option<String>,
    /// Send nothing that creates or changes anything: the settings that
    /// need an object are not probed.
    pub read_only: bool,
    /// The product's name in the profile, instead of what *Query* says. A
    /// server that does not say it is not measured without this.
    pub product: Option<String>,
    /// The product's version in the profile, instead of what *Query* says.
    /// Required in the same way.
    pub product_version: Option<String>,
    /// Who makes the product, instead of the *Vendor Identification* of the
    /// answer to *Query*. Required in the same way.
    pub product_vendor: Option<String>,
    /// The run's identifier, in the names of its objects: a new one by
    /// default. Letters and digits, at most 32.
    pub run_id: Option<String>,
    /// The date of the notes, `YYYY-MM-DD`: today by default (UTC).
    pub date: Option<String>,
    /// Where the ledger is written as the run goes: what `--cleanup` reads
    /// after a run that was killed. The file must not be there, and while it
    /// cannot be written no object is made. Without one, only the process
    /// knows its objects. Not written with [`read_only`](Options::read_only),
    /// nor when a transcript is played back ([`replay`](Options::replay)).
    pub ledger: Option<PathBuf>,
    /// Keep a transcript of every exchange ([`Probe::transcript`]).
    pub record: bool,
    /// Play this transcript back instead of talking to a server.
    pub replay: Option<Transcript>,
    /// When it becomes true, no request is sent but those of the cleanup.
    pub stop: Option<Arc<AtomicBool>>,
    /// Told of each request of the measuring before it is sent.
    pub progress: Option<Progress>,
    /// The command line as the report shows it: without secrets or paths.
    pub command: String,
}

/// Where the server is and what is measured, without the query of the path, which
/// may be a credential.
impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = match self.https_path.split_once('?') {
            Some((path, _)) => format!("{path}?..."),
            None => self.https_path.clone(),
        };
        f.debug_struct("Options")
            .field("host", &self.host)
            .field("channels", &self.channels)
            .field("versions", &self.versions)
            .field("tls_port", &self.tls_port)
            .field("https_port", &self.https_port)
            .field("https_path", &path)
            .field("tls", &self.tls)
            .field("credentials", &self.credentials)
            .field("per_request", &self.per_request)
            .field("vendor", &self.vendor)
            .field("read_only", &self.read_only)
            .field("product", &self.product)
            .field("product_version", &self.product_version)
            .field("product_vendor", &self.product_vendor)
            .field("run_id", &self.run_id)
            .field("date", &self.date)
            .field("ledger", &self.ledger)
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

impl Options {
    /// The defaults, for the server `host`.
    pub fn new(host: impl Into<String>) -> Options {
        Options {
            host: host.into(),
            channels: Channel::ALL.to_vec(),
            versions: Vec::new(),
            tls_port: 5696,
            https_port: 5696,
            https_path: "/kmip".into(),
            tls: TlsConfig::new().timeout(Some(Duration::from_secs(30))),
            credentials: Vec::new(),
            per_request: false,
            vendor: None,
            read_only: false,
            product: None,
            product_version: None,
            product_vendor: None,
            run_id: None,
            date: None,
            ledger: None,
            record: false,
            replay: None,
            stop: None,
            progress: None,
            command: String::new(),
        }
    }

    /// What the options say that cannot be: an identifier of a run or a
    /// date not written as one, a vendor KMIPKit has no tables for. [`run`]
    /// asks nothing of the server then.
    pub fn validate(&self) -> Result<(), String> {
        self.check().map(drop)
    }

    /// The versions to ask for: every one, unless told.
    fn asked_versions(&self) -> Vec<Version> {
        if self.versions.is_empty() {
            Version::ALL.to_vec()
        } else {
            self.versions.clone()
        }
    }

    /// The same, and the tables of the vendor, if one is named.
    fn check(&self) -> Result<Option<&'static kmipkit::vendors::Vendor>, String> {
        if let Some(run) = &self.run_id
            && !is_run_id(run)
        {
            return Err(format!("run {run}: {RUN_ID_RULE}"));
        }
        if let Some(date) = &self.date
            && !is_date(date)
        {
            return Err(format!("date {date}: YYYY-MM-DD"));
        }
        self.vendor.as_deref().map(vendor_table).transpose()
    }
}

/// How a run ended: the process's exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exit {
    /// 0: every setting was decided, and nothing of the probe's own is left
    /// that can be used.
    Done = 0,
    /// 1: the run could not be done (no channel answered, the options are
    /// wrong, nothing says the product's name, version or vendor, it was
    /// interrupted), or it left an object that can still be
    /// used.
    Failed = 1,
    /// 2: something needs a person: no value of a setting works, two
    /// channels or versions need different values, or the profile could
    /// not be written.
    NeedsPerson = 2,
}

impl Exit {
    /// The exit code of the process.
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// What was found for one setting.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Finding {
    /// The setting, by its name in a profile (`mask_names`).
    pub setting: &'static str,
    /// What was found.
    pub outcome: Outcome,
    /// The numbers of the requests that show it, as the report lists them.
    pub evidence: Vec<usize>,
    /// What was found on each channel and version, for the report.
    pub details: Vec<String>,
}

/// What the server said of itself in its answer to *Query*.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Identity {
    /// *Vendor Identification*.
    pub vendor_identification: Option<String>,
    /// *Server Name*.
    pub server_name: Option<String>,
    /// *Product Name*.
    pub product_name: Option<String>,
    /// *Server Version*.
    pub server_version: Option<String>,
}

impl Identity {
    /// What the server calls itself: its *Server Name*, or else its *Product
    /// Name*. Its *Vendor Identification* is who makes it, not what it is.
    pub fn name(&self) -> Option<&str> {
        self.server_name.as_deref().or(self.product_name.as_deref())
    }

    /// Takes from `other` what this does not say; nothing if they say
    /// something different: what answers there is another product.
    fn complete(&mut self, other: Identity) {
        let agree = |mine: &Option<String>, theirs: &Option<String>| {
            mine.is_none() || theirs.is_none() || mine == theirs
        };
        if !(agree(&self.vendor_identification, &other.vendor_identification)
            && agree(&self.server_name, &other.server_name)
            && agree(&self.product_name, &other.product_name)
            && agree(&self.server_version, &other.server_version))
        {
            return;
        }
        let fill = |mine: &mut Option<String>, theirs| *mine = mine.take().or(theirs);
        fill(&mut self.vendor_identification, other.vendor_identification);
        fill(&mut self.server_name, other.server_name);
        fill(&mut self.product_name, other.product_name);
        fill(&mut self.server_version, other.server_version);
    }
}

/// The result of a run.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Probe {
    /// The run's identifier, in the names of its objects.
    pub run: String,
    /// How it ended.
    pub exit: Exit,
    /// Whether it was told to stop ([`Options::stop`]), while it measured or
    /// while it cleaned up: the cleanup ran to its end all the same, and there
    /// is no profile.
    pub stopped: bool,
    /// Why it did not end with [`Exit::Done`].
    pub problems: Vec<String>,
    /// What the server said of itself.
    pub identity: Identity,
    /// Every setting, in the order of the format.
    pub findings: Vec<Finding>,
    /// What else was seen of the server, which no setting changes: what it
    /// answers to each *Query Function*, which operations it has, which
    /// attributes it sends otherwise than KMIP defines them.
    pub observations: Vec<Observation>,
    /// Every object of the probe's own, and what remains of it.
    pub objects: Vec<Checked>,
    /// The names of objects that may be on the server: their answers were
    /// lost.
    pub lost: Vec<Lost>,
    /// The profile, checked by the library's reader; `None` when it could
    /// not be written (the run did not finish, no channel answered, no
    /// version).
    pub profile: Option<String>,
    /// The report, in Markdown.
    pub report: String,
    /// The transcript, if [`Options::record`] asked for one.
    pub transcript: Option<Transcript>,
    /// Where a run played back ([`Options::replay`]) differed from its
    /// transcript, if it did.
    pub replay_mismatch: Option<String>,
}

/// What `--cleanup` did.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Cleanup {
    /// The identifier of the run it was about.
    pub run: String,
    /// How it ended: [`Exit::Failed`] if something can still be used.
    pub exit: Exit,
    /// Every object of the run, and what remains of it.
    pub objects: Vec<Checked>,
    /// The names of objects that may be on the server.
    pub lost: Vec<Lost>,
    /// Why it did not end with [`Exit::Done`].
    pub problems: Vec<String>,
    /// The report, as text.
    pub report: String,
}

/// What a run found of the channels and versions.
#[derive(Clone)]
pub(crate) struct Reached {
    pub asked: Vec<(Channel, Result<Vec<Asked>, String>)>,
    /// The channels that answer, but not to a message in the standard
    /// forms: the forms they answer to.
    pub opened: Vec<(Channel, Choice)>,
}

impl Reached {
    /// The versions in which the server answered *Discover Versions* over
    /// `channel`, newest first.
    pub fn versions(&self, channel: Channel) -> Vec<Version> {
        self.asked
            .iter()
            .filter(|(c, _)| *c == channel)
            .filter_map(|(_, asked)| asked.as_ref().ok())
            .flatten()
            .filter(|asked| asked.answer == Answer::Done)
            .map(|asked| asked.version)
            .collect()
    }

    /// The forms a message needs for the server to answer over `channel` at
    /// all: the standard ones, but for a channel of `opened`.
    pub fn forms(&self, channel: Channel) -> Choice {
        self.opened
            .iter()
            .find(|(opened, _)| *opened == channel)
            .map_or_else(Choice::standard, |(_, choice)| *choice)
    }

    pub fn usable(&self) -> Vec<Channel> {
        self.asked
            .iter()
            .map(|(channel, _)| *channel)
            .filter(|channel| !self.versions(*channel).is_empty())
            .collect()
    }
}

/// Measures the server `options` name and writes its profile and report.
/// It never fails: what went wrong is in [`Probe::problems`] and the
/// report, and [`Probe::exit`] says how it ended.
pub fn run(options: &Options) -> Probe {
    let run = options.run_id.clone().unwrap_or_else(new_run_id);
    let date = options.date.clone().unwrap_or_else(today);
    let mut problems = Vec::new();
    let vendor = match options.check() {
        Ok(vendor) => vendor,
        Err(problem) => {
            problems.push(format!("nothing was measured: {problem}"));
            None
        }
    };
    let link = link(options);
    let mut session = Session::new(
        link.clone(),
        options.credentials.clone(),
        vendor,
        options.stop.clone(),
        options.progress.clone(),
    );
    session.per_request = options.per_request;
    let server = server_text(&address(options)).unwrap_or_else(|problem| {
        problems.push(format!("nothing was measured: {problem}"));
        String::new()
    });
    // A run that makes nothing needs none, and one played back has nothing on
    // the server.
    let file = options
        .ledger
        .clone()
        .filter(|_| !options.read_only && options.replay.is_none() && problems.is_empty());
    let mut ledger = match Ledger::new(&run, &server, file) {
        Ok(ledger) => ledger,
        Err(problem) => {
            problems.push(format!(
                "nothing was measured: cannot write the ledger {problem}"
            ));
            Ledger::new(&run, &server, None).expect("a ledger without a file")
        }
    };

    let mut state = State::default();
    // Whatever happens while measuring (a panic included), the cleanup
    // runs: the state, the session and the ledger outlive it.
    let measured = panic::catch_unwind(AssertUnwindSafe(|| {
        if problems.is_empty() {
            measure(options, &run, &mut session, &mut ledger, vendor, &mut state);
        }
    }));
    let panicked_at_all = measured.is_err();
    if let Err(panicked) = measured {
        let what = panicked
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panicked.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_else(|| "a panic".into());
        problems.push(format!("the probe stopped on a bug of its own: {what}"));
    }
    let interrupted = session.interrupted();

    // The cleanup.
    let Cleaned {
        objects,
        lost,
        by_name,
    } = match state.place {
        Some(place) => objects::clean(
            &mut session,
            &ToClean {
                run: &run,
                place,
                objects: &ledger.objects,
                from_file: false,
                foreign: &ledger.foreign,
                asked: &ledger.unanswered(),
                possible: &[],
                elsewhere: &[],
            },
        ),
        None => Cleaned::default(),
    };
    // Whoever asked for a stop during the cleanup is told of it too.
    let stopped = session.interrupted();
    let left: Vec<&Checked> = objects
        .iter()
        .filter(|checked| matches!(checked.remains, Remains::Left(_)))
        .collect();
    if left.is_empty() && lost.is_empty() {
        ledger.finished();
    }
    for checked in &left {
        problems.push(format!(
            "an object of the probe's own may still be usable on the server: {} ({}): {}; `kmipkit-probe --cleanup` destroys what the ledger lists",
            for_terminal(&checked.made.id),
            checked.made.name,
            checked.remains.describe()
        ));
    }
    problems.extend(lost.iter().map(Lost::describe));
    if let Some(why) = &ledger.failure {
        problems.push(format!("{why}; no object was made after that"));
    }
    if stopped {
        problems.push("the run was interrupted (Ctrl-C or SIGTERM): the cleanup ran, and the settings not measured are not probed".into());
    }
    if !interrupted
        && state
            .reached
            .as_ref()
            .is_some_and(|r| r.usable().is_empty())
    {
        problems.push(
            "the server answered Discover Versions on no channel: nothing was measured".into(),
        );
    }

    // A run that did not finish measured some settings and not others: what
    // it did not reach is not probed, and it writes no profile, which would
    // say less than the server needs.
    let finished = !stopped && !panicked_at_all;
    if interrupted || panicked_at_all {
        let why = if interrupted {
            "the run was interrupted"
        } else {
            "the probe stopped on a bug of its own"
        };
        for finding in &mut state.findings {
            if matches!(finding.outcome, Outcome::NotObserved) {
                finding.outcome = Outcome::NotProbed(why.into());
            }
        }
    }
    let identity = state.identity.clone();
    let findings = state.findings.clone();
    // Nor does one played back that asked something else than its transcript.
    let replay_mismatch = link.replay_mismatch();
    if let Some(mismatch) = &replay_mismatch {
        problems.push(format!("the run differs from the transcript: {mismatch}"));
    }
    let profile = if replay_mismatch.is_some() {
        Err("the run differs from the transcript".into())
    } else if finished {
        output::profile(options, &run, &date, &identity, &findings, &session, &state)
    } else {
        Err("the run did not finish".into())
    };
    let observations = state.observations.clone();
    let mut needs_person: Vec<String> = findings
        .iter()
        .filter(|finding| finding.outcome.needs_a_person())
        .map(|finding| format!("{}: {}", finding.setting, finding.outcome.describe()))
        .collect();
    let unidentified = !state.unidentified.is_empty();
    problems.extend(state.unidentified.iter().cloned());
    let profile = match profile {
        Ok(profile) => Some(profile),
        Err(why) => {
            if !unidentified
                && state
                    .reached
                    .as_ref()
                    .is_some_and(|r| !r.usable().is_empty())
            {
                needs_person.push(format!("no profile was written: {why}"));
            }
            None
        }
    };
    let exit = if !problems.is_empty() {
        Exit::Failed
    } else if !needs_person.is_empty() {
        Exit::NeedsPerson
    } else {
        Exit::Done
    };
    problems.extend(needs_person);
    let report = output::report(&output::Run {
        options,
        run: &run,
        date: &date,
        exit,
        problems: &problems,
        identity: &identity,
        findings: &findings,
        observations: &observations,
        objects: &objects,
        lost: &lost,
        by_name: &by_name,
        session: &session,
        state: &state,
        profile: profile.as_deref(),
    });
    Probe {
        run,
        exit,
        stopped,
        problems,
        identity,
        findings,
        observations,
        objects,
        lost,
        profile,
        report,
        transcript: link.transcript(),
        replay_mismatch,
    }
}

/// What the measuring found, kept apart from it so that the cleanup and
/// the report have it even after a panic.
#[derive(Default)]
pub(crate) struct State {
    pub reached: Option<Reached>,
    pub identity: Identity,
    /// Whether one answer of the server says all of `identity` that tells the
    /// product: what [`kmipkit::profiles`] detects it by.
    pub identified: bool,
    pub control: Option<Channel>,
    pub cells: Vec<Cell>,
    pub findings: Vec<Finding>,
    pub observations: Vec<Observation>,
    /// What nothing says of the product, and what to give: the run stops
    /// before it measures anything.
    pub unidentified: Vec<String>,
    /// Where the probe's objects are made and destroyed.
    pub place: Option<Place>,
    /// Why the settings that need an object were not probed, if they were
    /// not.
    pub no_object: Option<String>,
}

fn measure(
    options: &Options,
    run: &str,
    session: &mut Session,
    ledger: &mut Ledger,
    vendor: Option<&'static kmipkit::vendors::Vendor>,
    state: &mut State,
) {
    let versions = options.asked_versions();
    let mut measure = Measure::new(session, run, None);

    // Which channels answer, in which versions: Discover Versions in each,
    // newest first, as the library negotiates.
    let mut asked = Vec::new();
    for channel in &options.channels {
        // A connection may take long to open, or to fail.
        if measure.session.interrupted() {
            break;
        }
        let answers = measure
            .session
            .opens(*channel)
            .map(|()| measure.negotiate(*channel, &versions, Choice::standard()));
        asked.push((*channel, answers));
    }
    let mut reached = Reached {
        asked,
        opened: Vec::new(),
    };
    // A channel in JSON or XML that answered nothing: perhaps it does not
    // speak it, perhaps it reads no message in the standard forms. It is
    // asked in the version TTLV agreed on, or, without one, in each. If it
    // does not answer in that one, also in the others, unless every answer
    // was a refusal of HTTP: nothing there reads KMIP in that encoding.
    let agreed = [Channel::TtlvTls, Channel::TtlvHttps]
        .into_iter()
        .find_map(|channel| reached.versions(channel).first().copied());
    let candidates = agreed.map_or_else(|| versions.clone(), |agreed| vec![agreed]);
    let others: Vec<Version> = versions
        .iter()
        .copied()
        .filter(|version| !candidates.contains(version))
        .collect();
    for at in 0..reached.asked.len() {
        let (channel, Ok(_)) = &reached.asked[at] else {
            continue;
        };
        let channel = *channel;
        if !channel.is_text() || !reached.versions(channel).is_empty() {
            continue;
        }
        let mut opening = measure.opening(channel, &candidates);
        let speaks =
            measure.session.log.iter().any(|logged| {
                logged.channel == channel && !matches!(logged.answer, Answer::Http(_))
            });
        if opening.is_none() && speaks && !others.is_empty() {
            opening = measure.opening(channel, &others);
        }
        let Some((_, choice)) = opening else {
            continue;
        };
        reached.opened.push((channel, choice));
        let again = measure.negotiate(channel, &versions, choice);
        if let (_, Ok(asked)) = &mut reached.asked[at] {
            asked.extend(again);
        }
    }
    let usable = reached.usable();
    state.reached = Some(reached.clone());
    if usable.is_empty() {
        return;
    }
    let best = |channel: Channel| reached.versions(channel).first().copied();

    // Who the server says it is, or who the options say: without its name,
    // its version and its vendor nothing is measured, since the profile
    // would be of nobody's.
    (state.identity, state.identified) = ask_identity(measure.session, &reached, &usable, options);
    if measure.session.interrupted() {
        return;
    }
    state.unidentified = output::unidentified(options, &state.identity);
    if !state.unidentified.is_empty() {
        return;
    }

    // The control: TTLV over HTTPS, where JSON and XML go too, or else
    // over TLS.
    let control = [Channel::TtlvHttps, Channel::TtlvTls]
        .into_iter()
        .find(|channel| usable.contains(channel));
    state.control = control;
    measure.control = control;

    // Where the probe's objects are made: the control at its newest
    // version. Its key is made first, so that the requests of the settings
    // can name it (the ID Placeholder needs an object to stand for).
    let lenient = |choice: Choice| {
        choice.with(
            Knob::TextReading,
            Setting::TextReading(TextReading::Lenient),
        )
    };
    // What is asked of an object that does not exist must not reach one: the
    // server says first, at each port asked, that there is none with that
    // identifier.
    let mut doors = vec![control.unwrap_or(usable[0])];
    doors.extend(
        usable
            .iter()
            .copied()
            .find(|channel| channel.is_text() && channel.is_https() != doors[0].is_https()),
    );
    let mut absent = None;
    for channel in doors {
        let Some(version) = best(channel) else {
            continue;
        };
        let door = Place {
            channel,
            version,
            choice: lenient(reached.forms(channel)),
        };
        let (number, answer) = cases::get_absent(measure.session, door, run);
        if answer == Answer::Done {
            state.unidentified = vec![format!(
                "the server says that it has an object with the identifier {}, which the probe \
                 asks for as one that nobody has: give another --run",
                cases::absent(run)
            )];
            return;
        }
        absent.get_or_insert((door, number, answer));
    }

    let mut object = None;
    if let Some(channel) = control {
        state.place = best(channel).map(|version| Place {
            channel,
            version,
            choice: lenient(Choice::standard()),
        });
        object = make_object(options, &mut measure, state, ledger);
    }

    // The settings of how a request is written, in each cell.
    for channel in usable.iter().filter(|channel| channel.is_text()) {
        for version in reached.versions(*channel) {
            if measure.session.interrupted() {
                break;
            }
            let forms = reached.forms(*channel);
            let mut cell = measure.cell(*channel, version, forms);
            // Without TTLV, objects are made over the first channel in JSON or
            // XML, with what works there. Then the requests that name the
            // probe's key can be sent there too.
            if state.place.is_none() {
                state.place = Some(Place {
                    channel: *channel,
                    version,
                    choice: lenient(cell.baseline),
                });
                object = make_object(options, &mut measure, state, ledger);
                if object.is_some() {
                    cell = measure.cell(*channel, version, forms);
                }
            }
            state.cells.push(cell);
        }
    }
    if state.place.is_none() {
        // Interrupted before the first: it says so.
        object = make_object(options, &mut measure, state, ledger);
    }
    let mut findings = Vec::new();
    for &knob in Knob::WRITTEN {
        let (mut outcome, mut evidence, mut details) = method::combine(knob, &state.cells);
        if matches!(outcome, Outcome::NotProbed(_))
            && let Some(opened) = method::opened(knob, &reached)
        {
            (outcome, evidence) = (opened.0, opened.1);
            details.push(opened.2);
        }
        findings.push(Finding {
            setting: knob.name(),
            outcome,
            evidence,
            details,
        });
    }
    measure.together(&state.cells, &mut findings);

    // text_reading: every answer in JSON and XML was read strictly first.
    let text_cells = !state.cells.is_empty();
    let loose = measure.loose.clone();
    findings.push(Finding {
        setting: Knob::TextReading.name(),
        outcome: if !loose.is_empty() {
            Outcome::Needs("lenient")
        } else if text_cells {
            Outcome::NotObserved
        } else {
            Outcome::NotProbed("no channel in JSON or XML answered".into())
        },
        evidence: loose.iter().flat_map(|l| [l.strict, l.lenient]).collect(),
        details: loose
            .iter()
            .map(|l| {
                format!(
                    "{} {}: the answer to #{} could not be read strictly, and was read leniently (#{})",
                    l.channel.label(),
                    l.version,
                    l.strict,
                    l.lenient
                )
            })
            .collect(),
    });

    // negotiation: an answer that cannot be read before the version agreed.
    findings.push(negotiation(&reached));

    let place = state.place;
    let mut unreadable = Finding {
        setting: Knob::UnreadableAttributes.name(),
        outcome: Outcome::NotObserved,
        evidence: Vec::new(),
        details: Vec::new(),
    };
    match &object {
        None => {
            unreadable.outcome = Outcome::NotProbed(
                state
                    .no_object
                    .clone()
                    .unwrap_or_else(|| "no channel answered".into()),
            );
        }
        Some(id) => {
            let mut kept = false;
            for channel in &usable {
                for version in reached.versions(*channel) {
                    if measure.session.interrupted() {
                        break;
                    }
                    let choice = state
                        .cells
                        .iter()
                        .find(|cell| cell.channel == *channel && cell.version == version)
                        .map_or_else(Choice::standard, |cell| cell.baseline);
                    let (first, answer, again, unread) =
                        measure.attributes(*channel, version, id, choice);
                    let evidence = [Some(first), again.as_ref().map(|(second, _)| *second)];
                    state.observations.push(observe::attributes(
                        *channel,
                        version,
                        evidence.into_iter().flatten().collect(),
                        again.as_ref().map_or(&answer, |(_, again)| again),
                        unread,
                    ));
                    unreadable.evidence.push(first);
                    let line = match again {
                        None => format!(
                            "{} {}: {} (#{first}: {})",
                            channel.label(),
                            version,
                            // Not asked again if the run was interrupted.
                            if matches!(answer, Answer::Unreadable(_) | Answer::NotSent(_)) {
                                "not read"
                            } else {
                                "read"
                            },
                            answer.describe()
                        ),
                        Some((second, again)) => {
                            unreadable.evidence.push(second);
                            if again == Answer::Done {
                                kept = true;
                                format!(
                                    "{} {}: not read (#{first}: {}); read with keep (#{second})",
                                    channel.label(),
                                    version,
                                    answer.describe()
                                )
                            } else {
                                format!(
                                    "{} {}: not read (#{first}: {}), nor with keep (#{second}: {})",
                                    channel.label(),
                                    version,
                                    answer.describe(),
                                    again.describe()
                                )
                            }
                        }
                    };
                    unreadable.details.push(line);
                }
            }
            if kept {
                unreadable.outcome = Outcome::Needs("keep");
            }
        }
    }

    let mut extension = Finding {
        setting: Knob::ExtensionNames.name(),
        outcome: Outcome::NotProbed("no vendor was named (--vendor)".into()),
        evidence: Vec::new(),
        details: Vec::new(),
    };
    if let Some(vendor) = vendor {
        if let Some(why) = &state.no_object {
            extension.outcome = Outcome::NotProbed(why.clone());
        } else if let Some(place) = place {
            let cells: Vec<(Channel, Version, Choice)> = state
                .cells
                .iter()
                .map(|cell| {
                    (
                        cell.channel,
                        cell.version,
                        cell.baseline.with(
                            Knob::TextReading,
                            Setting::TextReading(TextReading::Lenient),
                        ),
                    )
                })
                .collect();
            let (outcome, evidence, details) =
                vendor::probe(measure.session, place, &cells, ledger, vendor);
            extension.outcome = outcome;
            extension.evidence = evidence;
            extension.details = details;
        }
    }

    // What no setting changes, at the place of the probe's objects.
    let mut observed = observe::versions(&reached);
    if let Some(place) = place {
        for version in reached.versions(place.channel) {
            if measure.session.interrupted() {
                break;
            }
            // Asked already, and not twice.
            let absent = absent
                .take_if(|(door, ..)| door.channel == place.channel && door.version == version)
                .map(|(_, number, answer)| (number, answer));
            observed.extend(observe::server(
                measure.session,
                place,
                version,
                run,
                absent,
            ));
        }
    }
    observed.append(&mut state.observations);
    state.observations = observed;

    // In the order of the format.
    findings.push(unreadable);
    findings.push(extension);
    findings.sort_by_key(|finding| {
        Knob::ALL
            .iter()
            .position(|knob| knob.name() == finding.setting)
    });
    state.findings = findings;
}

/// What the server says of itself: asked once, and again in its other
/// versions and channels only for what the answers before left out and
/// `options` do not say. And whether one answer alone has the vendor, the name
/// and the version of it.
fn ask_identity(
    session: &mut Session,
    reached: &Reached,
    usable: &[Channel],
    options: &Options,
) -> (Identity, bool) {
    let query = QueryRequest {
        query_functions: vec![QueryFunction::QueryServerInformation.into()],
        ..QueryRequest::default()
    };
    let mut identity = Identity::default();
    let mut whole = false;
    for channel in usable {
        let choice = reached.forms(*channel).with(
            Knob::TextReading,
            Setting::TextReading(TextReading::Lenient),
        );
        for version in reached.versions(*channel) {
            if session.interrupted() {
                return (identity, whole);
            }
            let (_, answer) = session.send(
                *channel,
                version,
                "Query (Server Information)",
                &choice.forms(*channel),
                &query,
                choice.settings(),
                false,
            );
            if let Ok(answer) = answer {
                let said = |text: Option<&String>| {
                    let text = text?.trim();
                    (!text.is_empty()).then(|| text.to_string())
                };
                let information = answer.server_information.as_ref();
                let one = Identity {
                    vendor_identification: said(answer.vendor_identification.as_ref()),
                    server_name: said(information.and_then(|i| i.server_name.as_ref())),
                    product_name: said(information.and_then(|i| i.product_name.as_ref())),
                    server_version: said(information.and_then(|i| i.server_version.as_ref())),
                };
                identity.complete(one.clone());
                whole |= one.vendor_identification == identity.vendor_identification
                    && one.name() == identity.name()
                    && one.server_version.is_some()
                    && one.server_version == identity.server_version;
            }
            if output::unidentified(options, &identity).is_empty() {
                return (identity, whole);
            }
        }
    }
    (identity, whole)
}

/// Makes the probe's key at the place of `state`, unless the run is read
/// only or was interrupted: its identifier, and its name for the cases.
fn make_object(
    options: &Options,
    measure: &mut Measure<'_>,
    state: &mut State,
    ledger: &mut Ledger,
) -> Option<Identifier> {
    if options.read_only {
        state.no_object = Some("--read-only: it needs an object of the probe's own".into());
        return None;
    }
    if measure.session.interrupted() {
        state.no_object = Some("the run was interrupted".into());
        return None;
    }
    let place = state.place?;
    match objects::make_key(measure.session, place, ledger) {
        Ok((id, name)) => {
            measure.made(name);
            Some(id)
        }
        Err(why) => {
            state.no_object = Some(format!("the probe could not make its key: {why}"));
            None
        }
    }
}

/// `negotiation`, from the answers to *Discover Versions*: the default is
/// needed when, on some channel, an answer that cannot be read came before
/// the first version the server answered in. On a channel that reads no
/// message in the standard forms, only the answers to messages in the forms
/// it reads say anything of the version.
fn negotiation(reached: &Reached) -> Finding {
    let mut details = Vec::new();
    let mut evidence = Vec::new();
    let mut needed = false;
    let mut any = false;
    for (channel, asked) in &reached.asked {
        let Ok(asked) = asked else {
            continue;
        };
        let mut before_agreed = true;
        let forms = reached.forms(*channel).forms(*channel);
        for each in asked {
            evidence.push(each.number);
            details.push(format!(
                "{} {}{}: {} (#{}){}",
                channel.label(),
                each.version,
                if each.forms == "standard" {
                    String::new()
                } else {
                    format!(" with {}", each.forms)
                },
                each.answer.describe(),
                each.number,
                if each.listed.is_empty() {
                    String::new()
                } else {
                    format!("; it lists {}", each.listed.join(", "))
                }
            ));
            if each.forms != forms {
                continue;
            }
            if each.answer == Answer::Done {
                any = true;
                before_agreed = false;
            } else if before_agreed && matches!(each.answer, Answer::Unreadable(_)) {
                needed = true;
            }
        }
    }
    let outcome = if needed {
        Outcome::Needs("unreadable_is_refusal")
    } else if any {
        Outcome::StandardWorks
    } else {
        Outcome::NotProbed("no channel answered Discover Versions".into())
    };
    Finding {
        setting: Knob::Negotiation.name(),
        outcome,
        evidence,
        details,
    }
}

/// Destroys the objects `ledger` lists and checks what remains: for a run
/// that was killed before its cleanup. It acts only on objects the server
/// says now are the probe's: with the name the ledger has for them, or, for
/// a certificate the server keeps no name of, with the subject the probe
/// gives. One that cannot be proved is not touched, and is in
/// [`Cleanup::lost`]. A ledger of a run against another server is refused:
/// its identifiers may be of other objects here. So are options that say to
/// change nothing ([`Options::read_only`]) or to play a transcript back
/// ([`Options::replay`]).
pub fn cleanup(options: &Options, ledger: &LedgerFile) -> Cleanup {
    cleanup_until(options, ledger, None)
}

/// [`cleanup`], but if `stop` becomes true before the server has answered, nothing
/// more is asked of it: until then nothing was changed. Once it has answered, it
/// goes on to its end.
fn cleanup_until(
    options: &Options,
    ledger: &LedgerFile,
    stop: Option<&Arc<AtomicBool>>,
) -> Cleanup {
    let (here, unknown) = match server_text(&address(options)) {
        Ok(here) => (here, None),
        Err(problem) => (String::new(), Some(problem)),
    };
    // Compared as what they say, not as they are written.
    let same = |one: &str, other: &str| {
        let read = |text| serde_json::from_str::<serde_json::Value>(text).ok();
        read(one).is_some() && read(one) == read(other)
    };
    // Only a run known by its identifier alone has no server, and then it
    // has no identifiers of objects either.
    let refused = if ledger.server.is_empty() {
        (!ledger.objects.is_empty())
            .then(|| "the ledger does not say against which server its run was".to_string())
    } else {
        (!same(&ledger.server, &here)).then(|| {
            let (its, here) = (without_digest(&ledger.server), without_digest(&here));
            match same(&its, &here) {
                true => format!(
                    "the ledger is of a run against another server: the query of its HTTPS path \
                     is not the one given ({here})"
                ),
                false => {
                    format!("the ledger is of a run against another server ({its}; here: {here})")
                }
            }
        })
    };
    // What cannot change a server, or is not talking to it, cleans nothing.
    let refused = if options.read_only {
        Some("a cleanup destroys objects, and the options say to change nothing".to_string())
    } else if options.replay.is_some() {
        Some("a cleanup cannot be played back from a transcript".to_string())
    } else {
        unknown.or(refused)
    };
    let vendor = options.vendor.as_deref().map(vendor_table).transpose();
    if let Some(why) = refused.or(vendor.clone().err()) {
        let problem = format!("{why}, so nothing was asked of this one");
        return Cleanup {
            run: ledger.run.clone(),
            exit: Exit::Failed,
            objects: Vec::new(),
            lost: Vec::new(),
            report: output::refused_cleanup_report(&ledger.run, &problem),
            problems: vec![problem],
        };
    }
    let mut session = Session::new(
        link(options),
        options.credentials.clone(),
        vendor.unwrap_or(None),
        stop.cloned(),
        None,
    );
    session.per_request = options.per_request;
    let mut tried = Vec::new();
    // Each place of the ledger as it is reached now.
    let mut places: Vec<(Option<Place>, Option<Place>)> = Vec::new();
    for place in ledger
        .places
        .values()
        .copied()
        .map(Some)
        .chain([ledger.place])
    {
        if !places.iter().any(|(known, _)| *known == place) {
            let now = reach(options, &ledger.run, place, &mut session, &mut tried);
            places.push((place, now));
            // Nothing is done unless all of them are reached.
            if now.is_none() {
                break;
            }
        }
    }
    // Every channel is tried for each: all of them are reached, or none.
    let place = places.last().and_then(|(_, now)| *now);
    let place = place.filter(|_| places.iter().all(|(_, now)| now.is_some()));
    let now = |name: &String| {
        let made_at = ledger.places.get(name).copied().or(ledger.place);
        let found = places.iter().find(|(known, _)| *known == made_at);
        (made_at, found.and_then(|(_, now)| *now).or(place))
    };
    let mut elsewhere = Vec::new();
    let objects: Vec<Made> = ledger
        .objects
        .iter()
        .map(|made| {
            let (made_at, now) = now(&made.name);
            if made_at
                .zip(now)
                .is_some_and(|(at, now)| !now.same_server(at))
            {
                elsewhere.push(made.name.clone());
            }
            Made {
                place: now,
                ..made.clone()
            }
        })
        .collect();
    let asked: Vec<(String, Place)> = ledger
        .names
        .iter()
        .filter(|name| !ledger.objects.iter().any(|made| made.name == **name))
        .filter_map(|name| Some((name.clone(), now(name).1?)))
        .collect();
    let Cleaned {
        objects,
        lost,
        by_name,
    } = match place {
        Some(place) => objects::clean(
            &mut session,
            &ToClean {
                run: &ledger.run,
                place,
                objects: &objects,
                from_file: true,
                foreign: &ledger.foreign,
                asked: &asked,
                possible: &ledger.possible,
                elsewhere: &elsewhere,
            },
        ),
        None => Cleaned::default(),
    };
    let mut problems: Vec<String> = objects
        .iter()
        .filter(|checked| matches!(checked.remains, Remains::Left(_)))
        .map(|checked| {
            format!(
                "an object of the probe's own may still be usable on the server: {} ({}): {}",
                for_terminal(&checked.made.id),
                checked.made.name,
                checked.remains.describe()
            )
        })
        .collect();
    problems.extend(lost.iter().map(Lost::describe));
    if place.is_none() && session.interrupted() {
        tried.push("the cleanup was told to stop".into());
    }
    if place.is_none() {
        problems.push(format!(
            "no channel answered, so nothing was destroyed: {}",
            tried.join("; ")
        ));
    }
    let exit = if problems.is_empty() {
        Exit::Done
    } else {
        Exit::Failed
    };
    let report = output::cleanup_report(
        &ledger.run,
        place.is_some(),
        &tried,
        &objects,
        &lost,
        &by_name,
        &session,
    );
    Cleanup {
        run: ledger.run.clone(),
        exit,
        objects,
        lost,
        problems,
        report,
    }
}

/// Cleans up one run from what [`Options::ledger`] and [`Options::run_id`]
/// say of it, together or one of them ([`LedgerFile::to_clean`]), and writes
/// in the ledger that nothing is left when nothing is. What `--cleanup` does
/// with each run. An error only when there is nothing to start from: the
/// ledger cannot be read, or neither was given.
pub fn cleanup_run(options: &Options) -> Result<Cleanup, String> {
    let (held, ledger) =
        LedgerFile::to_clean_held(options.ledger.as_deref(), options.run_id.as_deref())?;
    Ok(finish(options, &ledger, held, None))
}

/// [`cleanup_until`], and the file of the ledger marked when nothing is left.
fn finish(
    options: &Options,
    ledger: &LedgerFile,
    held: Option<Held>,
    stop: Option<&Arc<AtomicBool>>,
) -> Cleanup {
    let mut done = cleanup_until(options, ledger, stop);
    if done.exit == Exit::Done
        && let Some(held) = held
        && let Err(why) = held.mark_clean()
    {
        done.exit = Exit::Failed;
        done.problems.push(format!(
            "nothing is left, but the ledger could not be told: {why}"
        ));
    }
    done
}

/// Where a cleanup can ask the server for what the run made at `made_at`:
/// there, if the server still answers; else the first channel that answers in
/// the standard forms, those of the same port and TTLV first; else the first
/// in JSON or XML that answers in others. What was said where none did goes
/// to `tried`. Until then nothing was changed, and the search ends when the run is
/// told to stop. A channel where a request had no answer in time is not asked in
/// other forms: they are many, and each would wait as long.
fn reach(
    options: &Options,
    run: &str,
    made_at: Option<Place>,
    session: &mut Session,
    tried: &mut Vec<String>,
) -> Option<Place> {
    let versions = options.asked_versions();
    let lenient = |choice: Choice| {
        choice.with(
            Knob::TextReading,
            Setting::TextReading(TextReading::Lenient),
        )
    };
    let mut measure = Measure::new(session, run, None);
    let mut order = options.channels.clone();
    let other = |channel: &Channel| {
        made_at.is_some_and(|place| place.channel.is_https() != channel.is_https())
    };
    order.sort_by_key(|channel| (other(channel), channel.is_text()));
    // What to try: the channel, the versions and the forms.
    let recorded = made_at
        .filter(|place| order.contains(&place.channel) && versions.contains(&place.version))
        .map(|place| (place.channel, vec![place.version], place.choice));
    let standard = order
        .iter()
        .map(|channel| (*channel, versions.clone(), Choice::standard()));
    let mut opened = Vec::new();
    for (channel, versions, choice) in recorded.into_iter().chain(standard) {
        if measure.session.interrupted() {
            return None;
        }
        let timeouts = measure.session.timeouts;
        if let Err(why) = measure.session.opens(channel) {
            tried.push(format!("{}: {why}", channel.label()));
            continue;
        }
        let asked = measure.negotiate(channel, &versions, choice);
        if let Some(agreed) = asked.iter().find(|asked| asked.answer == Answer::Done) {
            let place = Place {
                channel,
                version: agreed.version,
                choice: lenient(choice),
            };
            return Some(place);
        }
        tried.push(format!("{}: no version answered", channel.label()));
        let waited = measure.session.timeouts > timeouts;
        if channel.is_text() && !waited && !opened.contains(&channel) {
            opened.push(channel);
        }
    }
    for channel in opened {
        if let Some((version, choice)) = measure.opening(channel, &versions) {
            let place = Place {
                channel,
                version,
                choice: lenient(choice),
            };
            return Some(place);
        }
    }
    None
}

/// Where the server of `options` is.
fn address(options: &Options) -> wire::Address {
    wire::Address {
        host: options.host.clone(),
        tls_port: options.tls_port,
        https_port: options.https_port,
        https_path: options.https_path.clone(),
        tls: options.tls.clone(),
    }
}

fn link(options: &Options) -> wire::Link {
    let address = address(options);
    match &options.replay {
        Some(transcript) => wire::Link::replay(address, transcript.clone()),
        None => wire::Link::live(address, options.record),
    }
}

/// The vendor tables named `name` (the name of their directory in
/// `vendors/`, as a profile's `vendor:` says it).
pub(crate) fn vendor_table(name: &str) -> Result<&'static kmipkit::vendors::Vendor, String> {
    let wanted = name.to_lowercase();
    // The reader of profiles knows the names; a profile that names it is
    // the check.
    let check = format!(
        "format: 1\nproduct: check\nvendor: {wanted}\nversions: [1.0.0]\nsource: check\nsettings: []\n"
    );
    let known: Vec<_> = kmipkit::vendors::ALL.iter().map(|v| v.product).collect();
    if !wanted
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        || kmipkit::profiles::validate(&check).is_err()
    {
        return Err(format!(
            "vendor {name}: KMIPKit has vendor tables for {}",
            known.join(", ")
        ));
    }
    kmipkit::vendors::ALL
        .iter()
        .find(|vendor| vendor.product.to_lowercase().starts_with(&wanted))
        .copied()
        .ok_or_else(|| {
            format!(
                "vendor {name}: KMIPKit has vendor tables for {}",
                known.join(", ")
            )
        })
}

/// A new run identifier: eight hexadecimal digits, from the random keys of
/// the standard library's hash maps and the time. It is in the names of
/// the run's objects, `kmipkit-probe-<run>-<n>`.
pub fn new_run_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.write_u128(now.as_nanos());
    }
    hasher.write_u32(std::process::id());
    format!("{:08x}", hasher.finish() as u32)
}

/// Whether `date` is a day of the calendar written `YYYY-MM-DD`.
pub(crate) fn is_date(date: &str) -> bool {
    let number = |at| date.get(at).and_then(|part: &str| part.parse::<u32>().ok());
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return false;
    };
    let days = match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    date.len() == 10
        && (1..=days).contains(&day)
        && date.char_indices().all(|(at, c)| {
            if at == 4 || at == 7 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }
        })
}

/// Today in UTC, `YYYY-MM-DD`.
fn today() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = (seconds / 86_400) as i64;
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_is_one_a_profile_takes() {
        assert!(is_date("2026-12-31") && is_date("2028-02-29") && is_date("2000-02-29"));
        for bad in [
            "2026-13-01",
            "2026-00-10",
            "2026-12-32",
            "2026-02-29",
            "2100-02-29",
            "2026-04-31",
            "2026-1-101",
            "26-12-2026",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }

    #[test]
    fn the_names_of_the_probe_are_recognised() {
        assert!(is_probe_name("kmipkit-probe-1a2b3c4d-1"));
        assert!(is_probe_name("kmipkit-probe-run-12"));
        assert!(!is_probe_name("kmipkit-probe-1a2b3c4d-0"));
        assert!(!is_probe_name("kmipkit-probe-1a2b3c4d"));
        assert!(!is_probe_name("kmipkit-interop-1"));
        assert!(!is_probe_name("kmipkit-probe--1"));
    }

    /// What is asked in the standard forms of a channel that does not read
    /// them says nothing of the version: only what is asked in those it does.
    #[test]
    fn negotiation_is_judged_in_the_forms_the_channel_reads() {
        let asked = |version, forms: &str, answer| Asked {
            version,
            number: 1,
            forms: forms.into(),
            answer,
            listed: Vec::new(),
        };
        let unreadable = || Answer::Unreadable("not KMIP".into());
        let choice = Choice::standard().with(Knob::XmlNamespace, Knob::XmlNamespace.values()[1]);
        let forms = choice.forms(Channel::XmlHttps);
        let refused = Answer::Refused {
            reason: "Unsupported Protocol Version".into(),
            message: String::new(),
        };
        let reached = |of_3_0: Answer| Reached {
            asked: vec![(
                Channel::XmlHttps,
                Ok(vec![
                    asked(Version::V3_0, "standard", unreadable()),
                    asked(Version::V2_1, "standard", unreadable()),
                    asked(Version::V3_0, &forms, of_3_0),
                    asked(Version::V2_1, &forms, Answer::Done),
                ]),
            )],
            opened: vec![(Channel::XmlHttps, choice)],
        };
        let found = negotiation(&reached(refused));
        assert_eq!(found.outcome, Outcome::StandardWorks);
        assert_eq!(found.details.len(), 4);
        let found = negotiation(&reached(unreadable()));
        assert_eq!(found.outcome, Outcome::Needs("unreadable_is_refusal"));
    }

    /// What two products say is not put together: the first says its name, and
    /// the version is of the other.
    #[test]
    fn two_products_are_not_one() {
        let said = |vendor: &str, name: &str, version: &str| {
            let text = |text: &str| (!text.is_empty()).then(|| text.to_string());
            Identity {
                vendor_identification: text(vendor),
                server_name: text(name),
                product_name: None,
                server_version: text(version),
            }
        };
        let mut identity = said("A", "X", "");
        identity.complete(said("B", "Y", "1.2.3"));
        assert_eq!(identity, said("A", "X", ""));
        identity.complete(said("A", "", "1.0.0"));
        assert_eq!(identity, said("A", "X", "1.0.0"));
    }

    #[test]
    fn today_is_a_date() {
        let date = today();
        assert_eq!(date.len(), 10);
        assert!(date.starts_with("20"));
    }

    #[test]
    fn a_run_identifier_has_eight_digits() {
        let id = new_run_id();
        assert_eq!(id.len(), 8);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn the_vendor_is_named_as_in_a_profile() {
        assert_eq!(vendor_table("cosmian").unwrap().product, "Cosmian KMS");
        assert!(vendor_table("nobody").is_err());
        assert!(vendor_table("cos mian").is_err());
    }
}
