//! The connections of a run, one per channel and KMIP version, and every
//! request sent on them, numbered: the number is what a profile's note and
//! the report give as the evidence of what was decided.

use std::any::Any;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit::client::{CallOptions, ErrorKind, Settings};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::{LocateResponse, Operation};
use kmipkit::spec::ResultReason;
use kmipkit::transport;
use kmipkit::vendors::Vendor;
use kmipkit::{Client, Error, Version};

use crate::output::{cut, for_terminal};
use crate::wire::{Channel, Link, without_quotes};

/// What the server made of one request, as far as the probe cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Done: *Result Status* *Success*.
    Done,
    /// Refused or failed: *Operation Failed* and the rest, with the reason
    /// by its name (`Item Not Found`), or `no reason`.
    Refused { reason: String, message: String },
    /// An answer arrived and is not KMIP as the client reads it.
    Unreadable(String),
    /// The HTTP request was refused (a status other than 200).
    Http(String),
    /// The connection failed or could not be opened.
    Failed(String),
    /// The library did not send the request (it cannot be written in this
    /// version, the run was interrupted).
    NotSent(String),
}

impl Answer {
    /// What two answers are compared on: whether the server did it, and
    /// if not, why.
    pub fn signature(&self) -> String {
        match self {
            Answer::Done => "done".into(),
            Answer::Refused { reason, .. } => format!("refused: {reason}"),
            Answer::Unreadable(_) => "unreadable".into(),
            Answer::Http(_) => "refused by HTTP".into(),
            Answer::Failed(_) => "connection failed".into(),
            Answer::NotSent(_) => "not sent".into(),
        }
    }

    /// The answer as the report says it, with what the server or the
    /// library said (escaped by the report).
    pub fn describe(&self) -> String {
        match self {
            Answer::Done => "done".into(),
            Answer::Refused { reason, message } if message.is_empty() => {
                format!("refused: {reason}")
            }
            Answer::Refused { reason, message } => format!("refused: {reason} ({message})"),
            Answer::Unreadable(what) => format!("unreadable: {what}"),
            Answer::Http(what) => format!("refused by HTTP: {what}"),
            Answer::Failed(what) => format!("connection failed: {what}"),
            Answer::NotSent(what) => format!("not sent: {what}"),
        }
    }

    /// Whether the answer says what the server made of the request: done,
    /// or refused for a reason other than the form of the message. Only
    /// such an answer, in TTLV, is something a form in JSON or XML can be
    /// compared with.
    pub fn is_informative(&self) -> bool {
        match self {
            Answer::Done => true,
            Answer::Refused { reason, .. } => reason != &reason_name(ResultReason::InvalidMessage),
            _ => false,
        }
    }

    /// Whether the server said the object is not there, or is destroyed.
    pub fn says_gone(&self) -> bool {
        [
            ResultReason::ItemNotFound,
            ResultReason::ObjectNotFound,
            ResultReason::ObjectDestroyed,
        ]
        .into_iter()
        .any(|reason| self.reason_is(reason))
    }

    pub fn reason_is(&self, wanted: ResultReason) -> bool {
        matches!(self, Answer::Refused { reason, .. } if *reason == reason_name(wanted))
    }
}

/// The name of a reason, as [`Answer::Refused`] holds it.
pub(crate) fn reason_name(reason: ResultReason) -> String {
    kmipkit::protocol::Enumerated::Known(reason).to_string()
}

/// The most characters kept of what a server or an error says, which a run
/// keeps of every request until its end: more than the report shows.
const MAX_SAID: usize = 1000;

/// The most bytes that the identifiers a run remembers take ([`Session::see`]):
/// those of some hundred thousand objects.
const MAX_SEEN: usize = 64 << 20;

/// What the client's error says of the answer: on one line, since it goes into
/// sentences that a program prints or logs, whatever the server put in it.
pub(crate) fn answer_of(error: &Error) -> Answer {
    let short = |said: &str| for_terminal(&cut(said, MAX_SAID));
    match error {
        Error::Server {
            reason, message, ..
        } => Answer::Refused {
            reason: reason.map_or_else(|| "no reason".to_string(), |reason| reason.to_string()),
            message: short(message.as_deref().unwrap_or_default()),
        },
        Error::Transport(transport::Error::Http(what)) => Answer::Http(short(what)),
        Error::Transport(
            other @ (transport::Error::Configuration(_)
            | transport::Error::Setting { .. }
            | transport::Error::Encoding(_)),
        ) => Answer::NotSent(short(&other.to_string())),
        // Without the detail, which is the system's or OpenSSL's word for the
        // same thing: a report says the same on every system.
        Error::Transport(transport::Error::Io(error)) if is_closed(error.kind()) => {
            Answer::Failed("the other end closed the connection".to_string())
        }
        Error::Transport(other) => Answer::Failed(short(&other.to_string())),
        Error::InvalidRequest(_) | Error::Encode(_) | Error::NotInProduct { .. } => {
            Answer::NotSent(short(&error.to_string()))
        }
        other => Answer::Unreadable(short(&with_detail(other))),
    }
}

/// Whether an I/O error of this kind is that the other end closed the
/// connection.
fn is_closed(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind;
    matches!(
        kind,
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
    )
}

/// What the client's error says, and its technical detail: a report says
/// where in the answer the problem is.
fn with_detail(error: &Error) -> String {
    let said = match error.detail() {
        Some(detail) => format!("{error} ({detail})"),
        None => error.to_string(),
    };
    without_quotes("", &said)
}

/// What is called before each request of the measuring, with its number and
/// what it asks in a few words: to show how far a run is. Not called for
/// those of the cleanup, which nothing may stop.
#[derive(Clone)]
pub struct Progress(Arc<Call>);

type Call = dyn Fn(usize, &str) + Send + Sync;

impl Progress {
    /// `call` is given the number of the request and what it asks.
    pub fn new(call: impl Fn(usize, &str) + Send + Sync + 'static) -> Progress {
        Progress(Arc::new(call))
    }
}

impl std::fmt::Debug for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Progress(..)")
    }
}

/// One request the probe sent, for the report.
#[derive(Debug, Clone)]
pub(crate) struct Logged {
    pub number: usize,
    pub channel: Channel,
    pub version: Version,
    /// What was asked, in a few words (`Locate, a mask of one bit`).
    pub what: String,
    /// The settings of the request that are not the standard's.
    pub forms: String,
    pub answer: Answer,
}

/// The connections of a run, and the requests sent.
pub(crate) struct Session {
    link: Link,
    credentials: Vec<Credential>,
    vendor: Option<&'static Vendor>,
    clients: BTreeMap<(Channel, Version), Client>,
    /// Whether each request has a connection of its own.
    pub per_request: bool,
    pub log: Vec<Logged>,
    /// Every identifier a *Locate* gave, and what they take. More than
    /// [`MAX_SEEN`], and there may be others that are not here.
    seen: HashSet<String>,
    seen_bytes: usize,
    /// The requests that nobody answered in time.
    pub timeouts: usize,
    stop: Option<Arc<AtomicBool>>,
    progress: Option<Progress>,
    interrupted: bool,
}

impl Session {
    pub fn new(
        link: Link,
        credentials: Vec<Credential>,
        vendor: Option<&'static Vendor>,
        stop: Option<Arc<AtomicBool>>,
        progress: Option<Progress>,
    ) -> Session {
        Session {
            link,
            credentials,
            vendor,
            clients: BTreeMap::new(),
            per_request: false,
            log: Vec::new(),
            seen: HashSet::new(),
            seen_bytes: 0,
            timeouts: 0,
            stop,
            progress,
            interrupted: false,
        }
    }

    /// Whether the run was told to stop (Ctrl-C, SIGTERM): no request is
    /// sent from then on but those of the cleanup.
    pub fn interrupted(&mut self) -> bool {
        if !self.interrupted
            && let Some(stop) = &self.stop
        {
            self.interrupted = stop.load(Ordering::SeqCst);
        }
        self.interrupted
    }

    /// Whether *Locate* has given the identifier `id`, or may have: an object made
    /// after that does not have it.
    pub fn has_seen(&self, id: &str) -> bool {
        self.has_seen_too_many() || self.seen.contains(id)
    }

    /// Whether *Locate* gave more identifiers than a run remembers: of no other can
    /// it be said that it is new.
    pub fn has_seen_too_many(&self) -> bool {
        self.seen_bytes > MAX_SEEN
    }

    /// Keeps the identifiers of `response`, if it is one to *Locate*.
    fn see(&mut self, response: &dyn Any) {
        let Some(found) = response.downcast_ref::<LocateResponse>() else {
            return;
        };
        for id in &found.unique_identifiers {
            if self.has_seen_too_many() {
                return;
            }
            let id = id.to_string();
            let bytes = size_of::<String>() + id.len();
            if self.seen.insert(id) {
                self.seen_bytes += bytes;
            }
        }
    }

    fn tell(&self, number: usize, what: &str) {
        if let Some(progress) = &self.progress {
            (progress.0)(number, what);
        }
    }

    /// Whether the connection over `channel` opens; the error if not.
    pub fn opens(&self, channel: Channel) -> Result<(), String> {
        self.link
            .open(channel)
            .map(drop)
            .map_err(|error| error.to_string())
    }

    /// Sends `request` over `channel` in `version` with `settings`, as
    /// request number [`Logged::number`]: the response, or the client's
    /// error. `what` and `forms` are for the report. Unless `cleanup`, no
    /// request leaves once the run was told to stop.
    #[allow(clippy::too_many_arguments)]
    pub fn send<O: Operation<Response: 'static>>(
        &mut self,
        channel: Channel,
        version: Version,
        what: &str,
        forms: &str,
        request: &O,
        settings: Settings,
        cleanup: bool,
    ) -> (usize, Result<O::Response, Error>) {
        let number = self.log.len() + 1;
        if !cleanup && !self.interrupted() {
            self.tell(number, what);
        }
        let result = if !cleanup && self.interrupted() {
            Err(Error::Transport(transport::Error::Configuration(
                "the run was interrupted".into(),
            )))
        } else {
            self.exchange(channel, version, request, settings)
        };
        match &result {
            Ok(response) => self.see(response),
            Err(error) => self.timeouts += usize::from(error.kind() == ErrorKind::Timeout),
        }
        let answer = match &result {
            Ok(_) => Answer::Done,
            Err(error) => answer_of(error),
        };
        self.log.push(Logged {
            number,
            channel,
            version,
            what: what.to_string(),
            forms: forms.to_string(),
            answer,
        });
        (number, result)
    }

    /// Sends `first` and `second` in one message, as [`send`](Session::send)
    /// sends one request: the answer to the second, or why the first was not
    /// done.
    #[allow(clippy::too_many_arguments)]
    pub fn send_pair<A: Operation<Response: 'static>, B: Operation>(
        &mut self,
        channel: Channel,
        version: Version,
        what: &str,
        forms: &str,
        first: &A,
        second: &B,
        settings: Settings,
    ) -> (usize, Result<B::Response, Error>) {
        let number = self.log.len() + 1;
        if !self.interrupted() {
            self.tell(number, what);
        }
        let result = if self.interrupted() {
            Err(Error::Transport(transport::Error::Configuration(
                "the run was interrupted".into(),
            )))
        } else {
            let sent = self.client(channel, version).and_then(|client| {
                let mut batch = client.batch().settings(settings);
                let one = batch.add(first)?;
                let other = batch.add(second)?;
                let results = batch.send()?;
                Ok((results.get(&one), results.get(&other)))
            });
            sent.and_then(|(one, other)| {
                self.see(&one?);
                other
            })
        };
        let kept = matches!(
            &result,
            Ok(_) | Err(Error::Server { .. } | Error::NotPerformed)
        );
        if self.per_request || !kept {
            self.clients.remove(&(channel, version));
        }
        let answer = match &result {
            Ok(_) => Answer::Done,
            Err(error) => answer_of(error),
        };
        self.log.push(Logged {
            number,
            channel,
            version,
            what: what.to_string(),
            forms: forms.to_string(),
            answer,
        });
        (number, result)
    }

    /// The client of `channel` at `version`, opened if it is not.
    fn client(&mut self, channel: Channel, version: Version) -> Result<&mut Client, Error> {
        let key = (channel, version);
        if !self.clients.contains_key(&key) {
            let transport = self.link.open(channel).map_err(Error::Transport)?;
            let mut client = Client::over(transport, version);
            if let Some(vendor) = self.vendor {
                client.add_vendor(vendor);
            }
            for credential in &self.credentials {
                client.add_credential(credential.clone());
            }
            self.clients.insert(key, client);
        }
        Ok(self.clients.get_mut(&key).expect("opened above"))
    }

    fn exchange<O: Operation>(
        &mut self,
        channel: Channel,
        version: Version,
        request: &O,
        settings: Settings,
    ) -> Result<O::Response, Error> {
        let key = (channel, version);
        let client = self.client(channel, version)?;
        let mut options = CallOptions::new();
        options.settings = settings;
        let result = client.send_with(request, &options);
        // After anything but a refusal of the server the connection may be
        // in a state of its own: the next request opens another.
        let kept = matches!(&result, Ok(_) | Err(Error::Server { .. }));
        if self.per_request || !kept {
            self.clients.remove(&key);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use kmipkit::spec::ResultStatus;
    use kmipkit::transport::tls::TlsConfig;

    use super::*;
    use crate::wire::Address;

    /// What a server says is in the sentences of the result: it is one line there.
    #[test]
    fn what_a_server_says_stays_on_its_line() {
        let refused = Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: Some(ResultReason::PermissionDenied.into()),
            message: Some("no\r\n\u{1b}[2Jeverything was destroyed".into()),
            sent: None,
        };
        assert_eq!(
            answer_of(&refused).describe(),
            "refused: Permission Denied (no\\u{d}\\u{a}\\u{1b}[2Jeverything was destroyed)"
        );
    }

    /// A server that lists without end does not fill the memory; and then no object
    /// is known to be new.
    #[test]
    fn what_a_run_remembers_has_an_end() {
        let address = Address {
            host: "localhost".into(),
            tls_port: 1,
            https_port: 1,
            https_path: "/kmip".into(),
            tls: TlsConfig::new(),
        };
        let link = Link::live(address, false);
        let mut session = Session::new(link, Vec::new(), None, None, None);
        let mut see = |ids: Vec<String>| {
            let unique_identifiers = ids.into_iter().map(Into::into).collect();
            session.see(
                &LocateResponse::default()
                    .with(|made| made.unique_identifiers = unique_identifiers),
            );
            (session.seen.len(), session.has_seen("new"))
        };
        assert_eq!(see(vec!["1".into(), "2".into(), "1".into()]), (2, false));
        let long = |n: usize| format!("{n}{}", "0".repeat(1 << 20));
        for _ in 0..3 {
            assert_eq!(see((0..60).map(long).collect()), (62, false));
        }
        assert_eq!(see((0..70).map(long).collect()), (66, true));
    }
}
