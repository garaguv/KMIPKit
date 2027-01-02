//! The machinery of the suite: connecting, running one check without letting
//! it stop the run, recording what happened, and cleaning up.

use std::cell::RefCell;
use std::fmt;
use std::sync::{Arc, Mutex};

use kmipkit::client::{Call, CallOptions, ClientBuilder, Connection, Event};
use kmipkit::client::{EnumerationNames, ExtensionNames, MaskNames, UnreadableAttributes};
use kmipkit::protocol::attributes::{Attribute, RevocationReason};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::Operation;
use kmipkit::protocol::{self, Identifier};
use kmipkit::spec::{QueryFunction, ResultReason, RevocationReasonCode, State, Tag};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::{TlsConfig, TlsVersion};
use kmipkit::ttlv::Ttlv;
use kmipkit::{Client, Error, ErrorKind, Version};

use crate::capabilities::Plan;
use crate::catalogue::{SUITES, table};
use crate::options::{self, asks_in, option};

/// How messages travel to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    /// TTLV straight over TLS (`--tls-port`, 5696).
    TtlvTls,
    /// TTLV in HTTPS requests (`--https-port`, 5696, at `--https-path`).
    TtlvHttps,
    /// JSON in HTTPS requests (the same port and path).
    JsonHttps,
    /// XML in HTTPS requests (the same port and path).
    XmlHttps,
}

/// How the library behaves in a check. Every check is tried the standard
/// way first, and the flexible way only if that does not pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The library as it is by default: what KMIP says and nothing else.
    Standard,
    /// With the options it has to adapt to a server turned on: enumerations
    /// in hexadecimal in JSON and XML, the attributes of a response that
    /// cannot be read kept instead of failing, and the items of the product
    /// `--vendor` names, by name. A check may also follow, this way, a rule
    /// the standard lets a server have (see `by_the_rule_of_the_server` in
    /// the checks of the attributes).
    Flexible,
}

impl Transport {
    pub const ALL: [Transport; 4] = [
        Transport::TtlvTls,
        Transport::TtlvHttps,
        Transport::JsonHttps,
        Transport::XmlHttps,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Transport::TtlvTls => "TTLV/TLS",
            Transport::TtlvHttps => "TTLV/HTTPS",
            Transport::JsonHttps => "JSON/HTTPS",
            Transport::XmlHttps => "XML/HTTPS",
        }
    }

    /// The name of the transport in `--transports`.
    pub fn key(self) -> &'static str {
        match self {
            Transport::TtlvTls => "ttlv-tls",
            Transport::TtlvHttps => "ttlv-https",
            Transport::JsonHttps => "json-https",
            Transport::XmlHttps => "xml-https",
        }
    }

    /// The transports `--transports` names; TTLV over TLS, which every KMIP
    /// server has, when it is not set.
    pub fn selected() -> Result<Vec<Transport>, String> {
        let Some(keys) = options::list("transports") else {
            return Ok(vec![Transport::TtlvTls]);
        };
        let mut selected = Vec::new();
        for key in keys {
            let transport = Transport::ALL
                .into_iter()
                .find(|transport| transport.key() == key)
                .ok_or_else(|| {
                    let known: Vec<_> = Transport::ALL.iter().map(|t| t.key()).collect();
                    format!("--transports {key}: it is one of {}", known.join(", "))
                })?;
            if !selected.contains(&transport) {
                selected.push(transport);
            }
        }
        Ok(selected)
    }

    /// The port and, over HTTPS, the path this transport uses in this run.
    pub fn address(self) -> String {
        match self {
            Transport::TtlvTls => format!("port {}", port("tls-port", 5696)),
            _ => format!("port {}, path `{}`", port("https-port", 5696), https_path()),
        }
    }

    /// Connects as the options say, changed as `reach` says, over this
    /// transport, in `version` (the one the library negotiates if `None`)
    /// and with the library behaving the `way` asked.
    pub fn connect(
        self,
        version: Option<Version>,
        way: Way,
        reach: &Reach,
    ) -> Result<Client, Error> {
        self.builder(version, way, reach).connect()
    }

    /// What [`Transport::connect`] connects, for a check that wants a pool, or
    /// says more of the connection.
    pub fn builder(self, version: Option<Version>, way: Way, reach: &Reach) -> ClientBuilder {
        let (host, tls) = tls(reach);
        let mut builder = Client::builder(host).tls(tls);
        if let Some(version) = version {
            builder = builder.version(version);
        }
        builder = builder.connection(connection());
        builder = builder.port(reach.port.unwrap_or(self.port()));
        if self != Transport::TtlvTls {
            builder = builder.https_path(https_path());
        }
        builder = match self {
            Transport::JsonHttps => builder.encoding(Encoding::Json),
            Transport::XmlHttps => builder.encoding(Encoding::Xml),
            _ => builder,
        };
        if way == Way::Flexible
            && let Ok(Some(profile)) = options::profile()
        {
            builder = builder.profile(profile);
            if let Ok(Some(vendor)) = options::vendor() {
                builder = builder.vendor(vendor);
            }
        } else if way == Way::Flexible {
            builder = builder
                .enumeration_names(EnumerationNames::Hexadecimal)
                .mask_names(MaskNames::Number)
                .unreadable_attributes(UnreadableAttributes::Keep);
            if let Ok(Some(vendor)) = options::vendor() {
                builder = builder
                    .vendor(vendor)
                    .extension_names(ExtensionNames::ByName);
            }
        }
        if let Some(username) = option("username").filter(|_| !reach.no_credential) {
            builder = builder.credential(Credential::username_and_password(
                username,
                option("password").map(|password| password.as_str().into()),
            ));
        }
        builder
    }

    /// The port of the server for this transport.
    pub fn port(self) -> u16 {
        match self {
            Transport::TtlvTls => port("tls-port", 5696),
            _ => port("https-port", 5696),
        }
    }
}

/// The host to connect to and its TLS, as the options say, changed as `reach`
/// says.
pub fn tls(reach: &Reach) -> (String, TlsConfig) {
    let host = option("host").expect("--host was checked when the run started");
    let mut tls = TlsConfig::new();
    if let Some(minimum) = reach.minimum_tls {
        tls = tls.minimum_version(minimum);
    }
    if let Some(maximum) = reach.maximum_tls {
        tls = tls.maximum_version(maximum);
    }
    if let Some(ca) = option("ca") {
        tls = tls.ca_file(ca);
    }
    match &reach.identity {
        Some(Identity::Files(certificate, key)) => tls = tls.identity_files(certificate, key),
        Some(Identity::Pem(certificate, key)) => {
            tls = tls.identity_pem(certificate.clone(), key.clone());
        }
        Some(Identity::None) => {}
        None => {
            if let (Some(certificate), Some(key)) = (option("cert"), option("key")) {
                tls = tls.identity_files(certificate, key);
            }
        }
    }
    if let Some(archive) = option("pkcs12").filter(|_| reach.identity.is_none()) {
        let archive = std::fs::read(archive).expect("the PKCS#12 file can be read");
        tls = tls.identity_pkcs12(archive, option("pkcs12-password").unwrap_or_default());
    }
    if let Some(name) = option("server-name") {
        tls = tls.server_name(name);
    } else if reach.address.is_some() {
        // The certificate is still checked against the name of --host.
        tls = tls.server_name(host.clone());
    }
    if let Some(ciphers) = option("cipher-list") {
        tls = tls.cipher_list(ciphers);
    }
    if let Some(groups) = &reach.groups {
        tls = tls.groups(groups);
    }
    if option("insecure").is_some() {
        tls = tls.insecure_skip_verification();
    }
    if option("allow-common-name").is_some() {
        tls = tls.allow_common_name();
    }
    if let Some(seconds) = option("timeout") {
        let seconds: u64 = seconds
            .parse()
            .unwrap_or_else(|_| panic!("--timeout {seconds}: a number of seconds"));
        tls = tls.timeout(Some(std::time::Duration::from_secs(seconds)));
    }
    (reach.address.clone().unwrap_or(host), tls)
}

/// What `--connection` says: a connection kept open unless told otherwise.
fn connection() -> Connection {
    match option("connection").as_deref() {
        None | Some("persistent") => Connection::Persistent,
        Some("per-request") => Connection::PerRequest,
        Some(other) => panic!("--connection {other}: persistent or per-request"),
    }
}

fn port(name: &str, default: u16) -> u16 {
    option(name).map_or(default, |port| {
        port.parse()
            .unwrap_or_else(|_| panic!("--{name} {port}: a port is a number"))
    })
}

pub fn https_path() -> String {
    option("https-path").unwrap_or_else(|| "/kmip".into())
}

/// One way of talking to the server: every check runs once per
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Config {
    pub version: Version,
    pub transport: Transport,
}

impl Config {
    /// Every version over every transport, in the order of the report.
    pub fn all(versions: &[Version], transports: &[Transport]) -> Vec<Config> {
        let mut all = Vec::new();
        for version in versions {
            for transport in transports {
                all.push(Config {
                    version: *version,
                    transport: *transport,
                });
            }
        }
        all
    }

    pub fn label(self) -> String {
        format!("{} {}", self.version, self.transport.label())
    }

    /// Connects with this configuration's transport and version.
    pub fn connect(self, way: Way, reach: &Reach) -> Result<Client, Error> {
        self.transport.connect(Some(self.version), way, reach)
    }
}

/// How a check about the connection itself reaches the server: the options
/// of the run, changed. The default changes nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reach {
    /// The oldest TLS accepted.
    pub minimum_tls: Option<TlsVersion>,
    /// The newest TLS offered.
    pub maximum_tls: Option<TlsVersion>,
    /// Another address of the server. Its certificate is still checked
    /// against `--server-name` or `--host`.
    pub address: Option<String>,
    /// Another port.
    pub port: Option<u16>,
    /// No credential in the requests, even if `--username` gives one.
    pub no_credential: bool,
    /// The TLS key exchange groups to offer, in OpenSSL's syntax.
    pub groups: Option<String>,
    /// Another client than that of the options.
    pub identity: Option<Identity>,
}

/// Who the client says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// It shows no certificate.
    None,
    /// Files in PEM: the certificate and its key.
    Files(String, String),
    /// The same, not in files.
    Pem(Vec<u8>, Vec<u8>),
}

/// The table of the report a check belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Area {
    Operation,
    Message,
    Connection,
    ObjectType,
    BaseObject,
    TransparentKey,
    KeyFormat,
    KeyGeneration,
    KeyPair,
    Encryption,
    Signature,
    Mac,
    Hash,
    Derivation,
    Wrapping,
    Attribute,
    Version,
    Rotation,
    Policies,
    Rotate,
    Migrate,
    Inventory,
    Certificates,
    Store,
    Central,
    Envelope,
    Fields,
    BlindIndex,
    Secrets,
    Tokens,
    PlatformKeys,
    Cloud,
    Servers,
    Pool,
    Async,
    Cancel,
    Batches,
    Retry,
    Hooks,
    Errors,
    Calls,
    Listener,
    Profile,
    VendorCosmian,
    VendorCases,
    OasisProfiles,
    OasisCases,
    SecurityTls,
    SecurityClients,
    SecurityMessages,
    LoadOperations,
    LoadConnections,
    ToolsCli,
    ToolsProbe,
    ToolsPkcs11,
    ToolsTerraform,
    ToolsKubernetes,
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The server did it and the result is right.
    Pass,
    /// The server refused or failed: *Result Status* other than *Success*.
    Refused {
        step: String,
        reason: String,
        message: String,
    },
    /// The library could not write the request or read the response.
    Library { step: String, error: String },
    /// Everything was exchanged, and the result is not what it must be.
    Wrong(String),
    /// The library says the request does not exist in this KMIP version.
    NotInVersion(String),
    /// The message could not be exchanged.
    Transport { step: String, error: String },
    /// The check passes only the flexible way ([`Way::Flexible`]); the
    /// outcome of the standard way is kept.
    Flexible(Box<Outcome>),
    /// Nothing was tried, and why: an option of the run, or something of the
    /// server, that the check needs and is not there. It is no failure.
    NotRun(String),
}

impl Outcome {
    /// The check passes, the standard way or the flexible one: the server
    /// can be used for it.
    pub fn is_pass(&self) -> bool {
        matches!(self, Outcome::Pass | Outcome::Flexible(_))
    }

    /// The check passes with the library as it is by default.
    pub fn is_standard_pass(&self) -> bool {
        *self == Outcome::Pass
    }

    /// The server answered *Operation Not Supported*.
    #[allow(dead_code)]
    pub fn is_not_supported(&self) -> bool {
        matches!(self, Outcome::Refused { reason, .. } if reason == "Operation Not Supported")
    }

    /// Whether it says something of the server: neither what was not run nor
    /// what the version of KMIP does not have is in a total.
    pub fn counts(&self) -> bool {
        !matches!(self, Outcome::NotRun(_) | Outcome::NotInVersion(_))
    }

    /// A short name of the kind of outcome.
    pub fn kind(&self) -> &'static str {
        match self {
            Outcome::Pass => "pass",
            Outcome::Refused { .. } => "server refuses",
            Outcome::Library { .. } => "library error",
            Outcome::Wrong(_) => "wrong result",
            Outcome::NotInVersion(_) => "not in this version",
            Outcome::Transport { .. } => "transport error",
            Outcome::Flexible(_) => "pass, flexible only",
            Outcome::NotRun(_) => "not run",
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Pass => f.write_str("pass"),
            Outcome::Refused {
                step,
                reason,
                message,
            } => {
                write!(f, "server refuses {step}: {reason}: {message}")?;
                // The one reason that says whose it is (KMIP 2.1, 11.48.2).
                if reason == "Constraint Violation" {
                    f.write_str(" (a constraint set in the server, and not a fault of it)")?;
                }
                Ok(())
            }
            Outcome::Library { step, error } => write!(f, "library error at {step}: {error}"),
            Outcome::Wrong(what) => write!(f, "wrong result: {what}"),
            Outcome::NotInVersion(what) => write!(f, "not in this version: {what}"),
            Outcome::NotRun(why) => write!(f, "not run: {why}"),
            Outcome::Transport { step, error } => write!(f, "transport error at {step}: {error}"),
            Outcome::Flexible(standard) => {
                write!(
                    f,
                    "pass only the flexible way; the standard way: {standard}"
                )
            }
        }
    }
}

/// Why a check stops before passing.
#[derive(Debug, Clone)]
pub struct Fail(pub Outcome);

impl Fail {
    pub fn wrong(what: impl Into<String>) -> Fail {
        Fail(Outcome::Wrong(what.into()))
    }
}

/// The result of the body of a check.
pub type Checked<T = ()> = Result<T, Fail>;

/// Fails the check with `what` unless `condition` holds.
pub fn ensure(condition: bool, what: impl FnOnce() -> String) -> Checked {
    if condition {
        Ok(())
    } else {
        Err(Fail::wrong(what()))
    }
}

/// One check, in one configuration.
#[derive(Debug, Clone)]
pub struct Record {
    pub area: Area,
    /// The row of the table: an operation, an object type, an algorithm...
    pub row: String,
    /// What is tried for that row.
    pub variant: String,
    /// The requests of the check, for the detail list.
    pub sent: String,
    pub config: Config,
    pub outcome: Outcome,
    /// Facts worth showing next to the outcome.
    pub notes: Vec<String>,
    /// Readable messages in order, labeled by attempt and cleanup.
    pub exchanges: Vec<Exchange>,
    /// What `recorded.rs` compares with what the comment of the check says.
    #[cfg(test)]
    pub seen: crate::recorded::Seen,
}

#[derive(Debug, Clone, Copy)]
pub enum Phase {
    Standard,
    StandardCleanup,
    Flexible,
    FlexibleCleanup,
}

#[derive(Debug, Clone)]
pub struct Exchange {
    pub phase: Phase,
    pub message: String,
    pub response: bool,
}

struct Trace {
    phase: Phase,
    exchanges: Vec<Exchange>,
}

fn reason_name(reason: Option<protocol::Enumerated<ResultReason>>) -> String {
    reason.map_or_else(|| "no Result Reason".into(), |reason| reason.to_string())
}

/// Whether an error of this kind is a failure to exchange the message: the
/// connection, TLS or HTTP. What arrived and is not KMIP
/// ([`ErrorKind::InvalidResponse`], a transport error in Rust's [`Error`]
/// when JSON or XML cannot be read) is a response that cannot be read, as
/// the other languages, which have only the kind, see it.
fn is_transport_failure(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Connection | ErrorKind::Timeout | ErrorKind::Tls | ErrorKind::Http
    )
}

fn classify(step: &str, error: Error, encoding: bool) -> Outcome {
    let step = step.to_string();
    // The other languages see the refusal itself.
    let error = match error {
        Error::Interrupted(of) => *of.error,
        error => error,
    };
    match error {
        Error::Server {
            reason, message, ..
        } => Outcome::Refused {
            step,
            reason: reason_name(reason),
            message: message.unwrap_or_default(),
        },
        // Nothing was sent: the version has no such thing.
        Error::InvalidRequest(protocol::Error::NotInVersion { what, version }) => {
            Outcome::NotInVersion(format!("{what} does not exist in KMIP {version}"))
        }
        error if is_transport_failure(error.kind()) => Outcome::Transport {
            step,
            error: error.to_string(),
        },
        // What it cannot do with what it has: a public key it cannot read.
        error if error.kind() == ErrorKind::Configuration => Outcome::Library {
            step,
            error: error.to_string(),
        },
        // Nothing was sent: the request cannot be written, as the other
        // languages tell by the kind.
        error if encoding || error.kind() == ErrorKind::InvalidRequest => Outcome::Library {
            step,
            error: format!("the request cannot be encoded: {error}"),
        },
        // The detail says where in the answer, and what was found.
        error => Outcome::Library {
            step,
            error: match error.detail() {
                Some(detail) => format!("the response cannot be read: {error} ({detail})"),
                None => format!("the response cannot be read: {error}"),
            },
        },
    }
}

/// A connection in one configuration, and what the checks did with it.
pub struct Session {
    pub config: Config,
    pub plan: Option<Arc<Plan>>,
    trace: Option<Arc<Mutex<Trace>>>,
    /// How the library behaves in the attempt that is running.
    way: Way,
    client: Option<Client>,
    /// How the check that is running reaches the server.
    reach: Reach,
    pub records: Vec<Record>,
    created: Vec<Identifier>,
    /// Users, groups and credentials (KMIP 3.0), destroyed after the rest.
    system: Vec<Identifier>,
    notes: Vec<String>,
    counter: u32,
    /// Whether the last check ran (`--suite` and `--only` skip some).
    ran: bool,
    /// The operations the server lists in *Query*, once asked: `None` inside
    /// if it does not say.
    operations: Option<Option<Vec<String>>>,
    /// Objects that could not be destroyed.
    pub left_behind: Vec<String>,
}

impl Session {
    pub fn new(config: Config) -> Session {
        Session {
            config,
            plan: None,
            trace: None,
            way: Way::Standard,
            client: None,
            reach: Reach::default(),
            records: Vec::new(),
            created: Vec::new(),
            system: Vec::new(),
            notes: Vec::new(),
            counter: 0,
            ran: false,
            operations: None,
            left_behind: Vec::new(),
        }
    }

    pub fn version(&self) -> Version {
        self.config.version
    }

    /// Whether the check is running the flexible way ([`Way::Flexible`]).
    pub fn flexible(&self) -> bool {
        self.way == Way::Flexible
    }

    /// Whether `--vendor` says the server is this product (`"cosmian"`).
    pub fn server_is(&self, product: &str) -> bool {
        options::vendor_is(product)
    }

    /// Another connection, that no check inherits.
    pub fn another_client(&self, way: Way) -> Result<Client, Error> {
        self.traced_builder(way, &Reach::default()).connect()
    }

    /// How this check connects, for one that wants a pool or says more of the
    /// connection.
    pub fn builder(&self) -> ClientBuilder {
        self.builder_to(&Reach::default())
    }

    /// The same, reaching the server as `reach` says.
    pub fn builder_to(&self, reach: &Reach) -> ClientBuilder {
        self.traced_builder(self.way, reach)
    }

    fn traced_builder(&self, way: Way, reach: &Reach) -> ClientBuilder {
        let builder = self
            .config
            .transport
            .builder(Some(self.config.version), way, reach);
        let Some(trace) = self.trace.clone() else {
            return builder;
        };
        builder.trace(Self::recorder(trace))
    }

    fn recorder(trace: Arc<Mutex<Trace>>) -> impl Fn(&Event) + Send + Sync + 'static {
        move |event| {
            let (message, response) = match event {
                Event::Request { message } => (message, false),
                Event::Response { message, .. } => (message, true),
                _ => return,
            };
            let mut trace = trace.lock().expect("trace lock");
            let phase = trace.phase;
            trace.exchanges.push(Exchange {
                phase,
                response,
                message: message.clone(),
            });
        }
    }

    fn phase(&self, phase: Phase) {
        if let Some(trace) = &self.trace {
            trace.lock().expect("trace lock").phase = phase;
        }
    }

    /// The client, connecting first if there is no connection.
    pub fn client(&mut self) -> Checked<&mut Client> {
        if self.client.is_none() {
            // A check that reaches the server in another way may fail to
            // connect without the server being out of reach.
            let step = if self.reach == Reach::default() {
                "connect"
            } else {
                "connect as the check asks"
            };
            let client = self
                .traced_builder(self.way, &self.reach)
                .connect()
                .map_err(|error| {
                    Fail(Outcome::Transport {
                        step: step.into(),
                        error: error.to_string(),
                    })
                })?;
            self.client = Some(client);
        }
        Ok(self.client.as_mut().expect("just connected"))
    }

    /// Sends the call `build` prepares. `step` names it in the outcome if it
    /// fails.
    pub fn go<O, F>(&mut self, step: &str, build: F) -> Checked<O::Response>
    where
        O: Operation,
        F: for<'c> FnOnce(&'c mut Client) -> Call<'c, O>,
    {
        let version = self.version();
        let client = self.client()?;
        let call = build(client);
        // Encoding first, apart from sending, tells a request the library
        // cannot write from a response it cannot read.
        if let Err(error) = call.request().encode(version) {
            return Err(Fail(classify(step, Error::InvalidRequest(error), true)));
        }
        let result = call.send();
        self.settle(step, result)
    }

    /// What a failed step of a check is, for the checks that talk to the
    /// client themselves (batches).
    pub fn fail(step: &str, error: Error) -> Fail {
        Fail(classify(step, error, false))
    }

    /// Sends a request built by hand.
    pub fn send<O: Operation>(&mut self, step: &str, request: &O) -> Checked<O::Response> {
        self.send_with(step, request, &CallOptions::new())
    }

    /// Sends a request built by hand, with settings of its own.
    pub fn send_with<O: Operation>(
        &mut self,
        step: &str,
        request: &O,
        options: &CallOptions,
    ) -> Checked<O::Response> {
        let version = self.version();
        if let Err(error) = request.encode(version) {
            return Err(Fail(classify(step, Error::InvalidRequest(error), true)));
        }
        let result = self.client()?.send_with(request, options);
        self.settle(step, result)
    }

    /// Sends a request built by hand and gives the payload of the response
    /// as the server sent it, unread (`Client::send_raw`), for the checks
    /// that must read a response the library rejects. The library keeps
    /// every attribute in it, whatever the way of the check says.
    pub fn send_raw<O: Operation>(&mut self, step: &str, request: &O) -> Checked<Ttlv> {
        let version = self.version();
        if let Err(error) = request.encode(version) {
            return Err(Fail(classify(step, Error::InvalidRequest(error), true)));
        }
        let result = self.client()?.send_raw(request, &CallOptions::new());
        self.settle(step, result)
    }

    fn settle<T>(&mut self, step: &str, result: Result<T, Error>) -> Checked<T> {
        result.map_err(|error| {
            if is_transport_failure(error.kind()) {
                // The connection may be unusable: the next request opens
                // another.
                self.client = None;
            }
            Fail(classify(step, error, false))
        })
    }

    /// Sends every request from now on with `credential` too, on a new
    /// connection that the next check does not inherit.
    pub fn with_credential(&mut self, credential: Credential) -> Checked {
        self.client = None;
        self.client()?.add_credential(credential);
        Ok(())
    }

    /// The result of a request a check sent on the client itself, to read
    /// the server's refusal: as the other requests, a failure of the
    /// transport makes the next request open another connection.
    pub fn keep<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if let Err(error) = &result
            && is_transport_failure(error.kind())
        {
            self.client = None;
        }
        result
    }

    /// Forgets the connection, so that the next request opens a clean one.
    pub fn reconnect(&mut self) {
        self.client = None;
    }

    /// Reaches the server as `reach` says until the check ends, on a new
    /// connection.
    pub fn reach(&mut self, reach: Reach) {
        self.reach = reach;
        self.client = None;
    }

    /// Back to the options of the run, after a check that changed them.
    fn reach_as_the_run(&mut self) {
        if self.reach != Reach::default() {
            self.reach = Reach::default();
            self.client = None;
        }
    }

    /// A name no other object of this run has.
    pub fn name(&mut self) -> String {
        self.counter += 1;
        format!(
            "kmipkit-interop-{}-{}-{}",
            std::process::id(),
            self.config.label().replace([' ', '/', '.'], ""),
            self.counter
        )
    }

    /// Remembers an object to destroy when the check ends.
    pub fn track(&mut self, id: &Identifier) {
        self.created.push(id.clone());
    }

    /// Remembers a user, a group or a credential to remove when the check
    /// ends. The standard does not say that *Destroy* does it, so where it
    /// is refused *Obliterate* is tried; one that neither removes is
    /// reported as left on the server, because it may let somebody in.
    pub fn track_system(&mut self, id: &Identifier) {
        self.system.push(id.clone());
    }

    /// Says that the server may have something, by a name: nothing is done to
    /// it, since what has that name was not seen.
    pub fn leave(&mut self, name: &str) {
        self.left_behind.push(name.into());
    }

    /// Adds a fact to the record of the running check.
    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    /// Runs one check and records its outcome; whatever it created is
    /// destroyed afterwards.
    ///
    /// The check is tried the standard way. If it does not pass, it is
    /// tried again the flexible way, from the start and on a new
    /// connection: passing either way is passing (the record says which),
    /// and only failing both is failing. Then the record is the flexible
    /// way's, the furthest the check got (the server could read what it was
    /// sent), and the standard way's failure is a note if it was another.
    #[track_caller]
    pub fn check(
        &mut self,
        area: Area,
        row: &str,
        variant: &str,
        sent: &str,
        body: impl Fn(&mut Session) -> Checked,
    ) {
        self.check_if(area, row, variant, sent, &[], body);
    }

    /// A check that cannot be done without some `needs`, each an option of
    /// the run (`--to-host`) or an operation of the server (`Re-key`). If one
    /// is not there it is not run, and the record says which.
    #[track_caller]
    pub fn check_if(
        &mut self,
        area: Area,
        row: &str,
        variant: &str,
        sent: &str,
        needs: &[&str],
        body: impl Fn(&mut Session) -> Checked,
    ) {
        self.ran = options::asks(area, row)
            && self
                .plan
                .as_ref()
                .is_none_or(|plan| plan.selects(area, row, variant, self.config));
        if !self.ran {
            return;
        }
        if let Some(why) = self.lacks(needs) {
            self.not_run(area, row, variant, sent, why);
            return;
        }
        self.notes.clear();
        if self.plan.is_some() {
            let trace = Arc::new(Mutex::new(Trace {
                phase: Phase::Standard,
                exchanges: Vec::new(),
            }));
            if let Some(client) = &mut self.client {
                client.set_trace(Self::recorder(trace.clone()));
            }
            self.trace = Some(trace);
        }
        let left = self.left_behind.len();
        #[cfg(test)]
        let begun = crate::recorded::begin();
        let mut outcome = match body(self) {
            Ok(()) => Outcome::Pass,
            Err(Fail(outcome)) => outcome,
        };
        #[cfg(test)]
        let seen = crate::recorded::end(&begun, std::panic::Location::caller());
        self.reach_as_the_run();
        // What the standard does not have in this version, no option adds; nor
        // what the server lacks.
        // Nor what was left other than it was: a second time would take it for
        // what there was.
        if !outcome.is_pass() && outcome.counts() && self.left_behind.len() == left {
            self.phase(Phase::StandardCleanup);
            self.clean_up();
            self.notes.clear();
            self.way = Way::Flexible;
            self.client = None;
            self.phase(Phase::Flexible);
            let flexible = body(self);
            self.reach_as_the_run();
            match flexible {
                Ok(()) => outcome = Outcome::Flexible(Box::new(outcome)),
                Err(Fail(flexible)) => {
                    if flexible != outcome {
                        self.notes.push(format!("the standard way: {outcome}"));
                    }
                    outcome = flexible;
                }
            }
            self.phase(Phase::FlexibleCleanup);
            self.clean_up();
            self.way = Way::Standard;
            self.client = None;
        }
        if option("verbose").is_some() || !outcome.is_pass() {
            println!("[{}] {row} / {variant}: {outcome}", self.config.label());
        }
        self.phase(Phase::StandardCleanup);
        self.clean_up();
        let exchanges = self.trace.take().map_or_else(Vec::new, |trace| {
            std::mem::take(&mut trace.lock().expect("trace lock").exchanges)
        });
        if self.plan.is_some()
            && let Some(client) = &mut self.client
        {
            client.clear_trace();
        }
        self.records.push(Record {
            area,
            row: row.into(),
            variant: variant.into(),
            sent: sent.into(),
            config: self.config,
            outcome,
            notes: std::mem::take(&mut self.notes),
            exchanges,
            #[cfg(test)]
            seen,
        });
    }

    /// A check that is tried one way only: no option of the library changes what
    /// it measures, and a second time could find another thing.
    #[track_caller]
    pub fn check_once(
        &mut self,
        area: Area,
        row: &str,
        variant: &str,
        sent: &str,
        needs: &[&str],
        body: impl Fn(&mut Session) -> Checked,
    ) {
        let first: RefCell<Option<(Fail, Vec<String>)>> = RefCell::default();
        self.check_if(area, row, variant, sent, needs, |s| {
            if let Some((outcome, notes)) = first.take() {
                s.notes = notes;
                return Err(outcome);
            }
            body(s).inspect_err(|outcome| {
                *first.borrow_mut() = Some((outcome.clone(), s.notes.clone()));
            })
        });
    }

    /// Records that a check was not run, and why.
    #[track_caller]
    pub fn not_run(
        &mut self,
        area: Area,
        row: &str,
        variant: &str,
        sent: &str,
        why: impl Into<String>,
    ) {
        self.ran = options::asks(area, row)
            && self
                .plan
                .as_ref()
                .is_none_or(|plan| plan.selects(area, row, variant, self.config));
        if !self.ran {
            return;
        }
        let outcome = Outcome::NotRun(why.into());
        println!("[{}] {row} / {variant}: {outcome}", self.config.label());
        self.records.push(Record {
            area,
            row: row.into(),
            variant: variant.into(),
            sent: sent.into(),
            config: self.config,
            outcome,
            notes: Vec::new(),
            exchanges: Vec::new(),
            #[cfg(test)]
            seen: crate::recorded::Seen::nothing(),
        });
    }

    /// What is not there of what a check needs, as a sentence: the options
    /// first, since whoever runs this can give them.
    fn lacks(&mut self, needs: &[&str]) -> Option<String> {
        let missing = |need: &&&str| {
            need.strip_prefix("--")
                .is_some_and(|name| option(name).is_none())
        };
        let options: Vec<&str> = needs.iter().filter(missing).copied().collect();
        if !options.is_empty() {
            return Some(format!("needs {}", options.join(" and ")));
        }
        let mut operations = needs.iter().filter(|need| !need.starts_with("--"));
        let first = operations.next()?;
        let listed = self.listed_operations()?;
        let missing: Vec<&str> = std::iter::once(first)
            .chain(operations)
            .filter(|name| !listed.iter().any(|listed| listed == *name))
            .copied()
            .collect();
        (!missing.is_empty())
            .then(|| format!("the server has no {}, as Query says", missing.join(", no ")))
    }

    /// The operations of *Query*, by their names in KMIP; `None` if the
    /// server does not say, and then everything is tried.
    fn listed_operations(&mut self) -> Option<Vec<String>> {
        if self.operations.is_none() {
            let answer = self
                .config
                .connect(Way::Flexible, &Reach::default())
                .and_then(|mut client| client.query([QueryFunction::QueryOperations]).send());
            let listed = answer.ok().map(|answer| {
                let names = answer.operations.iter().map(ToString::to_string);
                names.collect::<Vec<String>>()
            });
            self.operations = Some(listed.filter(|listed| !listed.is_empty()));
        }
        self.operations.clone().flatten()
    }

    /// Records, for another row, the outcome the last check had: one
    /// exchange can be the evidence for two tables.
    pub fn also(&mut self, area: Area, row: &str) {
        if !self.ran
            || !SUITES
                .iter()
                .any(|suite| asks_in(suite.key, table(area), row))
        {
            return;
        }
        let last = self.records.last().expect("a check ran").clone();
        self.records.push(Record {
            area,
            row: row.into(),
            ..last
        });
    }

    /// Destroys the objects of the check that just ended, whatever state
    /// they are in.
    fn clean_up(&mut self) {
        let created = std::mem::take(&mut self.created);
        let system = std::mem::take(&mut self.system);
        if created.is_empty() && system.is_empty() {
            return;
        }
        // A check may have left credentials on the connection, or broken it.
        if self.client.is_none() && self.client().is_err() {
            self.left_behind
                .extend(created.iter().chain(&system).map(ToString::to_string));
            return;
        }
        let client = self.client.as_mut().expect("connected");
        match destroy(client, &created) {
            Ok(left) => self.left_behind.extend(left),
            Err(left) => {
                self.left_behind.extend(left);
                self.left_behind
                    .extend(system.iter().map(ToString::to_string));
                self.client = None;
                return;
            }
        }
        // The last one made first: a user before its credential.
        for id in system.iter().rev() {
            if client.destroy(id).send().is_err() && client.obliterate(id).send().is_err() {
                self.left_behind.push(id.to_string());
            }
        }
    }
}

/// Destroys what a check made in the server of `client`, the last one first
/// and whatever state it is in, and gives what it still has; an error if the
/// connection was lost before the end.
pub fn destroy(client: &mut Client, made: &[Identifier]) -> Result<Vec<String>, Vec<String>> {
    let mut left = Vec::new();
    for (i, id) in made.iter().enumerate().rev() {
        let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
        // Only an active object needs revoking; the result does not matter.
        let _ = client.revoke(id, reason).send();
        let mut destroyed = client.destroy(id).send();
        // An archived object is not destroyed until it is recovered.
        if matches!(destroyed, Err(Error::Server { .. })) && client.recover(id).send().is_ok() {
            destroyed = client.destroy(id).send();
        }
        match destroyed {
            Ok(_) => {}
            // Some servers still answer for the record of what they destroyed.
            Err(error) if is_not_there(&error) => {}
            // Destroyed already, with its key pair or by the check, or refused
            // and still there.
            Err(Error::Server { .. }) => {
                if exists(client, id) {
                    left.push(id.to_string());
                }
            }
            Err(_) => {
                // Nor were the ones before it destroyed.
                left.extend(made[..=i].iter().map(ToString::to_string));
                return Err(left);
            }
        }
    }
    Ok(left)
}

/// Whether the server still has an object it did not destroy: it answers
/// for it with a *State* other than the destroyed ones, or does not say that
/// it has it no more.
fn exists(client: &mut Client, id: &Identifier) -> bool {
    match client.get_attributes(id).attribute(Tag::State).send() {
        Ok(answer) => !answer.attributes.iter().any(|attribute| {
            matches!(attribute, Attribute::State(state)
                if *state == State::Destroyed || *state == State::DestroyedCompromised)
        }),
        Err(error) => !is_not_there(&error),
    }
}

/// Whether a server says with this error that it does not have the object.
fn is_not_there(error: &Error) -> bool {
    matches!(error, Error::Server { reason: Some(reason), .. }
        if [
            ResultReason::ItemNotFound,
            ResultReason::ObjectNotFound,
            ResultReason::ObjectDestroyed,
        ]
        .iter()
        .any(|gone| *reason == *gone))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kmipkit::spec::{Enumeration, Operation};
    use kmipkit::transport;
    use kmipkit::ttlv::Value;

    fn session() -> Session {
        Session::new(Config {
            version: Version::V2_1,
            transport: Transport::JsonHttps,
        })
    }

    fn refused() -> Fail {
        Fail(Outcome::Refused {
            step: "Create".into(),
            reason: "Invalid Message".into(),
            message: "a mask by name".into(),
        })
    }

    /// A connection that is lost with the first request.
    struct Lost;

    impl transport::Transport for Lost {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Err(transport::Error::Io(
                std::io::ErrorKind::ConnectionReset.into(),
            ))
        }
    }

    #[test]
    fn every_object_not_destroyed_is_reported() {
        let mut s = session();
        s.client = Some(Client::over(Lost, Version::V2_1));
        s.track(&"first".into());
        s.track(&"second".into());
        s.track_system(&"a user".into());
        s.clean_up();
        assert_eq!(s.left_behind, ["first", "second", "a user"]);
    }

    /// A server that destroys nothing, and answers that its objects are in
    /// this state; with none, it does not answer that either.
    struct Keeps(Option<State>);

    impl transport::Transport for Keeps {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            let request = kmipkit::ttlv::decode(request).unwrap();
            let operation = request
                .child(Tag::BatchItem)
                .and_then(|item| item.child(Tag::Operation))
                .unwrap()
                .clone();
            let reads = operation.value == Value::Enumeration(Operation::GetAttributes.value());
            let answer = if let Some(state) = self.0.filter(|_| reads) {
                let state = Ttlv::new(Tag::State, Value::Enumeration(state.value()));
                vec![
                    Ttlv::new(Tag::ResultStatus, Value::Enumeration(0)),
                    Ttlv::structure(
                        Tag::ResponsePayload,
                        vec![
                            Ttlv::new(Tag::UniqueIdentifier, Value::TextString("key".into())),
                            Ttlv::structure(Tag::Attributes, vec![state]),
                        ],
                    ),
                ]
            } else {
                let denied = ResultReason::PermissionDenied.value();
                vec![
                    Ttlv::new(Tag::ResultStatus, Value::Enumeration(1)),
                    Ttlv::new(Tag::ResultReason, Value::Enumeration(denied)),
                ]
            };
            let version = vec![
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(2)),
                Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(1)),
            ];
            let header = vec![
                Ttlv::structure(Tag::ProtocolVersion, version),
                Ttlv::new(Tag::TimeStamp, Value::DateTime(0)),
                Ttlv::new(Tag::BatchCount, Value::Integer(1)),
            ];
            let message = Ttlv::structure(
                Tag::ResponseMessage,
                vec![
                    Ttlv::structure(Tag::ResponseHeader, header),
                    Ttlv::structure(Tag::BatchItem, [vec![operation], answer].concat()),
                ],
            );
            Ok(kmipkit::ttlv::encode(&message).unwrap())
        }
    }

    #[test]
    fn an_object_the_server_refuses_to_destroy_is_reported() {
        for (state, left) in [
            (Some(State::Active), 1),
            (Some(State::Destroyed), 0),
            (None, 1),
        ] {
            let mut s = session();
            s.client = Some(Client::over(Keeps(state), Version::V2_1));
            s.track(&"key".into());
            s.clean_up();
            assert_eq!(s.left_behind.len(), left, "{state:?}");
        }
    }

    #[test]
    fn when_both_ways_fail_the_flexible_way_is_recorded() {
        let mut s = session();
        s.check(Area::Operation, "Certify", "a variant", "sent", |s| {
            if s.flexible() {
                s.note("what the server answered");
                Err(Fail::wrong("the subject name is not found"))
            } else {
                s.note("a note of the standard way");
                Err(refused())
            }
        });
        let record = &s.records[0];
        assert_eq!(
            record.outcome,
            Outcome::Wrong("the subject name is not found".into())
        );
        assert_eq!(
            record.notes,
            [
                "what the server answered",
                "the standard way: server refuses Create: Invalid Message: a mask by name",
            ]
        );
    }

    #[test]
    fn when_both_ways_fail_the_same_there_is_no_note() {
        let mut s = session();
        s.check(Area::Operation, "Archive", "a variant", "sent", |_| {
            Err(refused())
        });
        assert_eq!(s.records[0].outcome, refused().0);
        assert!(s.records[0].notes.is_empty());
    }

    #[test]
    fn passing_only_the_flexible_way_keeps_the_standard_way() {
        let mut s = session();
        s.check(Area::Operation, "Create", "a variant", "sent", |s| {
            if s.flexible() { Ok(()) } else { Err(refused()) }
        });
        assert_eq!(
            s.records[0].outcome,
            Outcome::Flexible(Box::new(refused().0))
        );
    }

    /// The other languages have only the kind of an error: a response
    /// that is not KMIP is one that cannot be read, in all of them.
    #[test]
    fn errors_are_classified_by_their_kind() {
        let unreadable = Error::DecodeText {
            encoding: transport::Encoding::Json,
            error: kmipkit::codec::Error::new("ResponseMessage", "x"),
            answer: None,
        };
        assert_eq!(unreadable.kind(), ErrorKind::InvalidResponse);
        assert_eq!(
            classify("Get", unreadable, false).to_string(),
            "library error at Get: the response cannot be read: KMIPKit: the server's \
             answer is not KMIP in JSON: x (ResponseMessage: x)"
        );
        // A request XML cannot hold is one the library cannot write.
        let unwritten = Error::Transport(transport::Error::Encoding("U+0001".into()));
        assert_eq!(
            classify("Get", unwritten, false).to_string(),
            "library error at Get: the request cannot be encoded: KMIPKit: the message cannot be \
             written: U+0001"
        );
        let lost = Error::Transport(transport::Error::Io(
            std::io::ErrorKind::ConnectionReset.into(),
        ));
        assert_eq!(classify("Get", lost, false).kind(), "transport error");
        let status = Error::Transport(transport::Error::Http("404".into()));
        assert_eq!(classify("Get", status, false).kind(), "transport error");
        let unread = Error::Key("the public key is none".into());
        assert_eq!(
            classify("SigningKey", unread, false).to_string(),
            "library error at SigningKey: KMIPKit: the public key is none"
        );
    }

    #[test]
    fn a_refusal_for_a_constraint_says_whose_it_is() {
        let refused = |reason: &str| {
            let outcome = Outcome::Refused {
                step: "Create".into(),
                reason: reason.into(),
                message: "no".into(),
            };
            outcome.to_string()
        };
        let violation = reason_name(Some(ResultReason::ConstraintViolation.into()));
        assert!(
            refused(&violation)
                .ends_with("(a constraint set in the server, and not a fault of it)")
        );
        assert_eq!(
            refused("Invalid Field"),
            "server refuses Create: Invalid Field: no"
        );
    }
}
