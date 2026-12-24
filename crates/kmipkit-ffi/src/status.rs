//! How a call says it failed: a status every function returns, and an
//! error object with the details for whoever wants them.

use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;

use kmipkit::profiles::{self, LoadError};
use kmipkit::spec::{Enumeration, ResultStatus};
use kmipkit::transport::Encoding;
use kmipkit::{Error, ErrorKind, Origin, Secret, protocol, transport};

use crate::memory::{self, kmip_bytes, kmip_list};

/// What a function returns: `0` if it worked, the number of an
/// [`ErrorKind`] if the library failed, or one of the two numbers below.
pub type kmip_status = u32;

/// The call worked.
pub const KMIP_STATUS_OK: u32 = 0;
/// The caller gave something the ABI cannot use: a null pointer where one
/// is required, text that is not UTF-8, a number that names nothing.
pub const KMIP_STATUS_INVALID_ARGUMENT: u32 = 100;
/// The library could not do its part: it panicked, which is a defect, and
/// nothing is known about what was sent; or the system refused it a thread,
/// and nothing was sent (`kmip_error_nothing_was_sent`).
pub const KMIP_STATUS_INTERNAL: u32 = 101;

/// Where an error comes from (`kmip_error_origin`): the library, with no
/// KMIP answer to act on. Its own refusal, its settings, the network, TLS,
/// a timeout, an answer that is not valid KMIP, and the mistakes of the
/// caller (`KMIP_STATUS_INVALID_ARGUMENT`) and of the library
/// (`KMIP_STATUS_INTERNAL`). Its message starts with `KMIPKit: `.
pub const KMIP_ORIGIN_LIBRARY: u32 = 1;
/// Where an error comes from: a KMIP answer of the server that is not a
/// success (`KMIP_STATUS_SERVER`, `KMIP_STATUS_PENDING`,
/// `KMIP_STATUS_NOT_PERFORMED`). Its message starts with `KMIP server: `.
pub const KMIP_ORIGIN_SERVER: u32 = 2;

/// The details of a failure. Freed with `kmip_error_free`.
#[derive(Clone)]
pub struct kmip_error {
    status: kmip_status,
    message: CString,
    hint: Option<CString>,
    detail: Option<CString>,
    result_status: u32,
    result_reason: u32,
    server_message: Option<CString>,
    correlation_value: Vec<u8>,
    nothing_was_sent: bool,
    connection_failure: bool,
    not_in_version: bool,
    /// The start of an answer that could not be read, if the call kept it.
    unread_answer: Option<Unread>,
    /// The details that are values, if the failure has any. Shared by the
    /// copies of the error: its pointers point to what it keeps itself.
    fields: Option<Arc<Fields>>,
}

/// What an error knows as values, apart from its text: null, empty or 0
/// where the failure has no such detail. The library makes it, and it
/// belongs to the error; a later release may add fields at its end.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_error_values {
    /// `sizeof(kmip_error_values)` of the library that made it: a field that
    /// does not fit in it is not there.
    pub size: usize,
    /// The answer is about another object (`KMIP_IDENTIFIER_CHECK_*`): the
    /// identifier the request named, or those the earlier requests of its
    /// batch were answered with, separated by `, `.
    pub requested_identifier: *const c_char,
    /// The identifier the answer carries.
    pub answered_identifier: *const c_char,
    /// The tags of the attributes of the answer that are not as KMIP defines
    /// them (`KMIP_UNREADABLE_ATTRIBUTES_*`).
    pub unreadable_attributes: kmip_list<u32>,
    /// No version of KMIP in common: those the server offered, as `"1.4"`.
    pub server_versions: kmip_list<*const c_char>,
    /// Every connection of the pool was in use: how long the call waited, in
    /// milliseconds. Negative for any other failure.
    pub waited_ms: i64,
    /// The version of the product the client was told it talks to lacks
    /// something of the request: the name of the vendor's tag or value.
    pub vendor_item: *const c_char,
    /// The vendor's product.
    pub product: *const c_char,
    /// The version of the product: `"5.30.0"`.
    pub product_version: *const c_char,
    /// A profile was refused: its file, if it was read from one.
    pub profile_file: *const c_char,
    /// The line, from 1; 0 when it is about the whole profile.
    pub profile_line: usize,
    /// The column, from 1; 0 with no line.
    pub profile_column: usize,
    /// The key the problem is in: `"settings[2].value"`.
    pub profile_key: *const c_char,
}

/// A `kmip_error_values` and what its pointers point to.
struct Fields {
    c: kmip_error_values,
    _texts: Vec<CString>,
    _versions: Vec<*const c_char>,
    _tags: Vec<u32>,
}

// SAFETY: the pointers are to what the same value keeps, which nothing
// changes after it is made.
unsafe impl Send for Fields {}
// SAFETY: as above.
unsafe impl Sync for Fields {}

/// The texts of a `kmip_error_values` while it is made. A `CString` keeps its
/// text apart, so the pointers stay good when the vector grows.
#[derive(Default)]
struct Texts(Vec<CString>);

impl Texts {
    fn keep(&mut self, text: &str) -> *const c_char {
        let text = memory::c_string(text);
        let pointer = text.as_ptr();
        self.0.push(text);
        pointer
    }

    /// Null for a text that is not there.
    fn keep_some(&mut self, text: &str) -> *const c_char {
        if text.is_empty() {
            ptr::null()
        } else {
            self.keep(text)
        }
    }
}

const NO_FIELDS: kmip_error_values = kmip_error_values {
    size: size_of::<kmip_error_values>(),
    requested_identifier: ptr::null(),
    answered_identifier: ptr::null(),
    unreadable_attributes: kmip_list {
        items: ptr::null(),
        count: 0,
    },
    server_versions: kmip_list {
        items: ptr::null(),
        count: 0,
    },
    waited_ms: -1,
    vendor_item: ptr::null(),
    product: ptr::null(),
    product_version: ptr::null(),
    profile_file: ptr::null(),
    profile_line: 0,
    profile_column: 0,
    profile_key: ptr::null(),
};

impl Fields {
    fn of(error: &Error) -> Option<Arc<Fields>> {
        let mut texts = Texts::default();
        let (mut tags, mut versions) = (Vec::new(), Vec::new());
        let mut c = NO_FIELDS;
        match error {
            Error::IdentifierMismatch {
                requested,
                answered,
            } => {
                c.requested_identifier = texts.keep(requested);
                c.answered_identifier = texts.keep(answered);
            }
            Error::UnreadableAttributes { attributes, .. } => {
                tags = attributes.iter().map(|tag| tag.raw()).collect();
                c.unreadable_attributes = kmip_list {
                    items: tags.as_ptr(),
                    count: tags.len(),
                };
            }
            Error::NoCommonVersion { server } => {
                versions = server
                    .iter()
                    .map(|version| texts.keep(&format!("{}.{}", version.major, version.minor)))
                    .collect();
                c.server_versions = kmip_list {
                    items: versions.as_ptr(),
                    count: versions.len(),
                };
            }
            Error::PoolTimeout { waited } => {
                c.waited_ms = i64::try_from(waited.as_millis()).unwrap_or(i64::MAX);
            }
            Error::NotInProduct {
                what,
                product,
                version,
            } => {
                c.vendor_item = texts.keep(what);
                c.product = texts.keep(product);
                c.product_version = texts.keep(&version.to_string());
            }
            _ => return None,
        }
        Some(Arc::new(Fields {
            c,
            _texts: texts.0,
            _versions: versions,
            _tags: tags,
        }))
    }

    fn of_profile(error: &LoadError) -> Arc<Fields> {
        let mut texts = Texts::default();
        let c = kmip_error_values {
            profile_file: texts.keep_some(error.file.as_deref().unwrap_or_default()),
            profile_line: error.line,
            profile_column: error.column,
            profile_key: texts.keep_some(&error.key),
            ..NO_FIELDS
        };
        Arc::new(Fields {
            c,
            _texts: texts.0,
            _versions: Vec::new(),
            _tags: Vec::new(),
        })
    }
}

/// What a `kmip_error` holds of an answer that could not be read: erased
/// when the error is freed, as everything that may be secret.
#[derive(Clone)]
struct Unread {
    bytes: Secret<Vec<u8>>,
    /// The text of `UnreadAnswer::text`, with a zero byte at its end.
    text: Secret<Vec<u8>>,
    length: usize,
    encoding: u32,
}

/// Why a call of the ABI failed, before it is given to C.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The caller's mistake.
    Argument(String),
    /// The caller's mistake, with what to do instead: its message and its
    /// hint, in the words of KMIP, which every language shares.
    Hinted(String, String),
    /// The library's answer.
    Library(Error),
    /// A profile that was refused, and where in it.
    Profile(LoadError),
    /// The system refused what the library needs to start: nothing was sent.
    #[cfg(any(feature = "async", feature = "probe"))]
    System(String),
    /// The library panicked: a defect. What `guard` reports for a panic it
    /// catches, for a place that learns of the panic after it was caught.
    Panicked,
}

impl Failure {
    pub(crate) fn argument(message: impl Into<String>) -> Failure {
        Failure::Argument(message.into())
    }

    /// A mistake of the caller with a hint: what to do instead.
    pub(crate) fn argument_with_hint(
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Failure {
        Failure::Hinted(message.into(), hint.into())
    }

    /// Names the field of the C structure the failure is about.
    pub(crate) fn at(self, field: &str) -> Failure {
        match self {
            Failure::Argument(message) => Failure::Argument(format!("{field}: {message}")),
            Failure::Hinted(message, hint) => Failure::Hinted(format!("{field}: {message}"), hint),
            library => library,
        }
    }

    fn into_error(self) -> kmip_error {
        match self {
            Failure::Argument(message) => kmip_error::plain(KMIP_STATUS_INVALID_ARGUMENT, &message),
            Failure::Hinted(message, hint) => {
                let mut details = kmip_error::plain(KMIP_STATUS_INVALID_ARGUMENT, &message);
                details.hint = Some(memory::c_string(&hint));
                details
            }
            Failure::Library(error) => kmip_error::of(&error),
            Failure::Profile(error) => {
                let mut details =
                    kmip_error::plain(KMIP_STATUS_INVALID_ARGUMENT, &error.to_string());
                details.fields = Some(Fields::of_profile(&error));
                details
            }
            #[cfg(any(feature = "async", feature = "probe"))]
            Failure::System(message) => {
                let mut details = kmip_error::plain(KMIP_STATUS_INTERNAL, &message);
                details.nothing_was_sent = true;
                details
            }
            Failure::Panicked => kmip_error::plain(KMIP_STATUS_INTERNAL, PANICKED),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        Failure::Library(error)
    }
}

/// A failure of a listener or of a connection a server opened: what the
/// client sends goes through `kmipkit::Client`, whose errors come here
/// already as `Error`. A request of the server that is not KMIP in its JSON
/// or XML stays the transport's error, as `Client::serve` keeps it.
/// A profile that cannot be used is the caller's mistake.
impl From<profiles::Error> for Failure {
    fn from(error: profiles::Error) -> Failure {
        match error {
            profiles::Error::Load(error) => Failure::Profile(error),
            error => Failure::argument(error.to_string()),
        }
    }
}

impl From<transport::Error> for Failure {
    fn from(error: transport::Error) -> Failure {
        Failure::Library(Error::Transport(error))
    }
}

/// A structure the caller built that the protocol does not accept.
impl From<protocol::Error> for Failure {
    fn from(error: protocol::Error) -> Failure {
        Failure::Library(Error::InvalidRequest(error))
    }
}

impl kmip_error {
    /// An error of the ABI itself, whose message is said here: it starts
    /// with `KMIPKit: `, as every error of the library does.
    fn plain(status: kmip_status, message: &str) -> kmip_error {
        let mut details = kmip_error::of_text(status, &format!("KMIPKit: {message}"));
        details.nothing_was_sent = status == KMIP_STATUS_INVALID_ARGUMENT;
        details
    }

    /// An error with this message as it is.
    fn of_text(status: kmip_status, message: &str) -> kmip_error {
        kmip_error {
            status,
            message: memory::c_string(message),
            hint: None,
            detail: None,
            result_status: 0,
            result_reason: 0,
            server_message: None,
            correlation_value: Vec::new(),
            nothing_was_sent: false,
            connection_failure: false,
            not_in_version: false,
            unread_answer: None,
            fields: None,
        }
    }

    pub(crate) fn of(error: &Error) -> kmip_error {
        let kind = error.kind();
        let mut details = kmip_error::of_text(kind.code(), &error.to_string());
        details.hint = error.hint().map(|hint| memory::c_string(&in_c(&hint)));
        details.detail = error.detail().map(|detail| memory::c_string(&detail));
        details.nothing_was_sent = error.nothing_was_sent();
        details.connection_failure = error.is_connection_failure();
        details.not_in_version = matches!(
            error.cause(),
            Error::InvalidRequest(protocol::Error::NotInVersion { .. })
        );
        match error.cause() {
            Error::Server {
                status,
                reason,
                message,
                ..
            } => {
                details.result_status = status.value();
                details.result_reason = reason.map_or(0, |reason| reason.value());
                details.server_message = message.as_deref().map(memory::c_string);
            }
            Error::Pending(correlation_value) => {
                details.result_status = ResultStatus::OperationPending.value();
                details.correlation_value = correlation_value.clone();
            }
            _ => {}
        }
        details.fields = Fields::of(error.cause());
        details.unread_answer = error.unread_answer().map(|answer| {
            let text = answer.text();
            // Written once at its final size: a buffer that grows leaves
            // copies behind. A zero byte in the text ends it early, which
            // is all a C string can do.
            // The buffer moves into the Secret as it is, without a copy.
            let mut bytes = Vec::with_capacity(text.len() + 1);
            bytes.extend_from_slice(text.as_bytes());
            bytes.push(0);
            let terminated = Secret::new(bytes);
            Unread {
                bytes: Secret::from(answer.bytes()),
                text: terminated,
                length: answer.length(),
                encoding: match answer.encoding() {
                    Encoding::Json => crate::item::KMIP_ENCODING_JSON,
                    Encoding::Xml => crate::item::KMIP_ENCODING_XML,
                    _ => crate::item::KMIP_ENCODING_TTLV,
                },
            }
        });
        details
    }
}

/// What the library's hints call by its Rust name, and what the header
/// calls it. The longer names come first: one may contain another.
const NAMES_IN_C: [(&str, &str); 49] = [
    ("`Envelope::accept`", "`kmip_envelope_accept`"),
    (
        "`.keep_unread_answer(bytes)`",
        "`keep_unread_answer` in `kmip_options` or `kmip_call`",
    ),
    (
        "`.identifier_check(IdentifierCheck::Off)`",
        "`identifier_check = KMIP_IDENTIFIER_CHECK_OFF` in `kmip_options` or `kmip_call`",
    ),
    ("`Error::unread_answer`", "`kmip_error_unread_answer`"),
    (
        "`.mask_names(MaskNames::Number)`",
        "`mask_names = KMIP_MASK_NAMES_NUMBER` in `kmip_options` or `kmip_call`",
    ),
    (
        "`ClientBuilder::profile`",
        "`profile_product` and `profile_version` of `kmip_options`",
    ),
    (
        "`.unreadable_attributes(UnreadableAttributes::Keep)`",
        "`unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` in `kmip_options`",
    ),
    (
        "`.enumeration_names(EnumerationNames::Hexadecimal)`",
        "`enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL` in `kmip_options` or `kmip_call`",
    ),
    (
        "`client.query([QueryFunction::QueryOperations])`",
        "`kmip_query` with `KMIP_QUERY_FUNCTION_QUERY_OPERATIONS`",
    ),
    ("`client.detect_profile()`", "`kmip_profile_detect`"),
    ("`client.locate()`", "`kmip_locate`"),
    ("`client.get_attributes()`", "`kmip_get_attributes`"),
    ("`client.export()`", "`kmip_export`"),
    ("`client.revoke()`", "`kmip_revoke`"),
    ("`client.retire()`", "`kmip_retire`"),
    (
        "`cosmian::CertificateAttributes`",
        "`kmip_item_cosmian_certificate_attributes`",
    ),
    ("`.attribute(...)`", "`kmip_attributes_add_item`"),
    ("`Client::send_raw`", "`kmip_send_raw`"),
    ("`Client::version`", "`kmip_client_version`"),
    ("`Client::poll`", "`kmip_poll`"),
    (
        "`ClientBuilder::credential`",
        "`kmip_client_add_credential`",
    ),
    ("`ClientBuilder::encoding`", "`kmip_options.encoding`"),
    ("`ClientBuilder::https_path`", "`kmip_options.https_path`"),
    ("`ClientBuilder::https`", "`kmip_options.https`"),
    ("`ClientBuilder::pool_wait`", "`kmip_options.pool_wait_ms`"),
    ("`ClientBuilder::port`", "`kmip_options.port`"),
    (
        "`ClientBuilder::exchange_timeout`",
        "`kmip_options.exchange_timeout_ms`",
    ),
    (
        "`ClientBuilder::request_hook`",
        "`kmip_options.request_hook`",
    ),
    ("`ClientBuilder::retry`", "`kmip_options.retry`"),
    ("`ClientBuilder::trace`", "`kmip_options.trace`"),
    ("`ClientBuilder::vendor`", "`kmip_options.vendors`"),
    ("`ClientBuilder::versions`", "`kmip_options.versions`"),
    ("`ClientBuilder::version`", "`kmip_options.versions`"),
    (
        "`TlsConfig::identity_files`",
        "`certificate_file` and `key_file` of `kmip_options`",
    ),
    ("`TlsConfig::timeout`", "`kmip_options.timeout_ms`"),
    (
        "`TlsConfig::key_passphrase`",
        "`kmip_options.key_passphrase`",
    ),
    (
        "`ListenerConfig::key_passphrase`",
        "`kmip_listener_options.key_passphrase`",
    ),
    (
        "`ListenerConfig::accept_timeout`",
        "`kmip_listener_options.accept_timeout_ms`",
    ),
    (
        "`ListenerConfig::message_timeout`",
        "`kmip_listener_options.message_timeout_ms`",
    ),
    ("`Listener::close`", "`kmip_listener_close`"),
    ("`Closer::close`", "`kmip_connection_close`"),
    ("`TlsConfig`", "`kmip_options`"),
    ("`identity_files`", "`certificate_file` and `key_file`"),
    ("`max_delay`", "`max_delay_ms`"),
    ("`kmipkit::vendors`", "`kmip_options.vendors`"),
    ("`unread_attributes`", "`unread_attributes`"),
    ("`locate`", "`kmip_locate`"),
    ("`encrypt`", "`kmip_encrypt`"),
    ("`sign`", "`kmip_sign`"),
];

/// A hint of the library with the names a C program knows.
pub(crate) fn in_c(hint: &str) -> String {
    let mut hint = hint.to_string();
    for (rust, c) in NAMES_IN_C {
        hint = hint.replace(rust, c);
    }
    // A profile: `profiles::cosmian_kms("5.30.0")`, or a loaded one,
    // `profiles::find("Acme KMS", "2.4.1")`, is the product and the version
    // a C program gives.
    for table in kmipkit::profiles::tables() {
        for version in table.versions {
            let c = format!("`\"{}\"` and `\"{version}\"`", table.product);
            let built_in = format!("`profiles::{}(\"{version}\")`", table.name);
            let loaded = format!("`profiles::find(\"{}\", \"{version}\")`", table.product);
            hint = hint.replace(&built_in, &c).replace(&loaded, &c);
        }
    }
    hint
}

/// The message of `KMIP_STATUS_INTERNAL`.
const PANICKED: &str = "the library panicked: this is a defect, report it";

/// What every function of the ABI does: its body, with the caller's stack
/// ready ([`crate::stack`]) and no panic out of it. The body has a frame of
/// its own, so that nothing large is on the stack before that.
fn run<T>(body: impl FnOnce() -> T) -> std::thread::Result<T> {
    run_quietly(|| {
        crate::logs::init();
        body()
    })
}

/// The same without the logs, which start by reading the environment.
fn run_quietly<T>(body: impl FnOnce() -> T) -> std::thread::Result<T> {
    #[inline(never)]
    fn within<T>(body: impl FnOnce() -> T) -> std::thread::Result<T> {
        catch_unwind(AssertUnwindSafe(body))
    }
    crate::stack::ready();
    within(body)
}

/// Runs the body of a function of the ABI: turns its failure into a status
/// and an error object, and a panic into `KMIP_STATUS_INTERNAL`, so that nothing
/// unwinds into C.
pub(crate) fn guard(
    error: *mut *mut kmip_error,
    body: impl FnOnce() -> Result<(), Failure>,
) -> kmip_status {
    settle(error, run(body))
}

/// The same for `kmip_log_set`, whose word, if it is one (`said`), wins over
/// the environment: if it comes first, the environment is never read. A
/// mistake changes nothing, so it does not read it either.
pub(crate) fn guard_logs(said: bool, body: impl FnOnce() -> Result<(), Failure>) -> kmip_status {
    let done = run_quietly(|| {
        if said {
            crate::logs::init_by_program();
        }
        body()
    });
    settle(ptr::null_mut(), done)
}

/// What a function that gives a status does with how its body ended.
fn settle(
    error: *mut *mut kmip_error,
    done: std::thread::Result<Result<(), Failure>>,
) -> kmip_status {
    let details = match done {
        Ok(Ok(())) => return KMIP_STATUS_OK,
        Ok(Err(failure)) => failure.into_error(),
        Err(_) => Failure::Panicked.into_error(),
    };
    let status = details.status;
    if !error.is_null() {
        // SAFETY: the caller gave a place to write one pointer (kmipkit.h).
        unsafe { *error = Box::into_raw(Box::new(details)) };
    }
    status
}

/// The same for a function that returns a pointer: null if it failed.
pub(crate) fn guard_pointer<T>(body: impl FnOnce() -> Option<*mut T>) -> *mut T {
    run(body).ok().flatten().unwrap_or(ptr::null_mut())
}

/// The same for a function that returns a value but no status (a getter, a
/// constructor, a function that answers `true` when it worked): `fallback`
/// if it panicked, which is what the function returns when it is given
/// nothing to work on (0, `false`, null, no bytes).
pub(crate) fn guard_value<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    run(body).unwrap_or(fallback)
}

/// The same for a function that gives the version of the library or of its
/// ABI: what a binding asks when it loads the library, before its program can
/// say what it wants of the logs. The environment is not read yet.
pub(crate) fn guard_version<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    run_quietly(body).unwrap_or(fallback)
}

/// The same for a function that returns nothing (a `_free`, the setters of
/// a reply and of a refusal): a panic ends it there, and it returns. What
/// it had not done yet is not done: a `_free` that panicked leaves the rest
/// of its object unfreed, never freed twice.
pub(crate) fn guard_void(body: impl FnOnce()) {
    // The panic was told to the hook (on standard error, by default); the
    // caller has no status to read.
    let _ = run(body);
}

fn details<'a>(error: *const kmip_error) -> Option<&'a kmip_error> {
    // SAFETY: null, or an error this library returned and nobody freed.
    unsafe { error.as_ref() }
}

fn text(text: Option<&CString>) -> *const c_char {
    text.map_or(ptr::null(), |text| text.as_ptr())
}

/// The status the failed call returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_status(error: *const kmip_error) -> kmip_status {
    guard_value(KMIP_STATUS_INTERNAL, || {
        details(error).map_or(KMIP_STATUS_OK, |error| error.status)
    })
}

/// What happened, in English.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_message(error: *const kmip_error) -> *const c_char {
    guard_value(std::ptr::null(), || {
        text(details(error).map(|error| &error.message))
    })
}

/// What may fix it, or null if the library has nothing to add.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_hint(error: *const kmip_error) -> *const c_char {
    guard_value(std::ptr::null(), || {
        text(details(error).and_then(|error| error.hint.as_ref()))
    })
}

/// The technical detail of the error, apart from its message: OpenSSL's
/// errors, what the operating system said, where in the server's answer
/// the problem is. Null if there is none. Never a secret.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_detail(error: *const kmip_error) -> *const c_char {
    guard_value(std::ptr::null(), || {
        text(details(error).and_then(|error| error.detail.as_ref()))
    })
}

/// Where the error comes from: `KMIP_ORIGIN_SERVER` for a KMIP answer of
/// the server that is not a success, `KMIP_ORIGIN_LIBRARY` for everything
/// else (no KMIP answer to act on). 0 if `error` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_origin(error: *const kmip_error) -> u32 {
    guard_value(0, || {
        details(error).map_or(0, |error| status_origin(error.status))
    })
}

/// Where an error with this status comes from: `KMIP_ORIGIN_SERVER` for
/// `KMIP_STATUS_SERVER`, `KMIP_STATUS_PENDING` and
/// `KMIP_STATUS_NOT_PERFORMED`; `KMIP_ORIGIN_LIBRARY` for every other
/// error. 0 for `KMIP_STATUS_OK`, which is no error, and for a number that
/// is not a status.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_status_origin(status: kmip_status) -> u32 {
    guard_value(0, || status_origin(status))
}

fn status_origin(status: kmip_status) -> u32 {
    match status {
        KMIP_STATUS_INVALID_ARGUMENT | KMIP_STATUS_INTERNAL => KMIP_ORIGIN_LIBRARY,
        _ => ErrorKind::from_code(status).map_or(0, |kind| match kind.origin() {
            Origin::Server => KMIP_ORIGIN_SERVER,
            _ => KMIP_ORIGIN_LIBRARY,
        }),
    }
}

/// *Result Status* of the server's answer, or 0 if the error is not the
/// server's.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_result_status(error: *const kmip_error) -> u32 {
    guard_value(0, || details(error).map_or(0, |error| error.result_status))
}

/// *Result Reason* of the server's answer, or 0 if there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_result_reason(error: *const kmip_error) -> u32 {
    guard_value(0, || details(error).map_or(0, |error| error.result_reason))
}

/// *Result Message* of the server's answer, or null if there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_result_message(error: *const kmip_error) -> *const c_char {
    guard_value(std::ptr::null(), || {
        text(details(error).and_then(|error| error.server_message.as_ref()))
    })
}

/// *Asynchronous Correlation Value* of an operation the server left pending
/// (`KMIP_STATUS_PENDING`): what to give to Poll. Empty otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_correlation_value(error: *const kmip_error) -> kmip_bytes {
    guard_value(kmip_bytes::NONE, || {
        details(error).map_or(kmip_bytes::NONE, |error| {
            kmip_bytes::of(&error.correlation_value)
        })
    })
}

/// Whether it is certain that the server received nothing: the request can
/// be sent again without doing anything twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_nothing_was_sent(error: *const kmip_error) -> bool {
    guard_value(false, || {
        details(error).is_some_and(|error| error.nothing_was_sent)
    })
}

/// Whether the connection is what failed (and connecting again may help).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_is_connection_failure(error: *const kmip_error) -> bool {
    guard_value(false, || {
        details(error).is_some_and(|error| error.connection_failure)
    })
}

/// Whether the request was refused by the library because something it
/// uses (a field, an attribute, a value) does not exist in the version of
/// KMIP the connection speaks: a `KMIP_STATUS_INVALID_REQUEST` that another
/// version of the protocol would not give.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_is_not_in_version(error: *const kmip_error) -> bool {
    guard_value(false, || {
        details(error).is_some_and(|details| details.not_in_version)
    })
}

/// The start of the answer that could not be read, exactly as the server
/// sent it: TTLV that is not valid (`KMIP_STATUS_INVALID_RESPONSE`), or JSON
/// or XML that is not KMIP. Only if the call was told to keep it
/// (`keep_unread_answer` of `kmip_options`, `kmip_call` or
/// `kmip_settings`); empty, with a null `data`, otherwise. The bytes belong
/// to the error and live as long as it does.
///
/// They can hold secrets (keys, passwords, plaintext): for diagnosing a
/// server, never for a log others read. They are erased when the error is
/// freed; a copy is the caller's to erase. Nothing else of the error shows
/// them: not its message, its hint, nor the trace.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_unread_answer(error: *const kmip_error) -> kmip_bytes {
    guard_value(kmip_bytes::NONE, || {
        unread(error).map_or(kmip_bytes::NONE, |unread| kmip_bytes::of(&unread.bytes))
    })
}

/// The length of the whole answer that could not be read, of which
/// `kmip_error_unread_answer` is the start: larger than its `len` if only
/// the start was kept. 0 if nothing was kept.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_unread_answer_length(error: *const kmip_error) -> usize {
    guard_value(0, || unread(error).map_or(0, |unread| unread.length))
}

/// The encoding the answer that could not be read arrived in
/// (`KMIP_ENCODING_*`); 0, `KMIP_ENCODING_TTLV`, also if nothing was kept.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_unread_answer_encoding(error: *const kmip_error) -> u32 {
    guard_value(0, || {
        unread(error).map_or(crate::item::KMIP_ENCODING_TTLV, |unread| unread.encoding)
    })
}

/// The answer that could not be read as text for a person: JSON and XML as
/// they are, TTLV in hexadecimal, and, if only its start was kept, a last
/// line `[truncated: 64 of 1500 bytes kept]`. Null if nothing was kept.
/// It belongs to the error, can hold secrets as the bytes do, and is erased
/// when the error is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_unread_answer_text(error: *const kmip_error) -> *const c_char {
    guard_value(std::ptr::null(), || {
        unread(error).map_or(ptr::null(), |unread| unread.text.as_ptr().cast())
    })
}

fn unread<'a>(error: *const kmip_error) -> Option<&'a Unread> {
    details(error)?.unread_answer.as_ref()
}

/// What the error knows as values, apart from its text: the identifiers of
/// an answer about another object, the versions the server offered, where a
/// profile is wrong... Null if it has none of them. It belongs to the error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_get_values(
    error: *const kmip_error,
) -> *const kmip_error_values {
    guard_value(std::ptr::null(), || {
        details(error)
            .and_then(|error| error.fields.as_ref())
            .map_or(ptr::null(), |fields| ptr::from_ref(&fields.c))
    })
}

/// A copy of an error, to keep one that is only lent (the one a completion
/// function receives). For the caller to free with `kmip_error_free`. Null
/// if `error` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_clone(error: *const kmip_error) -> *mut kmip_error {
    guard_pointer(|| Some(Box::into_raw(Box::new(details(error)?.clone()))))
}

/// Frees an error. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_free(error: *mut kmip_error) {
    guard_void(|| {
        if !error.is_null() {
            // SAFETY: an error this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(error) });
        }
    })
}

/// The name of a status (`"TIMEOUT"`, `"SERVER"`...), or null if the number
/// is not one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_status_name(status: kmip_status) -> *const c_char {
    guard_value(std::ptr::null(), || {
        let name: &'static std::ffi::CStr = match status {
            KMIP_STATUS_OK => c"OK",
            KMIP_STATUS_INVALID_ARGUMENT => c"INVALID_ARGUMENT",
            KMIP_STATUS_INTERNAL => c"INTERNAL",
            _ => match ErrorKind::from_code(status) {
                Some(kind) => return memory::static_text(kind.name()),
                None => return ptr::null(),
            },
        };
        name.as_ptr()
    })
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    /// Every function of the ABI runs inside `catch_unwind`: its body is a
    /// call of `guard` or one of its kin (`guard_pointer`, `guard_value`...)
    /// (after `use` lines and comments), or hands everything to another
    /// function that is (`unsafe { kmip_...(...) }`, or `launch` and `ask`
    /// of `aio.rs`, which are). A panic never reaches C, and a function
    /// added without a guard fails here. The exception is
    /// `kmip_probe_stop_now`, for signal handlers: the guard may start the
    /// logger, which a handler must not, and one atomic write cannot panic.
    #[test]
    fn every_function_of_the_abi_catches_a_panic() {
        const EXPORTED: &str = "#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn ";
        const GUARDS: [&str; 6] = [
            "guard(",
            "guard_pointer(",
            "guard_value(",
            "guard_void(",
            "guard_version(",
            "guard_logs(",
        ];
        const DELEGATES: [&str; 3] = ["unsafe { kmip_", "unsafe { launch(", "unsafe { ask("];
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut functions, mut unguarded) = (0, Vec::new());
        for entry in std::fs::read_dir(&directory).unwrap() {
            // Checked out with CRLF on Windows.
            let source = std::fs::read_to_string(entry.unwrap().path())
                .unwrap()
                .replace("\r\n", "\n");
            for (at, _) in source.match_indices(EXPORTED) {
                functions += 1;
                let rest = &source[at + EXPORTED.len()..];
                let name = &rest[..rest.find(['(', '<']).unwrap()];
                let body = &rest[rest.find("{\n").unwrap() + 2..];
                // The first statement, on one line.
                let first = body
                    .lines()
                    .map(str::trim)
                    .skip_while(|line| {
                        line.is_empty() || line.starts_with("//") || line.starts_with("use ")
                    })
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ");
                let guarded = GUARDS.iter().any(|guard| first.starts_with(guard))
                    || DELEGATES.iter().any(|delegate| first.starts_with(delegate));
                if !guarded && name != "kmip_probe_stop_now" {
                    unguarded.push(name.to_string());
                }
            }
        }
        assert!(functions > 150, "only {functions} functions found");
        assert!(unguarded.is_empty(), "not guarded: {unguarded:?}");
    }

    use kmipkit::client::{EnumerationNames, MaskNames, Sent, Settings};
    use kmipkit::spec::{ResultReason, ResultStatus};

    use super::*;

    /// One error of each kind that has a hint, and of each way a hint of a
    /// refusal can read: what `tests/hints.txt` holds in C.
    fn every_hint() -> Vec<Error> {
        let refused =
            |reason: ResultReason, message: Option<&str>, sent: Option<Sent>| Error::Server {
                status: ResultStatus::OperationFailed.into(),
                reason: Some(reason.into()),
                message: message.map(str::to_string),
                sent: sent.map(Box::new),
            };
        let profile = kmipkit::profiles::cosmian_kms("5.30.0").ok();
        let mask =
            Some("Invalid value for integer hex String: Encrypt|Decrypt (should start with 0x)");
        let names = Some("Unknown enumeration value: 0x00003039 for ObjectType");
        let certify = Some(
            "Invalid Request: Certify from Subject: the subject name is not found in the attributes",
        );
        let json = |settings: Settings, profile| Some(Sent::new(Encoding::Json, settings, profile));
        let io = |kind: io::ErrorKind| Error::Transport(transport::Error::Io(kind.into()));
        let mut errors = vec![
            refused(ResultReason::OperationNotSupported, None, None),
            refused(ResultReason::ItemNotFound, None, None),
            refused(ResultReason::AuthenticationNotSuccessful, None, None),
            refused(ResultReason::PermissionDenied, None, None),
            refused(ResultReason::WrongKeyLifecycleState, None, None),
            // Cosmian KMS refuses the standard subject of a Certify; with
            // its profile, the structure alone.
            refused(ResultReason::InvalidField, certify, None),
            refused(
                ResultReason::InvalidField,
                certify,
                Some(Sent::new(Encoding::Ttlv, Settings::new(), profile)),
            ),
            refused(ResultReason::NotExtractable, None, None),
            refused(ResultReason::ResponseTooLarge, None, None),
            refused(ResultReason::UnknownEnumeration, None, None),
            refused(ResultReason::InvalidMessage, None, None),
            refused(ResultReason::GeneralFailure, None, None),
            // The forms of JSON and XML: not knowing the connection, on
            // one without a profile, on one with it, over TTLV.
            refused(ResultReason::InvalidMessage, mask, None),
            refused(ResultReason::UnknownEnumeration, names, None),
            refused(
                ResultReason::InvalidMessage,
                mask,
                json(Settings::new(), None),
            ),
            refused(
                ResultReason::UnknownEnumeration,
                names,
                json(Settings::new(), None),
            ),
            refused(
                ResultReason::InvalidMessage,
                mask,
                json(Settings::new().mask_names(MaskNames::ByName), profile),
            ),
            refused(
                ResultReason::UnknownEnumeration,
                names,
                json(
                    Settings::new().enumeration_names(EnumerationNames::ByName),
                    profile,
                ),
            ),
            refused(
                ResultReason::UnknownEnumeration,
                names,
                Some(Sent::new(Encoding::Ttlv, Settings::new(), profile)),
            ),
            // A refusal of JSON or XML that says nothing more, on a
            // connection without a profile.
            refused(
                ResultReason::InvalidField,
                None,
                json(Settings::new(), None),
            ),
            refused(
                ResultReason::InvalidMessage,
                None,
                Some(Sent::new(Encoding::Xml, Settings::new(), None)),
            ),
            Error::UnreadableAttributes {
                attributes: Vec::new(),
                error: protocol::Error::Invalid {
                    tag: kmipkit::spec::Tag::ShortUniqueIdentifier.into(),
                    reason: "must be a Byte String".into(),
                },
            },
            Error::InvalidRequest(protocol::Error::NotInVersion {
                what: "Name".into(),
                version: kmipkit::Version::V3_0,
            }),
            Error::InvalidRequest(protocol::Error::Invalid {
                tag: kmipkit::spec::Tag::Name.into(),
                reason: "x".into(),
            }),
            Error::InvalidResponse(protocol::Error::Invalid {
                tag: kmipkit::spec::Tag::Name.into(),
                reason: "x".into(),
            }),
            Error::Decode {
                error: kmipkit::ttlv::decode(&[1, 2, 3]).unwrap_err(),
                answer: None,
            },
            unreadable_text(),
            Error::Pending(vec![1]),
            Error::Integrity("x".into()),
            Error::Refused("x".into()),
            Error::IdentifierMismatch {
                requested: "1".into(),
                answered: "2".into(),
            },
            Error::PoolTimeout {
                waited: Duration::from_secs(1),
            },
            Error::NoCommonVersion { server: Vec::new() },
            Error::NotInProduct {
                what: "Certificate Attributes",
                product: "Cosmian KMS",
                version: kmipkit::vendors::ProductVersion::new(5, 0, 0),
            },
            Error::Transport(transport::Error::Configuration("no file".into())),
            Error::Transport(transport::Error::Configuration(
                "\"kms.example.com:5696\" is not a host name: a host has a ':' only if it is \
                 an IPv6 address, written without brackets; the port is a setting of its own"
                    .into(),
            )),
            Error::Transport(transport::Error::Configuration(
                "the private key is encrypted and no passphrase was given for it".into(),
            )),
            Error::Transport(transport::Error::Configuration(
                "cannot decrypt the private key with the passphrase: bad decrypt".into(),
            )),
            io(io::ErrorKind::ConnectionRefused),
            io(io::ErrorKind::NotFound),
            io(io::ErrorKind::TimedOut),
            io(io::ErrorKind::UnexpectedEof),
            Error::Transport(transport::Error::Io(io::Error::other(
                "tlsv1 alert unknown ca",
            ))),
            Error::Transport(transport::Error::Handshake("unknown ca".into())),
            Error::Transport(transport::Error::Framing(
                kmipkit::ttlv::decode(&[1, 2, 3]).unwrap_err(),
            )),
            Error::Transport(transport::Error::Encoding("x".into())),
            Error::Transport(transport::Error::Http("404".into())),
            Error::Transport(transport::Error::ListenerClosed),
        ];
        errors.extend(
            transport::listener::errors_of_a_connection()
                .into_iter()
                .map(Error::Transport),
        );
        errors
    }

    /// Where every hint is kept in C, for the bindings to check that they
    /// translate each.
    const HINTS: &str = "tests/hints.txt";

    /// What a C program reads names the header, not the Rust behind it; and
    /// `tests/hints.txt` has every hint, as C reads it, for the tests of the
    /// bindings: each translates them into its own names and checks that
    /// nothing of C or Rust is left. When a hint changes, this test fails
    /// until the file is written again:
    /// `KMIPKIT_WRITE_HINTS=1 cargo test -p kmipkit-ffi --lib hints`.
    #[test]
    fn an_error_has_its_details_as_values() {
        let fields = |error: Error| kmip_error::of(&error).fields.expect("it has fields");
        // SAFETY (each): text the fields keep.
        let text = |text: *const c_char| unsafe { std::ffi::CStr::from_ptr(text) }.to_owned();
        let offered = fields(Error::NoCommonVersion {
            server: vec![
                kmipkit::protocol::operations::ProtocolVersion { major: 1, minor: 4 },
                kmipkit::protocol::operations::ProtocolVersion { major: 1, minor: 2 },
            ],
        });
        assert_eq!(offered.c.server_versions.count, 2);
        // SAFETY: the list has two.
        let second = unsafe { *offered.c.server_versions.items.add(1) };
        assert_eq!(text(second).as_c_str(), c"1.2");
        let tag = kmipkit::spec::Tag::ShortUniqueIdentifier;
        let unread = fields(Error::UnreadableAttributes {
            attributes: vec![tag.into()],
            error: protocol::Error::Invalid {
                tag: tag.into(),
                reason: "x".into(),
            },
        });
        assert_eq!(unread.c.unreadable_attributes.count, 1);
        // SAFETY: the list has one.
        let first = unsafe { *unread.c.unreadable_attributes.items };
        assert_eq!(first, tag.value());
        let waited = fields(Error::PoolTimeout {
            waited: Duration::from_millis(1500),
        });
        assert_eq!(waited.c.waited_ms, 1500);
        let lacks = fields(Error::NotInProduct {
            what: "Certificate Attributes",
            product: "Cosmian KMS",
            version: kmipkit::vendors::ProductVersion::new(5, 0, 0),
        });
        assert_eq!(
            text(lacks.c.vendor_item).as_c_str(),
            c"Certificate Attributes"
        );
        assert_eq!(text(lacks.c.product_version).as_c_str(), c"5.0.0");
        assert!(kmip_error::of(&Error::NotPerformed).fields.is_none());
    }

    #[test]
    fn hints_name_what_the_header_has() {
        let mut hints = std::collections::BTreeSet::new();
        let errors = every_hint().iter().map(kmip_error::of).collect::<Vec<_>>();
        let errors = errors.into_iter().chain(
            crate::item::every_key_bytes_failure()
                .into_iter()
                .map(Failure::into_error),
        );
        for details in errors {
            let Some(hint) = details.hint else {
                continue;
            };
            let hint = hint.to_string_lossy().into_owned();
            // The command has the same name in every language.
            let names = hint.replace("kmipkit-probe", "");
            for rust in [
                "::",
                "`client.",
                "ClientBuilder",
                "TlsConfig",
                "ListenerConfig",
                "kmipkit",
            ] {
                assert!(!names.contains(rust), "{rust} in: {hint}");
            }
            hints.insert(hint);
        }
        assert!(hints.len() >= 30, "{} hints", hints.len());
        let mut text = String::from(
            "# Every hint of the library, as a C program reads it: one per line.\n\
             # Written by `KMIPKIT_WRITE_HINTS=1 cargo test -p kmipkit-ffi --lib hints`\n\
             # (crates/kmipkit-ffi/src/status.rs); read by the tests of each binding,\n\
             # which translate every line into the names of their language.\n",
        );
        for hint in &hints {
            text.push_str(hint);
            text.push('\n');
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(HINTS);
        if std::env::var_os("KMIPKIT_WRITE_HINTS").is_some() {
            std::fs::write(&path, &text).unwrap();
        }
        let kept = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            kept == text,
            "{HINTS} is not every hint as it is now: write it again with \
             KMIPKIT_WRITE_HINTS=1 cargo test -p kmipkit-ffi --lib hints"
        );
    }

    fn unreadable_text() -> Error {
        Error::DecodeText {
            encoding: kmipkit::transport::Encoding::Json,
            error: kmipkit::codec::Error::new("ResponseMessage/BatchItem/Operation", "unknown"),
            answer: None,
        }
    }

    /// An error with an answer kept gives it, and only through its own
    /// functions.
    #[test]
    fn the_unread_answer_is_read_through_its_functions_only() {
        let nothing = kmip_error::of(&unreadable_text());
        // SAFETY: an error of this library.
        unsafe {
            assert!(kmip_error_unread_answer(&nothing).data.is_null());
            assert_eq!(kmip_error_unread_answer_length(&nothing), 0);
            assert!(kmip_error_unread_answer_text(&nothing).is_null());
        }
        let answer = b"{\"secret\":\"hunter2\"}";
        let kept = Error::DecodeText {
            encoding: Encoding::Json,
            error: kmipkit::codec::Error::new("ResponseMessage", "unknown"),
            answer: Some(transport::UnreadAnswer::new(Encoding::Json, answer)),
        };
        let details = kmip_error::of(&kept);
        assert!(!details.message.to_string_lossy().contains("hunter2"));
        // SAFETY: an error of this library, which lives here.
        unsafe {
            let bytes = kmip_error_unread_answer(&details);
            assert_eq!(std::slice::from_raw_parts(bytes.data, bytes.len), answer);
            assert_eq!(kmip_error_unread_answer_length(&details), answer.len());
            assert_eq!(
                kmip_error_unread_answer_encoding(&details),
                crate::item::KMIP_ENCODING_JSON
            );
            let text = std::ffi::CStr::from_ptr(kmip_error_unread_answer_text(&details));
            assert_eq!(text.to_bytes(), answer);
        }
    }

    /// The hint of an answer that is not KMIP in JSON or XML names what C
    /// has for the raw send, the profile and the encoding.
    #[test]
    fn the_hint_of_an_unreadable_text_says_what_c_does() {
        let hint = kmip_error::of(&unreadable_text()).hint.unwrap();
        let hint = hint.to_string_lossy();
        for c in [
            "`kmip_send_raw`",
            "`profile_product` and `profile_version` of `kmip_options`",
            "`\"Cosmian KMS\"` and `\"5.30.0\"`",
            "`kmip_options.encoding`",
            "`kmip_options.versions`",
        ] {
            assert!(hint.contains(c), "{c} in: {hint}");
        }
    }

    /// A connection refused, or a host without an address: nothing left.
    #[test]
    fn a_connection_that_never_opened_sent_nothing() {
        for kind in [io::ErrorKind::ConnectionRefused, io::ErrorKind::NotFound] {
            let error = kmip_error::of(&Error::Transport(transport::Error::Io(kind.into())));
            assert!(error.nothing_was_sent, "{kind:?}");
            assert!(error.connection_failure, "{kind:?}");
        }
        let lost = Error::Transport(transport::Error::Io(io::ErrorKind::ConnectionReset.into()));
        assert!(!kmip_error::of(&lost).nothing_was_sent);
    }
}
