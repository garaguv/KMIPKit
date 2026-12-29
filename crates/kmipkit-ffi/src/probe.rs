//! The probe: what a KMIP server needs beyond the standard, measured setting
//! by setting and written as a profile, with nothing of its own left on the
//! server (docs/probe.md, decision 0033).
//!
//! Everything is done by the crate `kmipkit-probe`; here its options are read
//! and its result is lent. `kmip_probe_run` and `kmip_probe_cleanup` are for a
//! program that measures from its own code, `kmip_probe_command` is the whole
//! command `kmipkit-probe` for one that gives it to people.

use std::ffi::{CString, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use kmipkit::client::Connection;
use kmipkit::transport::tls::TlsConfig;
use kmipkit_probe::{
    Channel, Checked, Cleanup, Exit, Finding, Lost, Observation, Options, Outcome, Probe, Progress,
    Remains, Transcript, Verdict,
};

use crate::client::{
    self, credentials_of, host_of, kmip_options, limits, tls_of, version_number, versions_said,
    wait,
};
use crate::memory::{self, kmip_list, kmip_owner};
use crate::status::{Failure, guard, guard_pointer, guard_value, guard_void};
use crate::status::{kmip_error, kmip_status};

/// KMIP over TLS, in TTLV.
pub const KMIP_PROBE_TRANSPORT_TTLV_TLS: u32 = 1;
/// KMIP over HTTPS, in TTLV.
pub const KMIP_PROBE_TRANSPORT_TTLV_HTTPS: u32 = 2;
/// KMIP over HTTPS, in JSON.
pub const KMIP_PROBE_TRANSPORT_JSON_HTTPS: u32 = 3;
/// KMIP over HTTPS, in XML.
pub const KMIP_PROBE_TRANSPORT_XML_HTTPS: u32 = 4;

/// Every setting was decided, and nothing of the probe's own that can be
/// used is left on the server.
pub const KMIP_PROBE_EXIT_DONE: u32 = 0;
/// The run could not be done or was stopped, or it may have left an object
/// that can still be used: `kmip_probe_result_problem_at` says which.
pub const KMIP_PROBE_EXIT_FAILED: u32 = 1;
/// Something needs a person: no value of a setting works, two ways of
/// talking to the server need different values, or the profile could not be
/// written.
pub const KMIP_PROBE_EXIT_NEEDS_PERSON: u32 = 2;

/// The value of the standard worked everywhere it was tried.
pub const KMIP_PROBE_OUTCOME_STANDARD_WORKS: u32 = 1;
/// The server needs `value`, which worked everywhere it was tried.
pub const KMIP_PROBE_OUTCOME_NEEDS: u32 = 2;
/// No value of the setting worked somewhere: for a person.
pub const KMIP_PROBE_OUTCOME_NO_VALUE_WORKS: u32 = 3;
/// A setting of reading: no answer needed anything but the standard.
pub const KMIP_PROBE_OUTCOME_NOT_OBSERVED: u32 = 4;
/// Not measured: `why` says the reason.
pub const KMIP_PROBE_OUTCOME_NOT_PROBED: u32 = 5;
/// One way of talking to the server needs a value that another refuses, as
/// `why` says: for a person.
pub const KMIP_PROBE_OUTCOME_CONFLICT: u32 = 6;

/// The server knows nothing of the object.
pub const KMIP_PROBE_REMAINS_NOTHING: u32 = 1;
/// The server keeps a record of it in the state *Destroyed*, which KMIP
/// allows, and gives nothing that can be used.
pub const KMIP_PROBE_REMAINS_RECORD: u32 = 2;
/// *Get* gives nothing, and the server does not say whether it keeps a
/// record.
pub const KMIP_PROBE_REMAINS_UNUSABLE: u32 = 3;
/// The object can still be used, or the server did not say that it cannot:
/// `kmip_probe_cleanup` tries again.
pub const KMIP_PROBE_REMAINS_LEFT: u32 = 4;

/// What was seen is as KMIP says.
pub const KMIP_PROBE_VERDICT_AS_STANDARD: u32 = 1;
/// It departs from KMIP, and no setting changes it.
pub const KMIP_PROBE_VERDICT_DEVIATES: u32 = 2;
/// The server does not have it and says so, as KMIP allows.
pub const KMIP_PROBE_VERDICT_NOT_SUPPORTED: u32 = 3;
/// The answer does not tell: a permission that is missing, a connection
/// that failed.
pub const KMIP_PROBE_VERDICT_UNCLEAR: u32 = 4;

/// Told of each request of the measuring before it is sent: the `user` of
/// the options, the number of the request and what it asks in a few words,
/// text that lives only during the call. Called by the thread that called
/// `kmip_probe_run`, and the request waits until it returns. Not called for
/// the cleanup, which nothing stops.
pub type kmip_probe_progress = Option<unsafe extern "C" fn(*mut c_void, u64, *const c_char)>;

/// What stops a probe from another thread, or from a signal handler: made
/// with `kmip_probe_stop_new`, given in the options of a run or to
/// `kmip_probe_command`, freed with `kmip_probe_stop_free`. Once told to
/// stop, it stays so.
pub struct kmip_probe_stop(Arc<AtomicBool>);

/// What a run of the probe is told. Only `connection` is required: what is
/// zero or null is the default.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_probe_options {
    /// `sizeof(kmip_probe_options)`: set by `KMIP_PROBE_OPTIONS_INIT`.
    pub size: usize,
    /// The server and how to reach it, as for `kmip_connect`: `host`, TLS
    /// (`ca_*`, `certificate_*`, `key_*`, `pkcs12*`, `server_name`,
    /// `insecure_skip_verification`, `cipher_*`, `groups`,
    /// `signature_algorithms`, `crl_*`, `minimum_tls_version`, `maximum_tls_version`), the waiting (`timeout_ms`,
    /// `connect_timeout_ms`, `exchange_timeout_ms`), `username`,
    /// `password` and `credentials`, `https_path`, `max_message_size`, `max_depth`,
    /// `max_message_items`, `connection` (from 1.6.0 on: `KMIP_CONNECTION_PER_REQUEST`
    /// for a server that closes the connection after its answer), and in
    /// `versions` the versions of KMIP to measure (none: every one the server answers in), or
    /// in `version` the only one, whatever `versions` says. The probe opens
    /// every connection and tries every setting itself, so any other field
    /// that is set is refused
    /// (`KMIP_STATUS_INVALID_ARGUMENT`).
    pub connection: *const kmip_options,
    /// The port of KMIP over TLS. 0: 5696.
    pub tls_port: u16,
    /// The port of KMIP over HTTPS. 0: 5696.
    pub https_port: u16,
    /// The ways of talking to the server to measure (`KMIP_PROBE_TRANSPORT_TTLV_TLS`
    /// and the three after it). None: the four. One the server does not
    /// answer on is said in the report, and is not an error.
    pub transports: kmip_list<u32>,
    /// The vendor tables of the product (`"cosmian"`): its items are read by
    /// name, `extension_names` is measured with them, which makes a key pair
    /// and certificates of the probe's own, and the profile says `vendor`.
    /// Null: none.
    pub vendor: *const c_char,
    /// The product's name in the profile. Null: what the server says in its
    /// answer to *Query*; if it says none, the run measures nothing and ends
    /// with `KMIP_PROBE_EXIT_FAILED`.
    pub product: *const c_char,
    /// The product's version in the profile, `"5.30.0"`. Null: what the
    /// server says, and required in the same way if it says none.
    pub product_version: *const c_char,
    /// The identifier of the run, in the names of its objects
    /// (`kmipkit-probe-<run>-<n>`): letters and digits, at most 32. Null: a
    /// new one, which `kmip_probe_result_run` gives. `kmip_probe_cleanup`
    /// takes the identifier of the run to clean up.
    pub run: *const c_char,
    /// The date of the notes of the profile, `YYYY-MM-DD`. Null: today, in
    /// UTC.
    pub date: *const c_char,
    /// A file, which must not be there, where the run writes the name of
    /// each object before it asks for it and its identifier when the server
    /// gives it: the only file the library writes. `kmip_probe_cleanup`
    /// reads it. Null: none, and then a process that is killed, or that
    /// ends while the probe runs, leaves behind what it had made with nothing
    /// that lists it; only `run`, if the program kept it, finds it again by
    /// its names, on a server that looks objects up by name.
    pub ledger: *const c_char,
    /// Send nothing that creates or changes anything: the settings that need
    /// an object (`unreadable_attributes`, `extension_names`) are not
    /// probed, and no ledger is written.
    pub read_only: bool,
    /// Keep every exchange, without credentials or key material:
    /// `kmip_probe_result_transcript`.
    pub record: bool,
    /// Play this transcript back instead of talking to a server, with the
    /// `run` and the `date` of the run it records. Null: no.
    pub replay: *const c_char,
    /// Told of each request before it is sent. Null: nobody.
    pub progress: kmip_probe_progress,
    /// What that function is given as its first argument.
    pub progress_user: *mut c_void,
    /// What stops the run. Null: nothing but its end. It may be freed once
    /// the run has started, which the first call of `progress` shows, and by
    /// the thread that called `kmip_probe_run` once it has returned.
    pub stop: *const kmip_probe_stop,
    /// Who makes the product. Null: the *Vendor Identification* of the
    /// server's answer to *Query*, and required in the same way if it gives
    /// none. It is not `vendor`, which names tables of the library.
    pub product_vendor: *const c_char,
}

/// What was found for one setting. The library makes it and it lives as
/// long as its result; a later release may add fields at its end.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_probe_finding {
    /// `sizeof(kmip_probe_finding)` of the library that made it.
    pub size: usize,
    /// The setting, by its name in a profile: `mask_names`.
    pub setting: *const c_char,
    /// What was found: `KMIP_PROBE_OUTCOME_STANDARD_WORKS` and those after it.
    pub outcome: u32,
    /// The value the server needs, by its name in a profile
    /// (`KMIP_PROBE_OUTCOME_NEEDS`); null otherwise.
    pub value: *const c_char,
    /// Why (`KMIP_PROBE_OUTCOME_NOT_PROBED`, `KMIP_PROBE_OUTCOME_CONFLICT`); null otherwise.
    pub why: *const c_char,
    /// The outcome in the words of the report.
    pub text: *const c_char,
    /// The numbers of the requests that show it, as the report lists them.
    pub evidence: kmip_list<u32>,
    /// What was found on each way of talking to the server and version.
    pub details: kmip_list<*const c_char>,
}

/// Something seen of the server that no setting changes: what it answers to
/// a *Query Function*, whether it has an operation it lists, which
/// attributes it sends otherwise than KMIP defines them. The library makes it
/// and it lives as long as its result; a later release may add fields at its
/// end.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_probe_observation {
    /// `sizeof(kmip_probe_observation)` of the library that made it.
    pub size: usize,
    /// What was looked at, by its name in KMIP: `Query Extension Map`.
    pub subject: *const c_char,
    /// The way of talking to the server: `KMIP_PROBE_TRANSPORT_TTLV_TLS` and
    /// those after it.
    pub transport: u32,
    /// The version of KMIP of the messages (`KMIP_VERSION_*`).
    pub version: u32,
    /// What KMIP says of it: `KMIP_PROBE_VERDICT_AS_STANDARD` and those after
    /// it.
    pub verdict: u32,
    /// What was seen, in one line.
    pub text: *const c_char,
    /// The numbers of the requests that show it, as the report lists them.
    pub evidence: kmip_list<u32>,
}

/// An object the probe made, and what remains of it. The library makes it
/// and it lives as long as its result; a later release may add fields at its
/// end.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_probe_object {
    /// `sizeof(kmip_probe_object)` of the library that made it.
    pub size: usize,
    /// Its *Unique Identifier*; empty if it has a zero byte, which C text
    /// cannot hold.
    pub unique_identifier: *const c_char,
    /// Its name, `kmipkit-probe-<run>-<n>`.
    pub name: *const c_char,
    /// What it is, in a few words.
    pub kind: *const c_char,
    /// What the server answered to *Destroy*.
    pub destroyed: *const c_char,
    /// What remains: `KMIP_PROBE_REMAINS_NOTHING` and those after it.
    pub remains: u32,
    /// The same in words, with what the server said.
    pub remains_text: *const c_char,
}

/// Objects that may be on the server although the probe cannot say so: the
/// answer to the request that made them was lost, and the server does not
/// tell them from others. The library makes it and it lives as long as its
/// result; a later release may add fields at its end.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_probe_lost {
    /// `sizeof(kmip_probe_lost)` of the library that made it.
    pub size: usize,
    /// The names they would have.
    pub names: kmip_list<*const c_char>,
    /// Why it is not known.
    pub why: *const c_char,
}

/// What `kmip_probe_run` or `kmip_probe_cleanup` found and did. Freed with
/// `kmip_probe_result_free`; everything it gives lives as long as it does.
pub struct kmip_probe_result {
    exit: u32,
    stopped: bool,
    run: CString,
    problems: Vec<CString>,
    vendor_identification: Option<CString>,
    server_name: Option<CString>,
    product_name: Option<CString>,
    server_version: Option<CString>,
    findings: Vec<kmip_probe_finding>,
    observations: Vec<kmip_probe_observation>,
    objects: Vec<kmip_probe_object>,
    lost: Vec<kmip_probe_lost>,
    profile: Option<CString>,
    report: CString,
    transcript: Option<CString>,
    replay_mismatch: Option<CString>,
    /// What the structures above point into.
    _owner: kmip_owner,
}

/// The stack of the thread of a probe: many times what it uses.
const STACK: usize = 2 << 20;

/// What of that stack is taken from the system before the thread does
/// anything else.
const TAKEN: usize = 512 << 10;

/// The program's progress function, with what it wants back.
struct Told {
    function: unsafe extern "C" fn(*mut c_void, u64, *const c_char),
    user: *mut c_void,
}

impl Told {
    fn tell(&self, number: usize, what: &str) {
        let what = memory::c_string(what);
        // SAFETY: a function of the program and its `user` (kmipkit.h).
        unsafe { (self.function)(self.user, number as u64, what.as_ptr()) };
    }
}

/// What one thread leaves to another while it waits for it: the pointers of
/// the program, which are not `Send`.
struct Across<T>(T);

// SAFETY: only `in_its_own_thread` makes one. The thread that gave it does
// nothing with it until the other has ended, so they never use it at once.
unsafe impl<T> Send for Across<T> {}

impl<T> Across<T> {
    fn take(self) -> T {
        self.0
    }
}

/// Does `work` in a thread of the library's own while the caller's waits and
/// makes the calls of `told`, which the progress given to `work` asks for.
/// A whole call is done there, with the reading of the options and the making
/// of the result: the caller's thread uses next to no stack.
///
/// A probe that the end of the process cuts leaves its objects on the
/// server, so it does not trust the stack of a thread it did not make.
///
/// INTEROP 2026-12-11 -- JDK 22 to 27 on Windows (JDK-8394484, repaired in
/// JDK 28): compiled Java code can leave its thread with no more than 32 KB
/// of stack for a native function, whatever the size of the stack, and the
/// process ends without a word (0xC0000005) if the function needs more. A
/// probe needs some 35 KB. No Java runs in the thread made here but that of a
/// logger, for which [`take_stack`] leaves the stack ready. It is no matter
/// of KMIP: nothing that is sent changes.
fn in_its_own_thread<T>(
    told: Option<&Told>,
    work: impl FnOnce(Option<Progress>) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let (ask, asked) = mpsc::channel::<(usize, String, mpsc::Sender<()>)>();
    let progress = told.map(|_| {
        Progress::new(move |number, what| {
            let (answer, answered) = mpsc::channel();
            if ask.send((number, what.to_owned(), answer)).is_ok() {
                // The request waits for the program: it may have told the
                // probe to stop. No lock is held meanwhile.
                let _ = answered.recv();
            }
        })
    });
    let work = Across(work);
    thread::scope(|scope| {
        let thread = thread::Builder::new()
            .name("kmipkit-probe".to_owned())
            .stack_size(STACK)
            .spawn_scoped(scope, move || {
                take_stack();
                Across(work.take()(progress))
            })
            .map_err(|error| {
                Failure::System(format!(
                    "the system gave no thread for the probe, which did nothing: {error}"
                ))
            })?;
        // Until the probe is over and its `Progress` with it.
        for (number, what, answer) in asked {
            if let Some(told) = told {
                told.tell(number, &what);
            }
            let _ = answer.send(());
        }
        thread.join().map_err(|_| Failure::Panicked)?.take()
    })
}

/// Makes the running thread have [`TAKEN`] bytes of its stack from now on:
/// a system that gives it page by page gives them here.
#[inline(never)]
fn take_stack() {
    let mut pages = std::mem::MaybeUninit::<[u8; TAKEN]>::uninit();
    std::hint::black_box(pages.as_mut_ptr());
}

/// The fields of a connection that are not a probe's, by name, if set.
fn not_of_a_probe(options: &kmip_options) -> Option<&'static str> {
    let set = [
        (options.port != 0, "port"),
        (options.https, "https"),
        (options.encoding != 0, "encoding"),
        (options.pool_wait_ms != 0, "pool_wait_ms"),
        (options.vendors.count != 0, "vendors"),
        (options.extension_names != 0, "extension_names"),
        (options.enumeration_names != 0, "enumeration_names"),
        (options.unreadable_attributes != 0, "unreadable_attributes"),
        (!options.retry.is_null(), "retry"),
        (options.trace.is_some(), "trace"),
        (options.request_hook.is_some(), "request_hook"),
        (options.tag_names != 0, "tag_names"),
        (options.mask_names != 0, "mask_names"),
        (options.json_numbers != 0, "json_numbers"),
        (options.json_date_times != 0, "json_date_times"),
        (options.structure_types != 0, "structure_types"),
        (options.xml_namespace != 0, "xml_namespace"),
        (options.text_reading != 0, "text_reading"),
        (options.negotiation != 0, "negotiation"),
        (!options.profile_product.is_null(), "profile_product"),
        (!options.profile_version.is_null(), "profile_version"),
        (options.keep_unread_answer != 0, "keep_unread_answer"),
        (!options.connect_retry.is_null(), "connect_retry"),
        (options.identifier_check != 0, "identifier_check"),
        (!options.header_fields.is_null(), "header_fields"),
    ];
    set.into_iter().find(|(set, _)| *set).map(|(_, name)| name)
}

/// The progress function of the options, if any.
///
/// # Safety
/// `options` is null or points to a `kmip_probe_options` that keeps the
/// rules of the header.
unsafe fn told(options: *const kmip_probe_options) -> Result<Option<Told>, Failure> {
    // SAFETY: the caller's promise.
    let options: kmip_probe_options = unsafe { memory::sized(options) }?;
    Ok(options.progress.map(|function| Told {
        function,
        user: options.progress_user,
    }))
}

/// A text of the options, null for none; `name` is for what is said of it.
///
/// # Safety
/// `pointer` is null or points to C text.
unsafe fn text_at(pointer: *const c_char, name: &str) -> Result<Option<String>, Failure> {
    // SAFETY: the caller's promise.
    unsafe { memory::text(pointer) }.map_err(|f| f.at(name))
}

/// What a run and a cleanup both read of the options: the connection, the
/// ports, the transports, the run and its ledger. No other field is looked
/// at: those of a run may point at what the program has freed since.
///
/// # Safety
/// Those fields of `options` keep the rules of the header.
unsafe fn read_shared(options: &kmip_probe_options) -> Result<Options, Failure> {
    if options.connection.is_null() {
        return Err(Failure::argument("connection is required"));
    }
    // SAFETY: the same, of the connection.
    let connection: kmip_options =
        unsafe { memory::sized(options.connection) }.map_err(|f| f.at("connection"))?;
    if let Some(field) = not_of_a_probe(&connection) {
        return Err(Failure::argument_with_hint(
            format!("connection.{field} is not for a probe"),
            "the probe opens every connection and tries every setting itself: the ports, the \
             transports and the vendor have fields of their own in `kmip_probe_options`",
        ));
    }
    // SAFETY: the caller's promise, of every one of these.
    let mut read = Options::new(unsafe { host_of(&connection) }?);
    // SAFETY: the same.
    read.tls = bounded(unsafe { tls_of(&connection) }?, &connection);
    read.per_request = client::connection_of(&connection).map_err(|f| f.at("connection"))?
        == Some(Connection::PerRequest);
    // SAFETY: the same.
    read.credentials = unsafe { credentials_of(&connection) }?;
    // SAFETY: the same.
    read.versions = unsafe { versions_said(&connection) }?;
    // SAFETY: the same.
    if let Some(path) = unsafe { text_at(connection.https_path, "https_path") }? {
        read.https_path = path;
    }
    if options.tls_port != 0 {
        read.tls_port = options.tls_port;
    }
    if options.https_port != 0 {
        read.https_port = options.https_port;
    }
    // SAFETY: a list of the caller.
    let transports =
        unsafe { options.transports.values() }.map_err(|failure| failure.at("transports"))?;
    if !transports.is_empty() {
        read.channels = Vec::new();
        for number in transports {
            let channel = channel(*number).ok_or_else(|| {
                Failure::argument(format!(
                    "transports: {number} is not one of KMIP_PROBE_TRANSPORT_TTLV_TLS to KMIP_PROBE_TRANSPORT_XML_HTTPS"
                ))
            })?;
            if !read.channels.contains(&channel) {
                read.channels.push(channel);
            }
        }
    }
    // SAFETY: the same.
    read.run_id = unsafe { text_at(options.run, "run") }?;
    // SAFETY: the same.
    read.ledger = unsafe { text_at(options.ledger, "ledger") }?.map(Into::into);
    Ok(read)
}

/// The options of a run, in the types of the probe, without the progress
/// function.
///
/// # Safety
/// `options` is null or points to a `kmip_probe_options` that keeps the
/// rules of the header.
unsafe fn read(options: *const kmip_probe_options) -> Result<Options, Failure> {
    // SAFETY: the caller's promise.
    let options: kmip_probe_options = unsafe { memory::sized(options) }?;
    // SAFETY: the same.
    let mut read = unsafe { read_shared(&options) }?;
    // SAFETY: every text of the options is null or C text.
    let text = |pointer, name: &str| unsafe { text_at(pointer, name) };
    read.vendor = text(options.vendor, "vendor")?.map(|vendor| vendor.to_lowercase());
    read.product = text(options.product, "product")?;
    read.product_version = text(options.product_version, "product_version")?;
    read.product_vendor = text(options.product_vendor, "product_vendor")?;
    read.date = text(options.date, "date")?;
    read.read_only = options.read_only;
    read.record = options.record;
    if let Some(transcript) = text(options.replay, "replay")? {
        read.replay = Some(
            Transcript::parse(&transcript)
                .map_err(|why| Failure::argument(format!("replay: {why}")))?,
        );
    }
    // SAFETY: null or a stop of this library, not freed yet (kmipkit.h).
    read.stop = unsafe { options.stop.as_ref() }.map(|stop| Arc::clone(&stop.0));
    read.validate().map_err(Failure::argument)?;
    Ok(read)
}

/// The waiting and the limits of the options, on a TLS configuration.
fn bounded(mut tls: TlsConfig, options: &kmip_options) -> TlsConfig {
    if let Some(timeout) = wait(options.timeout_ms) {
        tls = tls.timeout(timeout);
    }
    if let Some(timeout) = wait(options.connect_timeout_ms) {
        tls = tls.connect_timeout(timeout);
    }
    if let Some(timeout) = wait(options.exchange_timeout_ms) {
        tls = tls.exchange_timeout(timeout);
    }
    if options.max_message_size != 0 || options.max_depth != 0 || options.max_message_items != 0 {
        let mut limits = limits(options.max_message_size, options.max_depth);
        limits.max_message_items = options.max_message_items;
        tls = tls.limits(limits);
    }
    tls
}

/// The transport `KMIP_PROBE_*` names by number: they are numbered in the
/// order the probe lists them.
fn channel(number: u32) -> Option<Channel> {
    let index = usize::try_from(number).ok()?.checked_sub(1)?;
    Channel::ALL.get(index).copied()
}

fn exit_number(exit: Exit) -> u32 {
    match exit {
        Exit::Done => KMIP_PROBE_EXIT_DONE,
        Exit::NeedsPerson => KMIP_PROBE_EXIT_NEEDS_PERSON,
        _ => KMIP_PROBE_EXIT_FAILED,
    }
}

fn numbers(numbers: &[usize]) -> Vec<u32> {
    numbers
        .iter()
        .map(|number| u32::try_from(*number).unwrap_or(u32::MAX))
        .collect()
}

fn finding(owner: &mut kmip_owner, found: &Finding) -> kmip_probe_finding {
    let (outcome, value, why) = match &found.outcome {
        Outcome::StandardWorks => (KMIP_PROBE_OUTCOME_STANDARD_WORKS, None, None),
        Outcome::Needs(value) => (KMIP_PROBE_OUTCOME_NEEDS, Some(*value), None),
        Outcome::NoValueWorks => (KMIP_PROBE_OUTCOME_NO_VALUE_WORKS, None, None),
        Outcome::NotObserved => (KMIP_PROBE_OUTCOME_NOT_OBSERVED, None, None),
        Outcome::NotProbed(why) => (KMIP_PROBE_OUTCOME_NOT_PROBED, None, Some(why.as_str())),
        Outcome::Conflict(why) => (KMIP_PROBE_OUTCOME_CONFLICT, None, Some(why.as_str())),
        // An outcome of a later probe that this header has no number for.
        _ => (0, None, None),
    };
    let evidence = numbers(&found.evidence);
    let details: Vec<*const c_char> = found.details.iter().map(|text| owner.text(text)).collect();
    kmip_probe_finding {
        size: size_of::<kmip_probe_finding>(),
        setting: owner.text(found.setting),
        outcome,
        value: value.map_or(ptr::null(), |value| owner.text(value)),
        why: why.map_or(ptr::null(), |why| owner.text(why)),
        text: owner.text(&found.outcome.describe()),
        evidence: owner.list(evidence),
        details: owner.list(details),
    }
}

fn observation(owner: &mut kmip_owner, seen: &Observation) -> kmip_probe_observation {
    let transport = Channel::ALL
        .iter()
        .position(|known| *known == seen.channel)
        .and_then(|index| u32::try_from(index + 1).ok());
    kmip_probe_observation {
        size: size_of::<kmip_probe_observation>(),
        subject: owner.text(&seen.subject),
        transport: transport.unwrap_or_default(),
        version: version_number(seen.version),
        verdict: match seen.verdict {
            Verdict::AsStandard => KMIP_PROBE_VERDICT_AS_STANDARD,
            Verdict::Deviates => KMIP_PROBE_VERDICT_DEVIATES,
            Verdict::NotSupported => KMIP_PROBE_VERDICT_NOT_SUPPORTED,
            _ => KMIP_PROBE_VERDICT_UNCLEAR,
        },
        text: owner.text(&seen.text),
        evidence: owner.list(numbers(&seen.evidence)),
    }
}

fn object(owner: &mut kmip_owner, checked: &Checked) -> kmip_probe_object {
    kmip_probe_object {
        size: size_of::<kmip_probe_object>(),
        unique_identifier: owner.text(if checked.made.id.contains('\0') {
            ""
        } else {
            &checked.made.id
        }),
        name: owner.text(&checked.made.name),
        kind: owner.text(&checked.made.what),
        destroyed: owner.text(&checked.destroy),
        remains: match &checked.remains {
            Remains::Nothing => KMIP_PROBE_REMAINS_NOTHING,
            Remains::DestroyedRecord(_) => KMIP_PROBE_REMAINS_RECORD,
            Remains::Unusable(_) => KMIP_PROBE_REMAINS_UNUSABLE,
            // What is not known to be unusable is told as left.
            _ => KMIP_PROBE_REMAINS_LEFT,
        },
        remains_text: owner.text(checked.remains.describe()),
    }
}

fn lost(owner: &mut kmip_owner, lost: &Lost) -> kmip_probe_lost {
    let names: Vec<*const c_char> = lost.names.iter().map(|name| owner.text(name)).collect();
    kmip_probe_lost {
        size: size_of::<kmip_probe_lost>(),
        names: owner.list(names),
        why: owner.text(&lost.why),
    }
}

impl kmip_probe_result {
    /// What a run and a cleanup both have.
    fn new(
        run: &str,
        exit: Exit,
        problems: &[String],
        objects: &[Checked],
        not_found: &[Lost],
        report: &str,
    ) -> kmip_probe_result {
        let mut owner = kmip_owner::default();
        kmip_probe_result {
            exit: exit_number(exit),
            stopped: false,
            run: memory::c_string(run),
            problems: problems.iter().map(|text| memory::c_string(text)).collect(),
            vendor_identification: None,
            server_name: None,
            product_name: None,
            server_version: None,
            findings: Vec::new(),
            observations: Vec::new(),
            objects: objects.iter().map(|o| object(&mut owner, o)).collect(),
            lost: not_found.iter().map(|l| lost(&mut owner, l)).collect(),
            profile: None,
            report: memory::c_string(report),
            transcript: None,
            replay_mismatch: None,
            _owner: owner,
        }
    }

    fn of_run(probe: &Probe) -> kmip_probe_result {
        let text = |text: &Option<String>| text.as_deref().map(memory::c_string);
        let mut result = kmip_probe_result::new(
            &probe.run,
            probe.exit,
            &probe.problems,
            &probe.objects,
            &probe.lost,
            &probe.report,
        );
        result.stopped = probe.stopped;
        result.vendor_identification = text(&probe.identity.vendor_identification);
        result.server_name = text(&probe.identity.server_name);
        result.product_name = text(&probe.identity.product_name);
        result.server_version = text(&probe.identity.server_version);
        result.findings = probe
            .findings
            .iter()
            .map(|found| finding(&mut result._owner, found))
            .collect();
        result.observations = probe
            .observations
            .iter()
            .map(|seen| observation(&mut result._owner, seen))
            .collect();
        result.profile = text(&probe.profile);
        result.transcript = probe
            .transcript
            .as_ref()
            .map(|transcript| memory::c_string(&transcript.text()));
        result.replay_mismatch = text(&probe.replay_mismatch);
        result
    }

    fn of_cleanup(cleanup: &Cleanup) -> kmip_probe_result {
        kmip_probe_result::new(
            &cleanup.run,
            cleanup.exit,
            &cleanup.problems,
            &cleanup.objects,
            &cleanup.lost,
            &cleanup.report,
        )
    }
}

/// A new stop, for `kmip_probe_options.stop` or `kmip_probe_command`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_stop_new() -> *mut kmip_probe_stop {
    guard_pointer(|| {
        let stop = kmip_probe_stop(Arc::new(AtomicBool::new(false)));
        Some(Box::into_raw(Box::new(stop)))
    })
}

/// Tells the runs that have this stop to end: the connection or the request
/// under way is waited for, no other is sent but those of the cleanup, and
/// the run returns once that has ended, with `kmip_probe_result_stopped`,
/// `KMIP_PROBE_EXIT_FAILED` and no profile. At any moment, before the run
/// starts included; from any thread, as many times as wanted, and from a
/// signal handler: it only writes one flag. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_stop_now(stop: *const kmip_probe_stop) {
    // Not through `guard_void`, which may start the logger: a signal handler
    // can do no more than this, and this cannot panic.
    // SAFETY: null or a stop of this library, not freed yet (kmipkit.h).
    if let Some(stop) = unsafe { stop.as_ref() } {
        stop.0.store(true, Ordering::SeqCst);
    }
}

/// Frees a stop. Null is accepted. The runs that have started with it go on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_stop_free(stop: *mut kmip_probe_stop) {
    guard_void(|| {
        if !stop.is_null() {
            // SAFETY: a stop this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(stop) });
        }
    })
}

fn place_for(out: *mut *mut kmip_probe_result) -> Result<(), Failure> {
    if out.is_null() {
        return Err(Failure::argument("the place for the result is required"));
    }
    Ok(())
}

/// Measures what the server of `options` needs beyond the standard:
/// `result` receives what was found, the profile and the report, to free
/// with `kmip_probe_result_free`. It takes from some seconds to minutes, and
/// opens its own connections.
///
/// Whatever was found is a result, not an error: so is a run that could not
/// be done (`kmip_probe_result_exit`). The error is for options that cannot
/// be, before anything is sent.
///
/// Every object the probe made is destroyed before this returns, whether the
/// run ends, fails or is stopped. The library catches no signal: a program
/// that wants Ctrl-C to end the run through its cleanup calls
/// `kmip_probe_stop_now` from its handler.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_run(
    options: *const kmip_probe_options,
    result: *mut *mut kmip_probe_result,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(result)?;
        // SAFETY: the caller's promise (kmipkit.h).
        let told = unsafe { told(options) }?;
        in_its_own_thread(told.as_ref(), |progress| {
            // SAFETY: the same.
            let mut options = unsafe { read(options) }?;
            options.progress = progress;
            let probe = kmip_probe_result::of_run(&kmipkit_probe::run(&options));
            // SAFETY: the caller gave a place for one pointer (kmipkit.h).
            unsafe { result.write(Box::into_raw(Box::new(probe))) };
            Ok(())
        })
    })
}

/// Destroys what a run that was killed left, and nothing else: the objects
/// `ledger` lists, and those with the names of `run`. One of the two is
/// needed. Of the other options it reads `connection`, the ports and
/// `transports`, which are those of the run, and `read_only`, which it
/// refuses; whatever the rest point at may have been freed. `result`
/// receives what it did, with a report and without a profile, to free with
/// `kmip_probe_result_free`. Nothing stops it, and it can be repeated: a
/// ledger whose run left nothing says so from then on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_cleanup(
    options: *const kmip_probe_options,
    result: *mut *mut kmip_probe_result,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(result)?;
        in_its_own_thread(None, |_| {
            // SAFETY: the caller's promise (kmipkit.h).
            let options: kmip_probe_options = unsafe { memory::sized(options) }?;
            if options.read_only {
                return Err(Failure::argument(
                    "a cleanup destroys objects: it cannot be read_only",
                ));
            }
            // SAFETY: the same.

            let options = unsafe { read_shared(&options) }?;
            options.validate().map_err(Failure::argument)?;
            let cleanup = kmipkit_probe::cleanup_run(&options).map_err(Failure::argument)?;
            let done = kmip_probe_result::of_cleanup(&cleanup);
            // SAFETY: the caller gave a place for one pointer (kmipkit.h).
            unsafe { result.write(Box::into_raw(Box::new(done))) };
            Ok(())
        })
    })
}

/// The command `kmipkit-probe`, whole, with the `count` texts of `arguments`
/// (the options of `docs/probe.md`, without the name of the program) and the
/// variables `KMIPKIT_PROBE_*` of the process, where the passwords go: it
/// writes on the standard output and error of the process, and the profile,
/// the report and the ledger in files. `exit_code` receives the code the
/// process should end with, also when the arguments are wrong.
///
/// `stop` may be null. The program catches the signals, not this function:
/// what `kmipkit-probe` installs calls `kmip_probe_stop_now` at each Ctrl-C
/// or SIGTERM, and this returns once its cleanup has ended.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_command(
    arguments: *const *const c_char,
    count: usize,
    stop: *const kmip_probe_stop,
    exit_code: *mut i32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if exit_code.is_null() {
            return Err(Failure::argument("the place for the exit code is required"));
        }
        let list = kmip_list {
            items: arguments,
            count,
        };
        if arguments.is_null() && count != 0 {
            return Err(Failure::argument("arguments is required"));
        }
        // SAFETY: the caller gave `count` texts (kmipkit.h).
        let arguments = unsafe { list.values() }?
            .iter()
            // SAFETY: each is C text.
            .map(|text| unsafe { memory::required_text(*text) })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|failure| failure.at("arguments"))?;
        // SAFETY: null or a stop of this library, not freed yet (kmipkit.h).
        let stop = unsafe { stop.as_ref() }.map_or_else(Arc::default, |stop| Arc::clone(&stop.0));
        let code = in_its_own_thread(None, |_| Ok(kmipkit_probe::command::run(arguments, &stop)))?;
        // SAFETY: a place of the caller, checked above.
        unsafe { exit_code.write(code) };
        Ok(())
    })
}

/// A result of the caller: null, or one the library gave.
fn of<'a>(result: *const kmip_probe_result) -> Option<&'a kmip_probe_result> {
    // SAFETY: null or a result of this library, not freed (kmipkit.h).
    unsafe { result.as_ref() }
}

fn text_of(text: Option<&CString>) -> *const c_char {
    text.map_or(ptr::null(), |text| text.as_ptr())
}

/// How it ended: `KMIP_PROBE_EXIT_DONE`, `KMIP_PROBE_EXIT_FAILED` or
/// `KMIP_PROBE_EXIT_NEEDS_PERSON`, the exit codes of the command.
/// `KMIP_PROBE_EXIT_FAILED` if `result` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_exit(result: *const kmip_probe_result) -> u32 {
    guard_value(KMIP_PROBE_EXIT_FAILED, || {
        of(result).map_or(KMIP_PROBE_EXIT_FAILED, |r| r.exit)
    })
}

/// Whether the run was told to stop (`kmip_probe_stop_now`) before it had
/// measured everything: it destroyed its objects all the same, and has no
/// profile. False for a cleanup, which nothing stops, and for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_stopped(result: *const kmip_probe_result) -> bool {
    guard_value(false, || of(result).is_some_and(|r| r.stopped))
}

/// The identifier of the run, in the names of its objects. Null if `result`
/// is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_run(result: *const kmip_probe_result) -> *const c_char {
    guard_value(ptr::null(), || text_of(of(result).map(|r| &r.run)))
}

/// How many reasons there are for it not to have ended with
/// `KMIP_PROBE_EXIT_DONE`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_problem_count(
    result: *const kmip_probe_result,
) -> usize {
    guard_value(0, || of(result).map_or(0, |r| r.problems.len()))
}

/// The reason at `index` (from 0), for people; null beyond the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_problem_at(
    result: *const kmip_probe_result,
    index: usize,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(result).and_then(|r| r.problems.get(index)))
    })
}

/// The *Vendor Identification* the server gave in its answer to *Query*;
/// null if it gave none, and after a cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_vendor_identification(
    result: *const kmip_probe_result,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(result).and_then(|r| r.vendor_identification.as_ref()))
    })
}

/// The *Server Name* it gave; null if none, and after a cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_server_name(
    result: *const kmip_probe_result,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(result).and_then(|r| r.server_name.as_ref()))
    })
}

/// The *Product Name* it gave; null if none, and after a cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_product_name(
    result: *const kmip_probe_result,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(result).and_then(|r| r.product_name.as_ref()))
    })
}

/// The *Server Version* it gave; null if none, and after a cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_server_version(
    result: *const kmip_probe_result,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(result).and_then(|r| r.server_version.as_ref()))
    })
}

/// How many settings the result has something to say of: every one after a
/// run, none after a cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_finding_count(
    result: *const kmip_probe_result,
) -> usize {
    guard_value(0, || of(result).map_or(0, |r| r.findings.len()))
}

/// What was found for the setting at `index` (from 0), in the order of the
/// format of a profile; null beyond the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_finding_at(
    result: *const kmip_probe_result,
    index: usize,
) -> *const kmip_probe_finding {
    guard_value(ptr::null(), || {
        of(result)
            .and_then(|r| r.findings.get(index))
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// How many things were seen of the server that no setting changes: none
/// after a cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_observation_count(
    result: *const kmip_probe_result,
) -> usize {
    guard_value(0, || of(result).map_or(0, |r| r.observations.len()))
}

/// What was seen at `index` (from 0); null beyond the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_observation_at(
    result: *const kmip_probe_result,
    index: usize,
) -> *const kmip_probe_observation {
    guard_value(ptr::null(), || {
        of(result)
            .and_then(|r| r.observations.get(index))
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// How many objects of the probe's own the run made.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_object_count(result: *const kmip_probe_result) -> usize {
    guard_value(0, || of(result).map_or(0, |r| r.objects.len()))
}

/// The object at `index` (from 0) and what remains of it; null beyond the
/// last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_object_at(
    result: *const kmip_probe_result,
    index: usize,
) -> *const kmip_probe_object {
    guard_value(ptr::null(), || {
        of(result)
            .and_then(|r| r.objects.get(index))
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// How many times the probe cannot say whether an object is there.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_lost_count(result: *const kmip_probe_result) -> usize {
    guard_value(0, || of(result).map_or(0, |r| r.lost.len()))
}

/// The names at `index` (from 0) that may be on the server, and why it is
/// not known; null beyond the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_lost_at(
    result: *const kmip_probe_result,
    index: usize,
) -> *const kmip_probe_lost {
    guard_value(ptr::null(), || {
        of(result)
            .and_then(|r| r.lost.get(index))
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// The profile, in the format of `docs/profiles/format.md`, which
/// `kmip_profile_load_text` reads. Null when it could not be written (the
/// run did not finish, nothing answered, nothing says which product it is), and
/// after a cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_profile(
    result: *const kmip_probe_result,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(result).and_then(|r| r.profile.as_ref()))
    })
}

/// The report, in Markdown: every request and what it showed. Null if
/// `result` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_report(
    result: *const kmip_probe_result,
) -> *const c_char {
    guard_value(ptr::null(), || text_of(of(result).map(|r| &r.report)))
}

/// Every exchange of the run, if `record` asked for it, to play it back
/// (`replay`); null otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_transcript(
    result: *const kmip_probe_result,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(result).and_then(|r| r.transcript.as_ref()))
    })
}

/// Where a run played back (`replay`) differed from its transcript; null if
/// it did not.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_replay_mismatch(
    result: *const kmip_probe_result,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(result).and_then(|r| r.replay_mismatch.as_ref()))
    })
}

/// Frees a result and everything it gave. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_probe_result_free(result: *mut kmip_probe_result) {
    guard_void(|| {
        if !result.is_null() {
            // SAFETY: a result this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(result) });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_numbers_of_the_transports_are_their_order() {
        let named = [
            (KMIP_PROBE_TRANSPORT_TTLV_TLS, Channel::TtlvTls),
            (KMIP_PROBE_TRANSPORT_TTLV_HTTPS, Channel::TtlvHttps),
            (KMIP_PROBE_TRANSPORT_JSON_HTTPS, Channel::JsonHttps),
            (KMIP_PROBE_TRANSPORT_XML_HTTPS, Channel::XmlHttps),
        ];
        assert_eq!(named.len(), Channel::ALL.len());
        for (number, expected) in named {
            assert_eq!(channel(number), Some(expected));
        }
        assert_eq!(channel(0), None);
        assert_eq!(channel(5), None);
    }

    #[test]
    fn the_exit_codes_are_those_of_the_command() {
        for exit in [Exit::Done, Exit::Failed, Exit::NeedsPerson] {
            assert_eq!(exit_number(exit) as i32, exit.code());
        }
    }
}
