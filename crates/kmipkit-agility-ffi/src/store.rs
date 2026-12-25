//! The store in C: policies read from a folder, a KMIP server or a central
//! server, kept up to date, and put in force in the guards it gives.
//!
//! A KMIP source needs a connection of the store's own. The program's
//! clients belong to the core's library, so the store opens its own, from
//! a `kmip_agility_connection`: plain C data, read here.

use std::ffi::{CString, c_char, c_void};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use kmipkit::Client;
use kmipkit::client::ClientBuilder;
use kmipkit::profiles::Profile;
use kmipkit::protocol::operations::{Payload, QueryResponse};
use kmipkit::spec::Tag;
use kmipkit::transport::tls::{DEFAULT_TIMEOUT, TlsConfig};
use kmipkit::ttlv::{self, Value};
use kmipkit_agility::{
    Change, ChangeKind, Policy, RECONNECT_BETWEEN, Source, Store, StoreError, WhenUnavailable,
};

use crate::options::{self, kmip_options};
use crate::steps::{kmip_bytes, version_of};
use crate::{
    Failure, Slot, bytes_at, call, guard_at, guard_value, guard_void, kmip_agility_error,
    kmip_agility_guard, kmip_agility_policy, kmip_agility_trusted_key, kmip_status, mode_of,
    policy_at, required, sized, str_at, text, trusted,
};

const UNAVAILABLE: kmip_status = 123;
/// `KMIP_STATUS_CONFIGURATION`: a profile the library does not have.
const CONFIGURATION: kmip_status = 1;

/// How the store connects to a KMIP server (`kmip_agility_connection`).
#[repr(C)]
pub struct kmip_agility_connection {
    /// `sizeof(kmip_agility_connection)`: set by its `_INIT` macro.
    pub size: usize,
    /// The host name of the server. Required.
    pub host: *const c_char,
    /// Its port; 0 is 5696.
    pub port: u16,
    /// A PEM file with the authority that signed the server's certificate;
    /// null for the system's.
    pub ca_file: *const c_char,
    /// A PEM file with the client's certificate. Required: mutual TLS.
    pub certificate_file: *const c_char,
    /// A PEM file with its key. Required.
    pub key_file: *const c_char,
    /// The KMIP version, `KMIP_VERSION_*`; 0 for the library's default.
    pub version: u32,
    /// A server profile: product (`"Cosmian KMS"`) and version
    /// (`"5.30.0"`); null for standard KMIP.
    pub profile_product: *const c_char,
    /// The version of the product of the profile.
    pub profile_version: *const c_char,
    /// How long a request may take, in milliseconds; 0 for the library's
    /// default (30 seconds).
    pub timeout_ms: u64,
    /// The whole options of a connection, in place of every other field. A
    /// library older than 1.3.0 does not know this field, and refuses it.
    pub options: *const kmip_options,
    /// The credentials of `options`, whose own are objects of the other
    /// library: an *Authentication* structure in TTLV.
    pub credentials: kmip_bytes,
}

/// What a store reads from (`kmip_agility_source`).
pub struct kmip_agility_source {
    source: Source,
}

/// Text that may be null.
pub(crate) unsafe fn optional<'a>(
    pointer: *const c_char,
    what: &str,
) -> Result<Option<&'a str>, Failure> {
    if pointer.is_null() {
        Ok(None)
    } else {
        // SAFETY: not null; the header's contract.
        unsafe { str_at(pointer, what) }.map(Some)
    }
}

/// A server profile the library has, or `None` if none is named.
pub(crate) fn profile_of(
    product: Option<&str>,
    version: Option<&str>,
) -> Result<Option<Profile>, Failure> {
    match product {
        None if version.is_some() => Err(Failure::argument(
            "a profile_version needs its profile_product",
        )),
        None => Ok(None),
        Some(product) => kmipkit::profiles::find(product, version.unwrap_or(""))
            .map(Some)
            .map_err(|why| Failure::new(CONFIGURATION, why.to_string())),
    }
}

/// A function that connects as `connection` says, checked now. The files of
/// its certificate are read at each connection: one renewed on disk is used.
unsafe fn connector(
    connection: *const kmip_agility_connection,
) -> Result<impl Fn() -> Result<Client, kmipkit::Error> + Send + Sync + 'static, Failure> {
    // SAFETY: null or the caller's structure.
    let connection = unsafe { sized(connection, "connection") }?
        .ok_or_else(|| Failure::argument("connection is null"))?;
    let (builder, tls) = if connection.options.is_null() {
        if !connection.credentials.data.is_null() {
            return Err(Failure::argument(
                "connection.credentials go with connection.options",
            ));
        }
        // SAFETY: the header's contract for each text.
        unsafe { files(&connection) }?
    } else {
        let alone = connection.host.is_null()
            && connection.port == 0
            && connection.ca_file.is_null()
            && connection.certificate_file.is_null()
            && connection.key_file.is_null()
            && connection.version == 0
            && connection.profile_product.is_null()
            && connection.profile_version.is_null()
            && connection.timeout_ms == 0;
        if !alone {
            return Err(Failure::argument(
                "connection.options is the whole connection: the other fields are not given with it",
            ));
        }
        // SAFETY: the header's contract, that of `kmip_connect`.
        unsafe { options::builder(connection.options, connection.credentials) }?
    };
    Ok(move || builder.clone().tls(tls.clone()).connect())
}

/// The connection of the fields that are not `options`: TTLV, with the
/// client's certificate in files.
unsafe fn files(
    connection: &kmip_agility_connection,
) -> Result<(ClientBuilder, TlsConfig), Failure> {
    // The store always shows a certificate (mutual TLS): a KMIP client is
    // identified by its certificate.
    let identity = |file: *const c_char, what: &str| {
        // SAFETY: the header's contract for the text.
        unsafe { str_at(file, what) }.map_err(|_| {
            Failure::argument(format!(
                "{what} is required: the store connects with a client certificate and its key \
                 (mutual TLS)"
            ))
        })
    };
    let mut tls = TlsConfig::new().identity_files(
        identity(connection.certificate_file, "connection.certificate_file")?,
        identity(connection.key_file, "connection.key_file")?,
    );
    // SAFETY: the header's contract for each text.
    let (host, ca, product, product_version) = unsafe {
        (
            str_at(connection.host, "connection.host")?,
            optional(connection.ca_file, "connection.ca_file")?,
            optional(connection.profile_product, "connection.profile_product")?,
            optional(connection.profile_version, "connection.profile_version")?,
        )
    };
    if let Some(ca) = ca {
        tls = tls.ca_file(ca);
    }
    // The whole request, however its reads are spread, and each of them.
    let limit = match connection.timeout_ms {
        0 => DEFAULT_TIMEOUT,
        milliseconds => Duration::from_millis(milliseconds),
    };
    tls = tls.timeout(Some(limit)).exchange_timeout(Some(limit));
    let mut builder = Client::builder(host);
    if connection.port != 0 {
        builder = builder.port(connection.port);
    }
    if connection.version != 0 {
        builder = builder.version(version_of(connection.version)?);
    }
    if let Some(profile) = profile_of(product, product_version)? {
        builder = builder.profile(profile);
    }
    Ok((builder, tls))
}

/// A profile loaded, or why not.
fn loaded(
    table: Result<&'static kmipkit::profiles::Table, kmipkit::profiles::Error>,
) -> Result<(), Failure> {
    table
        .map(|_| ())
        .map_err(|why| Failure::argument(why.to_string()))
}

/// Loads the server profile in the file `path`, as the core's
/// `kmip_profile_load_file` does, for this library: the two libraries have
/// each their own profiles, and a connection of a store finds only those
/// built in and those loaded here.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_profile_load_file(
    path: *const c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for `path`.
        loaded(kmipkit::profiles::load_file(unsafe {
            str_at(path, "path")
        }?))
    })
}

/// Loads a server profile from its text, as `kmip_agility_profile_load_file`
/// does from a file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_profile_load_text(
    text: *const c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for `text`.
        loaded(kmipkit::profiles::load_str(unsafe {
            str_at(text, "text")
        }?))
    })
}

fn give_source(source: Source, out: *mut *mut kmip_agility_source) {
    // SAFETY: checked not null by the caller of this function.
    unsafe { *out = Box::into_raw(Box::new(kmip_agility_source { source })) };
}

/// A folder: every policy in it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_source_folder(
    path: *const c_char,
    out: *mut *mut kmip_agility_source,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `path`.
        let path = unsafe { str_at(path, "path") }?;
        give_source(Source::folder(path), out);
        Ok(())
    })
}

/// A KMIP server: the `count` policies `names`, each an Opaque Object
/// found by its Name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_source_kmip(
    connection: *const kmip_agility_connection,
    names: *const *const c_char,
    count: usize,
    out: *mut *mut kmip_agility_source,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        if count > 0 && names.is_null() {
            return Err(Failure::argument("names is null"));
        }
        let names: Vec<String> = if count == 0 {
            Vec::new()
        } else {
            // SAFETY: the header says `names` has `count` texts.
            unsafe { std::slice::from_raw_parts(names, count) }
                .iter()
                // SAFETY: each is a text of the caller.
                .map(|name| unsafe { str_at(*name, "a name of names") }.map(str::to_string))
                .collect::<Result<_, _>>()?
        };
        // SAFETY: the header's contract for `connection`.
        let connect = unsafe { connector(connection) }?;
        give_source(Source::kmip(connect, names), out);
        Ok(())
    })
}

/// A central server of policies: every policy it gives this program, and
/// each new version it sends.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_source_central(
    connection: *const kmip_agility_connection,
    out: *mut *mut kmip_agility_source,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `connection`.
        let connect = unsafe { connector(connection) }?;
        give_source(Source::central(connect), out);
        Ok(())
    })
}

/// Frees a source that was not given to a store. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_source_free(source: *mut kmip_agility_source) {
    guard_void(|| {
        if !source.is_null() {
            // SAFETY: a source this library made, not freed or given before.
            drop(unsafe { Box::from_raw(source) });
        }
    })
}

// ---- the store ----

/// How a store reads (`kmip_agility_store_options`); zero is the default
/// of each field.
#[repr(C)]
pub struct kmip_agility_store_options {
    /// `sizeof(kmip_agility_store_options)`: set by its `_INIT` macro.
    pub size: usize,
    /// Refresh every so many milliseconds, on a thread of the store's own
    /// (at least 10); 0: no thread, the program calls
    /// `kmip_agility_store_refresh`.
    pub every_ms: u64,
    /// A local policy every policy of the store is put under; null for none.
    pub floor: *const kmip_agility_policy,
    /// Accept only policies signed by one of these `signed_by_count` keys;
    /// none: no signature is asked for.
    pub signed_by: *const *const kmip_agility_trusted_key,
    /// How many.
    pub signed_by_count: usize,
    /// For a central server: the first wait before opening a lost
    /// connection again, in milliseconds; 0: 1 second.
    pub reconnect_shortest_ms: u64,
    /// The longest wait; 0: 5 minutes.
    pub reconnect_longest_ms: u64,
    /// With signatures: a file to keep the highest serial taken of each
    /// policy in; null: none.
    pub remember_serials: *const c_char,
    /// `KMIP_AGILITY_UNAVAILABLE_KEEP_LAST` (0) or `_REFUSE`.
    pub when_unavailable: u32,
}

/// Policies kept up to date (`kmip_agility_store`).
pub struct kmip_agility_store {
    store: Store,
    listener: Slot<kmip_agility_change_listener>,
}

impl Drop for kmip_agility_store {
    fn drop(&mut self) {
        // The connection to a central server may still tell a change after
        // the store is gone: no listener is left to call by then, and one in
        // progress on another thread has returned.
        self.listener.clear();
    }
}

unsafe fn store_at<'a>(store: *const kmip_agility_store) -> Result<&'a Store, Failure> {
    // SAFETY: null or a store of this library.
    unsafe { store.as_ref() }
        .map(|store| &store.store)
        .ok_or_else(|| Failure::argument("store is null"))
}

/// A store that reads from `source`, which it takes (even when it fails),
/// as `options` say (null: the defaults). It reads nothing yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_store_new(
    source: *mut kmip_agility_source,
    options: *const kmip_agility_store_options,
    out: *mut *mut kmip_agility_store,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // Taken whatever happens next.
        let source = (!source.is_null()).then(|| {
            // SAFETY: a source this library made, not freed or given before.
            unsafe { Box::from_raw(source) }.source
        });
        required(out, "out")?;
        let source = source.ok_or_else(|| Failure::argument("source is null"))?;
        let mut builder = Store::builder(source);
        // SAFETY: null or the caller's structure.
        if let Some(options) = unsafe { sized(options, "options") }? {
            if options.every_ms != 0 {
                builder = builder.every(Duration::from_millis(options.every_ms));
            }
            if !options.floor.is_null() {
                // SAFETY: a policy of this library.
                let floor = unsafe { policy_at(options.floor) }?;
                builder = builder.floor(Policy::clone(floor));
            }
            // SAFETY: the header's contract for `signed_by`.
            for key in unsafe { trusted(options.signed_by, options.signed_by_count) }? {
                builder = builder.signed_by(key);
            }
            if options.reconnect_shortest_ms != 0 || options.reconnect_longest_ms != 0 {
                let or = |millis: u64, default: Duration| {
                    if millis == 0 {
                        default
                    } else {
                        Duration::from_millis(millis)
                    }
                };
                builder = builder.reconnect_between(
                    or(options.reconnect_shortest_ms, RECONNECT_BETWEEN.0),
                    or(options.reconnect_longest_ms, RECONNECT_BETWEEN.1),
                );
            }
            // SAFETY: the header's contract.
            if let Some(path) = unsafe { optional(options.remember_serials, "remember_serials") }? {
                builder = builder.remember_serials(path);
            }
            builder = builder.when_unavailable(match options.when_unavailable {
                0 => WhenUnavailable::KeepLast,
                1 => WhenUnavailable::Refuse,
                other => {
                    return Err(Failure::argument(format!(
                        "{other} is not a KMIP_AGILITY_UNAVAILABLE_*"
                    )));
                }
            });
        }
        let store = builder.build();
        // SAFETY: checked not null.
        unsafe {
            *out = Box::into_raw(Box::new(kmip_agility_store {
                store,
                listener: Slot::default(),
            }))
        };
        Ok(())
    })
}

/// Frees a store: its thread stops; its guards keep the policies they
/// have. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_store_free(store: *mut kmip_agility_store) {
    guard_void(|| {
        if !store.is_null() {
            // SAFETY: a store this library made, not freed before.
            drop(unsafe { Box::from_raw(store) });
        }
    })
}

/// A guard of every policy of the store, kept up to date. The first reads
/// every policy, and fails if one cannot be had or put in force.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_store_guard(
    store: *const kmip_agility_store,
    mode: u32,
    out: *mut *mut kmip_agility_guard,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `store`.
        let store = unsafe { store_at(store) }?;
        let guard = store.guard(mode_of(mode)?).map_err(|error| match error {
            StoreError::Invalid(error) => Failure::from(error),
            other => Failure::new(UNAVAILABLE, other.to_string()),
        })?;
        // SAFETY: checked not null.
        unsafe { *out = kmip_agility_guard::of(guard) };
        Ok(())
    })
}

/// The policies a store holds, or a guard has in force
/// (`kmip_agility_stored`): the fingerprint of each, for a store's.
pub struct kmip_agility_stored {
    policies: Vec<(*mut kmip_agility_policy, Option<CString>)>,
}

fn give_stored(
    policies: impl Iterator<Item = (Arc<Policy>, Option<CString>)>,
    out: *mut *mut kmip_agility_stored,
) {
    let policies = policies
        .map(|(policy, fingerprint)| (kmip_agility_policy::of(policy), fingerprint))
        .collect();
    // SAFETY: checked not null by the caller of this function.
    unsafe { *out = Box::into_raw(Box::new(kmip_agility_stored { policies })) };
}

/// Every policy the store holds, deprecated ones too, by name, for the
/// caller to free with `kmip_agility_stored_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_store_policies(
    store: *const kmip_agility_store,
    out: *mut *mut kmip_agility_stored,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `store`.
        let policies = unsafe { store_at(store) }?.policies().into_iter();
        give_stored(
            policies.map(|stored| (stored.policy, Some(text(stored.fingerprint)))),
            out,
        );
        Ok(())
    })
}

/// Every policy the guard has in force, by name, at once, for the caller to
/// free with `kmip_agility_stored_free`: a list that does not change, where
/// `kmip_agility_guard_policy_count` and `_policy` may see the policies
/// change between two calls. A guard's have no fingerprint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_policies(
    guard: *const kmip_agility_guard,
    out: *mut *mut kmip_agility_stored,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `guard`.
        let policies = unsafe { guard_at(guard) }?.policies().into_iter();
        give_stored(policies.map(|policy| (policy, None)), out);
        Ok(())
    })
}

/// How many.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_stored_count(stored: *const kmip_agility_stored) -> usize {
    guard_value(0, || {
        // SAFETY: null or a list of this library.
        unsafe { stored.as_ref() }.map_or(0, |stored| stored.policies.len())
    })
}

/// The policy `index`, lent: it lives as long as the list. Null past the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_stored_policy(
    stored: *const kmip_agility_stored,
    index: usize,
) -> *const kmip_agility_policy {
    guard_value(ptr::null(), || {
        // SAFETY: null or a list of this library.
        unsafe { stored.as_ref() }
            .and_then(|stored| stored.policies.get(index))
            .map_or(ptr::null(), |(policy, _)| policy.cast_const())
    })
}

/// Its fingerprint, as its source gives it. Null past the last, and for
/// the policies of a guard.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_stored_fingerprint(
    stored: *const kmip_agility_stored,
    index: usize,
) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: null or a list of this library.
        unsafe { stored.as_ref() }
            .and_then(|stored| stored.policies.get(index))
            .and_then(|(_, fingerprint)| fingerprint.as_ref())
            .map_or(ptr::null(), |fingerprint| fingerprint.as_ptr())
    })
}

/// Frees the list and its policies. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_stored_free(stored: *mut kmip_agility_stored) {
    guard_void(|| {
        if stored.is_null() {
            return;
        }
        // SAFETY: a list this library made, not freed before.
        let stored = unsafe { Box::from_raw(stored) };
        for (policy, _) in stored.policies {
            // SAFETY: made by `kmip_agility_policy::of` for this list.
            unsafe { crate::kmip_agility_policy_free(policy) };
        }
    })
}

// ---- what a KMS can do ----

/// Whether a KMS can make the keys of the recipes of `policy`, from the
/// *Response Payload* of its *Query*, in TTLV: `json` receives the report,
/// for the caller to free with `kmip_agility_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_report(
    policy: *const kmip_agility_policy,
    version: u32,
    payload: *const u8,
    len: usize,
    json: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(json, "json")?;
        // SAFETY: the header's contract for each argument.
        let (policy, payload) = unsafe { (policy_at(policy)?, bytes_at(payload, len, "payload")?) };
        let version = version_of(version)?;
        let wrong = |why: String| {
            Failure::from(kmipkit::Error::UnexpectedResponse(format!(
                "payload is not the answer of a Query, in TTLV: {why}"
            )))
        };
        let mut limits = ttlv::Limits::default();
        limits.max_message_size = limits.max_message_size.max(len);
        let item = ttlv::decode_with(payload, &limits).map_err(|why| wrong(why.to_string()))?;
        let (Some(Tag::ResponsePayload), Value::Structure(fields)) =
            (item.tag.known(), &item.value)
        else {
            return Err(wrong("it is not a Response Payload".to_string()));
        };
        let answer =
            QueryResponse::decode(fields, version).map_err(kmipkit::Error::InvalidResponse)?;
        let report = policy.check_answer(&answer, version).to_json();
        // SAFETY: checked not null.
        unsafe { *json = text(report).into_raw() };
        Ok(())
    })
}

/// Lets a central server check the KMS of `connection`, under `name`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_store_check_with(
    store: *const kmip_agility_store,
    name: *const c_char,
    connection: *const kmip_agility_connection,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for each argument.
        let (store, name, connect) = unsafe {
            (
                store_at(store)?,
                str_at(name, "name")?,
                connector(connection)?,
            )
        };
        store.check_with(name, connect);
        Ok(())
    })
}

// ---- changes ----

/// What happened to a policy of a store (`kmip_agility_change`).
#[repr(C)]
pub struct kmip_agility_change {
    /// `sizeof(kmip_agility_change)`.
    pub size: usize,
    /// The name of the policy; empty for a file of the folder that does not say it.
    pub policy: *const c_char,
    /// `KMIP_AGILITY_CHANGE_*`.
    pub kind: u32,
    /// In words: the new fingerprint, or why.
    pub message: *const c_char,
}

fn change_kind(kind: ChangeKind) -> u32 {
    match kind {
        ChangeKind::Applied => 1,
        ChangeKind::Invalid => 2,
        ChangeKind::Unavailable => 3,
        ChangeKind::Available => 4,
        ChangeKind::Deprecated => 5,
        ChangeKind::Withdrawn => 6,
        ChangeKind::Kept => 7,
        _ => 0,
    }
}

/// A change and the text it points to.
struct Owned {
    policy: CString,
    message: CString,
    kind: u32,
}

impl Owned {
    fn of(change: &Change) -> Owned {
        Owned {
            policy: text(change.policy.as_str()),
            message: text(change.message.as_str()),
            kind: change_kind(change.kind),
        }
    }

    fn lent(&self) -> kmip_agility_change {
        kmip_agility_change {
            size: std::mem::size_of::<kmip_agility_change>(),
            policy: self.policy.as_ptr(),
            kind: self.kind,
            message: self.message.as_ptr(),
        }
    }
}

/// What a refresh changed (`kmip_agility_changes`).
pub struct kmip_agility_changes {
    owned: Vec<Owned>,
    lent: Vec<kmip_agility_change>,
}

/// Reads the source again and puts in force what changed and is valid;
/// `changes` receives what happened (nothing for a policy that did not
/// change), for the caller to free with `kmip_agility_changes_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_store_refresh(
    store: *const kmip_agility_store,
    changes: *mut *mut kmip_agility_changes,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(changes, "changes")?;
        // SAFETY: the header's contract for `store`.
        let owned: Vec<Owned> = unsafe { store_at(store) }?
            .refresh()
            .iter()
            .map(Owned::of)
            .collect();
        let lent = owned.iter().map(Owned::lent).collect();
        // SAFETY: checked not null.
        unsafe { *changes = Box::into_raw(Box::new(kmip_agility_changes { owned, lent })) };
        Ok(())
    })
}

/// How many.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_changes_count(changes: *const kmip_agility_changes) -> usize {
    guard_value(0, || {
        // SAFETY: null or a list of this library.
        unsafe { changes.as_ref() }.map_or(0, |changes| changes.owned.len())
    })
}

/// The change `index`, lent: it lives as long as the list. Null past the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_changes_at(
    changes: *const kmip_agility_changes,
    index: usize,
) -> *const kmip_agility_change {
    guard_value(ptr::null(), || {
        // SAFETY: null or a list of this library.
        unsafe { changes.as_ref() }
            .and_then(|changes| changes.lent.get(index))
            .map_or(ptr::null(), |change| change as *const kmip_agility_change)
    })
}

/// Frees the list. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_changes_free(changes: *mut kmip_agility_changes) {
    guard_void(|| {
        if !changes.is_null() {
            // SAFETY: a list this library made, not freed before.
            drop(unsafe { Box::from_raw(changes) });
        }
    })
}

/// The function a store calls with each change.
pub type kmip_agility_change_listener =
    Option<unsafe extern "C" fn(user: *mut c_void, change: *const kmip_agility_change)>;

/// Calls `listener` with `user` and every change from now on, on the
/// thread that read the policy; null stops it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_store_on_change(
    store: *const kmip_agility_store,
    listener: kmip_agility_change_listener,
    user: *mut c_void,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: null or a store of this library.
        let held = unsafe { store.as_ref() }.ok_or_else(|| Failure::argument("store is null"))?;
        held.listener.set(listener, user)?;
        let slot = held.listener.clone();
        held.store.on_change(move |change: &Change| {
            slot.with(|listener, user| {
                let owned = Owned::of(change);
                let lent = owned.lent();
                // SAFETY: the caller's function, with its own pointer.
                unsafe { listener(user, &lent) };
            });
        });
        Ok(())
    })
}
