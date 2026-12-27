//! The store in C: policies read from a folder, a KMIP server or a central
//! server, kept up to date, and put in force in the guards it gives.
//!
//! A KMIP source needs a connection of the store's own. The program's
//! clients belong to the core's library, so the store opens its own, from
//! a `kmip_agility_connection`: plain C data, read here, or given by a function
//! of the program for each connection.

use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{CString, c_char, c_void};
use std::ptr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kmipkit::Client;
use kmipkit::client::ClientBuilder;
use kmipkit::profiles::Profile;
use kmipkit::protocol::operations::{Payload, QueryResponse};
use kmipkit::spec::Tag;
use kmipkit::transport;
use kmipkit::transport::tls::{DEFAULT_TIMEOUT, TlsConfig};
use kmipkit::ttlv::{self, Value};
use kmipkit_agility::{Change, ChangeKind, Policy, Source, Store, StoreError, WhenUnavailable};

use crate::options::{self, kmip_options};
use crate::steps::{kmip_bytes, version_of};
use crate::{
    Failure, Slot, bytes_at, call, guard_at, guard_value, guard_void, kmip_agility_error,
    kmip_agility_guard, kmip_agility_policy, kmip_agility_trusted_key, kmip_status, may_wait,
    mode_of, policy_at, required, sized, str_at, text, trusted,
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
    /// The function that says each connection when it is opened, in place of
    /// every other field. A library older than 1.5.0 does not know it, and
    /// refuses it.
    pub connect: kmip_agility_connect_function,
    /// What `connect` is called with.
    pub connect_user: *mut c_void,
}

/// The function a store calls for each connection it opens.
pub type kmip_agility_connect_function =
    Option<unsafe extern "C" fn(user: *mut c_void, connecting: *mut kmip_agility_connecting)>;

/// The connection a store is about to open, lent to the program's function,
/// which says it (`kmip_agility_connecting`): nothing yet, one, or why not.
pub struct kmip_agility_connecting {
    said: Option<Result<(ClientBuilder, TlsConfig), String>>,
}

/// Opens a connection: what a source and a check take.
type Connect = Box<dyn Fn() -> Result<Client, kmipkit::Error> + Send + Sync>;

/// The program's function of a connection, if it has one: whoever frees what
/// uses it empties it first, which waits for a call in progress.
type Asked = Slot<kmip_agility_connect_function>;

thread_local! {
    /// Whether this thread is in a function of a connection.
    static ASKING: Cell<bool> = const { Cell::new(false) };
}

/// The connection the program says now.
fn ask(asked: &Asked) -> Result<Client, kmipkit::Error> {
    let mut connecting = kmip_agility_connecting { said: None };
    asked.with(|connect, user| {
        let outer = ASKING.replace(true);
        // SAFETY: the caller's function, with its own pointer.
        unsafe { connect(user, &mut connecting) };
        ASKING.set(outer);
    });
    let why = match connecting.said {
        Some(Ok((builder, tls))) => return builder.tls(tls).connect(),
        Some(Err(why)) => why,
        None => "the program's function gave no connection".to_string(),
    };
    Err(transport::Error::Configuration(why).into())
}

/// The connection the function was asked for.
unsafe fn connecting_at<'a>(
    connecting: *mut kmip_agility_connecting,
) -> Result<&'a mut kmip_agility_connecting, Failure> {
    // SAFETY: null or what this library lent the function.
    unsafe { connecting.as_mut() }.ok_or_else(|| Failure::argument("connecting is null"))
}

/// Connects as `connection` says, copied now.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_connecting_use(
    connecting: *mut kmip_agility_connecting,
    connection: *const kmip_agility_connection,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for each argument.
        let (connecting, described) =
            unsafe { (connecting_at(connecting)?, described(connection)) };
        // What is wrong is also why the store does not connect.
        let failure = match described {
            Ok(Described::Whole(whole)) => {
                connecting.said = Some(Ok(*whole));
                return Ok(());
            }
            Ok(Described::Asked(_)) => {
                Failure::argument("connection.connect is not for the connection a function gives")
            }
            Err(failure) => failure,
        };
        connecting.said = Some(Err(failure.message.clone()));
        Err(failure)
    })
}

/// Does not connect, for `reason`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_connecting_fail(
    connecting: *mut kmip_agility_connecting,
    reason: *const c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for each argument.
        let connecting = unsafe { connecting_at(connecting) }?;
        // A reason that cannot be read fails it all the same.
        connecting.said = Some(Err(
            "the program's function failed, with a reason that could not be read".to_string(),
        ));
        // SAFETY: the same.
        let reason = unsafe { str_at(reason, "reason") }?;
        connecting.said = Some(Err(reason.to_string()));
        Ok(())
    })
}

/// What a store reads from (`kmip_agility_source`).
pub struct kmip_agility_source {
    source: Source,
    asked: Option<Asked>,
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

/// A connection as the program describes it.
enum Described {
    /// All of it, checked. Its TLS apart: a builder given it again reads its
    /// files again.
    Whole(Box<(ClientBuilder, TlsConfig)>),
    /// A function says it each time.
    Asked(Asked),
}

/// What `connection` says, checked now and copied.
unsafe fn described(connection: *const kmip_agility_connection) -> Result<Described, Failure> {
    // SAFETY: null or the caller's structure.
    let connection = unsafe { sized(connection, "connection") }?
        .ok_or_else(|| Failure::argument("connection is null"))?;
    let no_fields = connection.host.is_null()
        && connection.port == 0
        && connection.ca_file.is_null()
        && connection.certificate_file.is_null()
        && connection.key_file.is_null()
        && connection.version == 0
        && connection.profile_product.is_null()
        && connection.profile_version.is_null()
        && connection.timeout_ms == 0;
    if connection.connect.is_some() {
        if !no_fields || !connection.options.is_null() || !connection.credentials.data.is_null() {
            return Err(Failure::argument(
                "connection.connect says the whole connection: the other fields are not given \
                 with it",
            ));
        }
        let asked = Asked::default();
        asked.fill(connection.connect, connection.connect_user);
        return Ok(Described::Asked(asked));
    }
    if !connection.connect_user.is_null() {
        return Err(Failure::argument(
            "connection.connect_user goes with connection.connect",
        ));
    }
    let whole = if connection.options.is_null() {
        if !connection.credentials.data.is_null() {
            return Err(Failure::argument(
                "connection.credentials go with connection.options",
            ));
        }
        // SAFETY: the header's contract for each text.
        unsafe { files(&connection) }?
    } else {
        if !no_fields {
            return Err(Failure::argument(
                "connection.options is the whole connection: the other fields are not given with it",
            ));
        }
        // SAFETY: the header's contract, that of `kmip_connect`.
        unsafe { options::builder(connection.options, connection.credentials) }?
    };
    Ok(Described::Whole(Box::new(whole)))
}

/// A function that connects as `connection` says, checked now, and the
/// program's function, if it is one that says it. The files of the certificate
/// are read at each connection: one renewed on disk is used.
unsafe fn connector(
    connection: *const kmip_agility_connection,
) -> Result<(Connect, Option<Asked>), Failure> {
    // SAFETY: the caller's promise.
    Ok(match unsafe { described(connection) }? {
        Described::Whole(whole) => {
            let (builder, tls) = *whole;
            let connect = move || builder.clone().tls(tls.clone()).connect();
            (Box::new(connect), None)
        }
        Described::Asked(asked) => {
            let kept = asked.clone();
            (Box::new(move || ask(&asked)), Some(kept))
        }
    })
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

fn give_source(source: Source, asked: Option<Asked>, out: *mut *mut kmip_agility_source) {
    // SAFETY: checked not null by the caller of this function.
    unsafe { *out = Box::into_raw(Box::new(kmip_agility_source { source, asked })) };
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
        give_source(Source::folder(path), None, out);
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
        let (connect, asked) = unsafe { connector(connection) }?;
        give_source(Source::kmip(connect, names), asked, out);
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
        let (connect, asked) = unsafe { connector(connection) }?;
        give_source(Source::central(connect), asked, out);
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

/// Policies kept up to date (`kmip_agility_store`). Each call has it while it
/// lasts: the store may be freed by its own listener inside one.
pub struct kmip_agility_store(Arc<Held>);

struct Held {
    /// There until this is dropped.
    store: Option<Store>,
    listener: Slot<kmip_agility_change_listener>,
    /// The program's function of the source's connections.
    asked: Option<Asked>,
    /// Those of the connections to check, by name.
    checks: Mutex<HashMap<String, Asked>>,
}

impl Held {
    fn store(&self) -> &Store {
        self.store.as_ref().expect("a store not dropped")
    }

    /// Refuses, on a thread that is in a function of a connection of this
    /// store, what would wait for that connection.
    fn not_connecting(&self) -> Result<(), Failure> {
        if self.asked.as_ref().is_some_and(Slot::is_calling) {
            return Err(Failure::argument(
                "the function that says the connection of a store cannot read the store",
            ));
        }
        Ok(())
    }

    /// Calls the program no more. The connection to a central server may still
    /// tell a change after the store is freed: no listener is left to call by
    /// then, and one in progress on another thread has returned, unless this is
    /// a call of the listener itself. So with the functions that say its
    /// connections.
    fn forget(&self) {
        let waits = !self.listener.is_calling();
        self.listener.empty(waits);
        let checks = self.checks.lock().unwrap_or_else(PoisonError::into_inner);
        for asked in self.asked.iter().chain(checks.values()) {
            asked.empty(waits);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            store.close();
        }
    }
}

unsafe fn held_at(store: *const kmip_agility_store) -> Result<Arc<Held>, Failure> {
    // SAFETY: null or a store of this library.
    let store = unsafe { store.as_ref() }.ok_or_else(|| Failure::argument("store is null"))?;
    Ok(Arc::clone(&store.0))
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
            *unsafe { Box::from_raw(source) }
        });
        required(out, "out")?;
        let kmip_agility_source { source, asked } =
            source.ok_or_else(|| Failure::argument("source is null"))?;
        let mut builder = Store::builder(source);
        // SAFETY: null or the caller's structure.
        if let Some(options) = unsafe { sized(options, "options") }? {
            builder = builder
                .every(Duration::from_millis(options.every_ms))
                .reconnect_between(
                    Duration::from_millis(options.reconnect_shortest_ms),
                    Duration::from_millis(options.reconnect_longest_ms),
                );
            if !options.floor.is_null() {
                // SAFETY: a policy of this library.
                let floor = unsafe { policy_at(options.floor) }?;
                builder = builder.floor(Policy::clone(floor));
            }
            // SAFETY: the header's contract for `signed_by`.
            for key in unsafe { trusted(options.signed_by, options.signed_by_count) }? {
                builder = builder.signed_by(key);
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
            *out = Box::into_raw(Box::new(kmip_agility_store(Arc::new(Held {
                store: Some(store),
                listener: Slot::default(),
                asked,
                checks: Mutex::default(),
            }))))
        };
        Ok(())
    })
}

/// Frees a store: its thread stops; its guards keep the policies they
/// have. Null is accepted. Its own listener may do it: what this waits for
/// otherwise ends by itself.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_store_free(store: *mut kmip_agility_store) {
    guard_void(|| {
        if !store.is_null() {
            // SAFETY: a store this library made, not freed before.
            unsafe { Box::from_raw(store) }.0.forget();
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
        let held = unsafe { held_at(store) }?;
        held.not_connecting()?;
        let guard = held
            .store()
            .guard(mode_of(mode)?)
            .map_err(|error| match error {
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
        let policies = unsafe { held_at(store) }?.store().policies().into_iter();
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
        let (held, name, (connect, asked)) = unsafe {
            (
                held_at(store)?,
                str_at(name, "name")?,
                connector(connection)?,
            )
        };
        let mut checks = held.checks.lock().unwrap_or_else(PoisonError::into_inner);
        // Inside a function too when it is being replaced, and so is not in
        // `checks` any more.
        if checks.contains_key(name) || ASKING.get() {
            may_wait()?;
        }
        held.store().check_with(name, connect);
        let old = match asked {
            Some(asked) => checks.insert(name.to_string(), asked),
            None => checks.remove(name),
        };
        drop(checks);
        // Once this returns, the one it replaces is called no more.
        if let Some(old) = old {
            old.clear();
        }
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
        let held = unsafe { held_at(store) }?;
        held.not_connecting()?;
        let owned: Vec<Owned> = held.store().refresh().iter().map(Owned::of).collect();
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
        let held = unsafe { held_at(store) }?;
        held.listener.set(listener, user)?;
        let slot = held.listener.clone();
        held.store().on_change(move |change: &Change| {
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
