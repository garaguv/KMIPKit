//! The C ABI of `kmipkit-agility`: policies, the guard and its hook, keys
//! made by recipe, behind the header `include/kmipkit_agility.h`.
//!
//! A library of its own, next to the core's (`kmipkit_c`): what passes
//! between them is a request message in TTLV and a verdict, never a type of
//! either (decision 0036). A C program links both; the hook that joins them
//! (`kmip_agility_hook`), `kmip_agility_create_key` and `kmip_agility_run`
//! are `static inline` in the header, written with the core's functions.
//!
//! # Safety
//!
//! Every `extern "C"` function trusts the caller to keep the rules of the
//! header: a pointer is null (where the header allows it) or points to what
//! the header says, alive for the whole call; text ends with a zero byte;
//! an object is not used after it is freed.

#![allow(non_camel_case_types)]
// The safety contract of each function is the header's, stated once above.
#![allow(clippy::missing_safety_doc)]

pub mod central;
#[path = "../../kmipkit-ffi/src/loaded.rs"]
mod loaded;
// Its structures are those of the core, documented in kmipkit.h.
#[allow(missing_docs)]
pub mod options;
/// The caller's stack made ready on Windows: the core's module
/// (`crates/kmipkit-ffi/src/stack.rs`), for the same JVMs.
#[doc(hidden)]
#[path = "../../kmipkit-ffi/src/stack.rs"]
pub mod stack;
pub mod steps;
pub mod store;

/// Where the lines of the logs go: the core's module
/// (`crates/kmipkit-ffi/src/logs/sink.rs`), with a logger of this library.
#[path = "../../kmipkit-ffi/src/logs/sink.rs"]
mod logs;

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::spec::{Enumeration, Tag};
use kmipkit::ttlv::Ttlv;
use kmipkit_agility::{
    Finding, FindingKind, Guard, KeyRequest, Makes, Mode, Policy, PolicyError, PolicyTag,
    SigningKey, TrustedKey,
};
use zeroize::Zeroize;

/// A status: `0` for success, else what went wrong (the header's
/// `KMIP_STATUS_*` and `KMIP_AGILITY_STATUS_*`).
pub type kmip_status = u32;

const OK: kmip_status = 0;
const INVALID_ARGUMENT: kmip_status = 100;
const INTERNAL: kmip_status = 101;
const INVALID_REQUEST: kmip_status = 5;
const INVALID_POLICY: kmip_status = 120;
const IO: kmip_status = 121;
const SIGNATURE: kmip_status = 122;

// ---- the version of the binary interface ----

/// The target of the first line of the logs (`logs`).
const NAME: &str = kmipkit_agility::LOG_TARGET;

/// A hint as `logs` writes it: those of this library name nothing of Rust that C
/// has under another name.
fn in_c(hint: &str) -> String {
    hint.to_string()
}

/// The header's, which says when it changes (`cargo xtask ffi` writes the
/// interface in `abi.txt`; `tests/c/agility.c` holds the two numbers equal).
pub const KMIP_AGILITY_ABI_VERSION: u32 = 2;

/// What [`KMIP_AGILITY_ABI_VERSION`] was when the library was built.
#[unsafe(no_mangle)]
pub extern "C" fn kmip_agility_abi_version() -> u32 {
    KMIP_AGILITY_ABI_VERSION
}

// ---- errors ----

/// What went wrong in a call (`kmip_agility_error`).
pub struct kmip_agility_error {
    status: kmip_status,
    message: CString,
    line: usize,
    column: usize,
    key: CString,
    found: Option<Box<steps::Found>>,
}

/// `value` for C. A zero byte, which C cannot hold, is U+FFFD. Not for an
/// identifier, which would then name another object (`steps::identifier`).
fn text(value: impl Into<Vec<u8>>) -> CString {
    let value: Vec<u8> = value.into();
    let parts: Vec<&[u8]> = value.split(|byte| *byte == 0).collect();
    CString::new(parts.join(char::REPLACEMENT_CHARACTER.to_string().as_bytes())).unwrap_or_default()
}

/// A failure, as the caller receives it.
struct Failure {
    status: kmip_status,
    message: String,
    line: usize,
    column: usize,
    key: String,
    /// The data of a failure with more than its text.
    found: Option<Box<steps::Found>>,
}

impl Failure {
    fn new(status: kmip_status, message: impl Into<String>) -> Failure {
        Failure {
            status,
            message: message.into(),
            line: 0,
            column: 0,
            key: String::new(),
            found: None,
        }
    }

    fn argument(message: impl Into<String>) -> Failure {
        Failure::new(INVALID_ARGUMENT, message)
    }
}

impl From<PolicyError> for Failure {
    fn from(error: PolicyError) -> Failure {
        match error {
            PolicyError::Invalid(problem) => Failure {
                status: INVALID_POLICY,
                message: PolicyError::Invalid(problem.clone()).to_string(),
                line: problem.line,
                column: problem.column,
                key: problem.key,
                found: None,
            },
            other => Failure::new(IO, other.to_string()),
        }
    }
}

impl From<kmipkit::Error> for Failure {
    fn from(error: kmipkit::Error) -> Failure {
        Failure::new(error.kind().code(), error.to_string())
    }
}

/// What every function of the ABI does: its body, with the caller's stack
/// ready and the logs the environment asks for, and no panic out of it (as
/// the core's `status::run`). The body has a frame of its own, so that
/// nothing large is on the stack before `stack::ready`.
fn run<T>(body: impl FnOnce() -> T) -> std::thread::Result<T> {
    run_quietly(|| {
        logs::init();
        body()
    })
}

/// The same without the logs, which start by reading the environment.
fn run_quietly<T>(body: impl FnOnce() -> T) -> std::thread::Result<T> {
    #[inline(never)]
    fn within<T>(body: impl FnOnce() -> T) -> std::thread::Result<T> {
        catch_unwind(AssertUnwindSafe(body))
    }
    stack::ready();
    loaded::stay();
    within(body)
}

/// The same for a function that returns a value and does not read the
/// environment: what a binding asks before its program can say what it wants of
/// the logs, and what says it.
fn guard_quiet<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    run_quietly(body).unwrap_or(fallback)
}

/// The same for a function that returns a value and no status: `fallback`
/// if it panicked.
fn guard_value<T>(fallback: T, body: impl FnOnce() -> T) -> T {
    run(body).unwrap_or(fallback)
}

/// The same for a function that returns nothing (a `_free`).
fn guard_void(body: impl FnOnce()) {
    let _ = run(body);
}

/// Runs `body`, turning a failure or a panic into a status and an error.
fn call(
    error: *mut *mut kmip_agility_error,
    body: impl FnOnce() -> Result<(), Failure>,
) -> kmip_status {
    let failure = match run(body) {
        Ok(Ok(())) => return OK,
        Ok(Err(failure)) => failure,
        Err(_) => Failure::new(
            INTERNAL,
            "kmipkit-agility: a defect of the library (it panicked)",
        ),
    };
    let status = failure.status;
    if !error.is_null() {
        let boxed = Box::new(kmip_agility_error {
            status,
            message: text(failure.message),
            line: failure.line,
            column: failure.column,
            key: text(failure.key),
            found: failure.found,
        });
        // SAFETY: the header says `error` is null or points to a pointer.
        unsafe { *error = Box::into_raw(boxed) };
    }
    status
}

/// The text at `pointer`, which must not be null.
unsafe fn str_at<'a>(pointer: *const c_char, what: &str) -> Result<&'a str, Failure> {
    if pointer.is_null() {
        return Err(Failure::argument(format!("{what} is null")));
    }
    // SAFETY: not null, and the header says it ends with a zero byte.
    unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map_err(|_| Failure::argument(format!("{what} is not UTF-8")))
}

/// The bytes at `data`, `len` of them; null only with `len` 0.
unsafe fn bytes_at<'a>(data: *const u8, len: usize, what: &str) -> Result<&'a [u8], Failure> {
    // SAFETY: the header says `data` has `len` bytes.
    unsafe { array_at(data, len, what) }
}

/// The `count` elements at `items`; null only with `count` 0. Rust takes no
/// slice of more bytes than `isize` says, which no memory has.
unsafe fn array_at<'a, T>(items: *const T, count: usize, what: &str) -> Result<&'a [T], Failure> {
    if count == 0 {
        return Ok(&[]);
    }
    if items.is_null() {
        return Err(Failure::argument(format!("{what} is null")));
    }
    if count > isize::MAX as usize / size_of::<T>() {
        return Err(Failure::argument(format!(
            "{what} has {count} elements, more than any memory has"
        )));
    }
    // SAFETY: the header says `items` has `count` elements.
    Ok(unsafe { std::slice::from_raw_parts(items, count) })
}

fn required<T>(pointer: *mut T, what: &str) -> Result<(), Failure> {
    if pointer.is_null() {
        Err(Failure::argument(format!("{what} is null")))
    } else {
        Ok(())
    }
}

/// Turns the logs of this library on or off, and says where they go, as the
/// core's `kmip_log_set` does with its own.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_log_set(
    level: u32,
    function: Option<logs::Call>,
    context: *mut c_void,
) -> kmip_status {
    guard_quiet(INTERNAL, || {
        if logs::level_filter(level).is_none() {
            return INVALID_ARGUMENT;
        }
        logs::init_by_program();
        logs::set(level, function, context);
        OK
    })
}

/// The level the logs of this library are at now.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_log_level() -> u32 {
    guard_value(0, logs::level)
}

/// The status of a failed call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_status(
    error: *const kmip_agility_error,
) -> kmip_status {
    guard_value(INTERNAL, || {
        // SAFETY: null or an error of this library.
        unsafe { error.as_ref() }.map_or(OK, |error| error.status)
    })
}

/// What happened, in English.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_message(
    error: *const kmip_agility_error,
) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: null or an error of this library.
        unsafe { error.as_ref() }.map_or(ptr::null(), |error| error.message.as_ptr())
    })
}

/// The line of the policy the problem is on, from 1; 0 if none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_line(error: *const kmip_agility_error) -> usize {
    guard_value(0, || {
        // SAFETY: null or an error of this library.
        unsafe { error.as_ref() }.map_or(0, |error| error.line)
    })
}

/// The column of the problem, from 1; 0 if none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_column(error: *const kmip_agility_error) -> usize {
    guard_value(0, || {
        // SAFETY: null or an error of this library.
        unsafe { error.as_ref() }.map_or(0, |error| error.column)
    })
}

/// The key of the policy the problem is in (`rules[2].allow`), or "".
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_key(error: *const kmip_agility_error) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: null or an error of this library.
        unsafe { error.as_ref() }.map_or(ptr::null(), |error| error.key.as_ptr())
    })
}

/// Frees an error. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_free(error: *mut kmip_agility_error) {
    guard_void(|| {
        if !error.is_null() {
            // SAFETY: an error this library made, not freed before.
            drop(unsafe { Box::from_raw(error) });
        }
    })
}

/// Frees text this library returned as `char *`. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_string_free(text: *mut c_char) {
    guard_void(|| {
        if !text.is_null() {
            // SAFETY: text this library made with `CString::into_raw`.
            drop(unsafe { CString::from_raw(text) });
        }
    })
}

/// An inventory written as CSV.
pub const KMIP_AGILITY_EXPORT_CSV: u32 = 1;
/// An inventory written as a CycloneDX 1.6 CBOM.
pub const KMIP_AGILITY_EXPORT_CBOM: u32 = 2;

/// The inventory in `inventory`, the JSON of `kmip_agility_inventory`,
/// written as `format` (`KMIP_AGILITY_EXPORT_*`) in `out`, for the caller to
/// free with `kmip_agility_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_inventory_export(
    inventory: *const c_char,
    format: u32,
    out: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `inventory`.
        let json = unsafe { str_at(inventory, "inventory") }?;
        let cbom = match format {
            KMIP_AGILITY_EXPORT_CSV => false,
            KMIP_AGILITY_EXPORT_CBOM => true,
            _ => return Err(Failure::argument(format!("unknown format {format}"))),
        };
        let written = kmipkit_agility::Inventory::export_json(json, cbom)
            .ok_or_else(|| Failure::argument("inventory is not the JSON of an inventory"))?;
        // SAFETY: checked not null.
        unsafe { *out = text(written).into_raw() };
        Ok(())
    })
}

/// The CBOM of the inventory in `inventory` with the certificates in
/// `certificates`, the JSON of `kmip_agility_certificates`, in `out`, for the
/// caller to free with `kmip_agility_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_inventory_cbom(
    inventory: *const c_char,
    certificates: *const c_char,
    out: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `inventory` and `certificates`.
        let (keys, certificates) = unsafe {
            (
                str_at(inventory, "inventory")?,
                str_at(certificates, "certificates")?,
            )
        };
        let written =
            kmipkit_agility::Inventory::cbom_json(keys, certificates).map_err(Failure::argument)?;
        // SAFETY: checked not null.
        unsafe { *out = text(written).into_raw() };
        Ok(())
    })
}

// ---- policies ----

/// A policy, read and checked (`kmip_agility_policy`).
pub struct kmip_agility_policy {
    policy: Arc<Policy>,
    name: CString,
    version: CString,
    recipes: Vec<CString>,
}

impl kmip_agility_policy {
    fn of(policy: Arc<Policy>) -> *mut kmip_agility_policy {
        Box::into_raw(Box::new(kmip_agility_policy {
            name: text(policy.name()),
            version: text(policy.version()),
            recipes: policy
                .recipes()
                .iter()
                .map(|recipe| text(recipe.name()))
                .collect(),
            policy,
        }))
    }
}

fn give_policy(
    policy: Result<Policy, PolicyError>,
    out: *mut *mut kmip_agility_policy,
) -> Result<(), Failure> {
    let policy = policy?;
    // SAFETY: checked not null by the caller of this function.
    unsafe { *out = kmip_agility_policy::of(Arc::new(policy)) };
    Ok(())
}

/// Reads and checks the policy in `text`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_from_yaml(
    text: *const c_char,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `text`.
        let yaml = unsafe { str_at(text, "text") }?;
        give_policy(Policy::from_yaml(yaml), out)
    })
}

/// Reads and checks the policy in the file at `path`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_from_file(
    path: *const c_char,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `path`.
        let path = unsafe { str_at(path, "path") }?;
        give_policy(Policy::from_file(path), out)
    })
}

/// Reads and checks the policy in `text`, signed by one of `keys`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_from_signed_yaml(
    text: *const c_char,
    keys: *const *const kmip_agility_trusted_key,
    count: usize,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `text` and `keys`.
        let yaml = unsafe { str_at(text, "text") }?;
        let keys = unsafe { trusted(keys, count) }?;
        give_policy(Policy::from_signed_yaml(yaml, &keys), out)
    })
}

/// `policy` under `floor`, for the caller to free: the floor's rules first,
/// then the policy's own.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_under(
    policy: *const kmip_agility_policy,
    floor: *const kmip_agility_policy,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: null or policies of this library.
        let policy = unsafe { policy_at(policy) }?;
        let floor = unsafe { floor.as_ref() }.ok_or_else(|| Failure::argument("floor is null"))?;
        give_policy(policy.under(&floor.policy).map_err(PolicyError::from), out)
    })
}

/// The keys of an array of `count` trusted keys.
unsafe fn trusted(
    keys: *const *const kmip_agility_trusted_key,
    count: usize,
) -> Result<Vec<TrustedKey>, Failure> {
    // SAFETY: the header says `keys` has `count` pointers.
    unsafe { array_at(keys, count, "keys") }?
        .iter()
        .map(|key| {
            // SAFETY: null or a key of this library.
            unsafe { key.as_ref() }
                .map(|key| key.key.clone())
                .ok_or_else(|| Failure::argument("a key of keys is null"))
        })
        .collect()
}

/// The keys that must have signed a policy, where none means that no signature
/// is asked for: a null `keys` says so, and an array with nothing in it is a
/// mistake that would turn the check off.
unsafe fn signers(
    keys: *const *const kmip_agility_trusted_key,
    count: usize,
) -> Result<Vec<TrustedKey>, Failure> {
    if count == 0 && !keys.is_null() {
        return Err(Failure::argument(
            "the array of trusted keys has none: null is what asks for no signature",
        ));
    }
    // SAFETY: the caller's contract, passed on.
    unsafe { trusted(keys, count) }
}

/// Its `name`. Null if `policy` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_name(
    policy: *const kmip_agility_policy,
) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: null or a policy of this library.
        unsafe { policy.as_ref() }.map_or(ptr::null(), |policy| policy.name.as_ptr())
    })
}

/// Its version: the first 16 hexadecimal digits of the SHA-256 of its text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_version(
    policy: *const kmip_agility_policy,
) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: null or a policy of this library.
        unsafe { policy.as_ref() }.map_or(ptr::null(), |policy| policy.version.as_ptr())
    })
}

/// Its `serial`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_serial(policy: *const kmip_agility_policy) -> u64 {
    guard_value(0, || {
        // SAFETY: null or a policy of this library.
        unsafe { policy.as_ref() }.map_or(0, |policy| policy.policy.serial())
    })
}

/// Whether it says `deprecated: true`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_deprecated(
    policy: *const kmip_agility_policy,
) -> bool {
    guard_value(false, || {
        // SAFETY: null or a policy of this library.
        unsafe { policy.as_ref() }.is_some_and(|policy| policy.policy.deprecated())
    })
}

/// How many recipes it has.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_recipe_count(
    policy: *const kmip_agility_policy,
) -> usize {
    guard_value(0, || {
        // SAFETY: null or a policy of this library.
        unsafe { policy.as_ref() }.map_or(0, |policy| policy.recipes.len())
    })
}

/// The name of its recipe `index`; null past the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_recipe_name(
    policy: *const kmip_agility_policy,
    index: usize,
) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: null or a policy of this library.
        unsafe { policy.as_ref() }
            .and_then(|policy| policy.recipes.get(index))
            .map_or(ptr::null(), |name| name.as_ptr())
    })
}

/// A copy of `policy`, for the caller to free; null for null. A policy is
/// not changed once read: the copy shares it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_clone(
    policy: *const kmip_agility_policy,
) -> *mut kmip_agility_policy {
    guard_value(ptr::null_mut(), || {
        // SAFETY: null or a policy of this library.
        match unsafe { policy.as_ref() } {
            Some(policy) => kmip_agility_policy::of(Arc::clone(&policy.policy)),
            None => ptr::null_mut(),
        }
    })
}

/// Frees a policy. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_free(policy: *mut kmip_agility_policy) {
    guard_void(|| {
        if !policy.is_null() {
            // SAFETY: a policy this library made, not freed before.
            drop(unsafe { Box::from_raw(policy) });
        }
    })
}

// ---- keys ----

/// A private key that signs policies (`kmip_agility_signing_key`).
pub struct kmip_agility_signing_key {
    key: SigningKey,
}

/// A public key a signed policy is checked with (`kmip_agility_trusted_key`).
pub struct kmip_agility_trusted_key {
    key: TrustedKey,
}

/// A private key, in PEM.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_signing_key_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut kmip_agility_signing_key,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `pem`.
        let pem = unsafe { bytes_at(pem, len, "pem") }?;
        let key =
            SigningKey::from_pem(pem).map_err(|why| Failure::new(SIGNATURE, why.to_string()))?;
        // SAFETY: checked not null.
        unsafe { *out = Box::into_raw(Box::new(kmip_agility_signing_key { key })) };
        Ok(())
    })
}

/// `text` with its signature as the last line, for the caller to free
/// with `kmip_agility_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_signing_key_sign(
    key: *const kmip_agility_signing_key,
    text_in: *const c_char,
    signed: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(signed, "signed")?;
        // SAFETY: null or a key of this library.
        let key = unsafe { key.as_ref() }.ok_or_else(|| Failure::argument("key is null"))?;
        // SAFETY: the header's contract for `text`.
        let yaml = unsafe { str_at(text_in, "text") }?;
        let result = key
            .key
            .sign(yaml)
            .map_err(|why| Failure::new(SIGNATURE, why.to_string()))?;
        // SAFETY: checked not null.
        unsafe { *signed = text(result).into_raw() };
        Ok(())
    })
}

/// The same, with the digest named `digest`; null for a key that signs the
/// text itself.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_signing_key_sign_with(
    key: *const kmip_agility_signing_key,
    text_in: *const c_char,
    digest: *const c_char,
    signed: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(signed, "signed")?;
        // SAFETY: null or a key of this library.
        let key = unsafe { key.as_ref() }.ok_or_else(|| Failure::argument("key is null"))?;
        // SAFETY: the header's contract for `text` and `digest`.
        let yaml = unsafe { str_at(text_in, "text") }?;
        let digest = if digest.is_null() {
            None
        } else {
            Some(unsafe { str_at(digest, "digest") }?)
        };
        let result = key
            .key
            .sign_with(yaml, digest)
            .map_err(|why| Failure::new(SIGNATURE, why.to_string()))?;
        // SAFETY: checked not null.
        unsafe { *signed = text(result).into_raw() };
        Ok(())
    })
}

/// Frees a signing key. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_signing_key_free(key: *mut kmip_agility_signing_key) {
    guard_void(|| {
        if !key.is_null() {
            // SAFETY: a key this library made, not freed before.
            drop(unsafe { Box::from_raw(key) });
        }
    })
}

/// A public key, in PEM.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_trusted_key_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut kmip_agility_trusted_key,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `pem`.
        let pem = unsafe { bytes_at(pem, len, "pem") }?;
        let key =
            TrustedKey::from_pem(pem).map_err(|why| Failure::new(SIGNATURE, why.to_string()))?;
        // SAFETY: checked not null.
        unsafe { *out = Box::into_raw(Box::new(kmip_agility_trusted_key { key })) };
        Ok(())
    })
}

/// Frees a trusted key. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_trusted_key_free(key: *mut kmip_agility_trusted_key) {
    guard_void(|| {
        if !key.is_null() {
            // SAFETY: a key this library made, not freed before.
            drop(unsafe { Box::from_raw(key) });
        }
    })
}

// ---- the guard ----

/// A guard: policies applied to every request of a client
/// (`kmip_agility_guard`).
pub struct kmip_agility_guard {
    guard: Guard,
    listener: Slot<kmip_agility_finding_listener>,
}

impl kmip_agility_guard {
    pub(crate) fn of(guard: Guard) -> *mut kmip_agility_guard {
        Box::into_raw(Box::new(kmip_agility_guard {
            guard,
            listener: Slot::default(),
        }))
    }
}

impl Drop for kmip_agility_guard {
    fn drop(&mut self) {
        // Waits for a call in progress on another thread: the caller may free
        // its `user` once this returns. From inside its own listener (which
        // the header forbids) nothing can be waited for.
        self.listener.clear();
    }
}

/// A listener of the caller's and its pointer. The library calls it under a
/// read lock, and changing it takes the write lock: once a change returns,
/// no call of the old one is left on any thread. A listener that sends a
/// request of its own through its guard, or refreshes its store, is called
/// again on the same thread without the lock taken twice (which could wait
/// forever behind a change waiting). No listener may change a slot: its own
/// would wait for itself, and two that change each other's for each other.
pub(crate) struct Slot<F>(Arc<Listened<F>>);

/// The listener, and whether it is emptied for ever, maybe with a call in progress.
type Listened<F> = (RwLock<Option<(F, User)>>, AtomicBool);

impl<F> Default for Slot<F> {
    fn default() -> Self {
        Slot(Arc::new((RwLock::new(None), AtomicBool::new(false))))
    }
}

impl<F> Clone for Slot<F> {
    fn clone(&self) -> Self {
        Slot(Arc::clone(&self.0))
    }
}

thread_local! {
    /// The slots whose listener this thread is calling: the address of each
    /// lock, and of what it holds, which the read lock taken keeps as it is.
    static CALLING: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
}

/// A call of a listener in progress on this thread, until it is dropped.
struct Calling;

impl Calling {
    fn enter(slot: usize, held: usize) -> Calling {
        CALLING.with_borrow_mut(|calling| calling.push((slot, held)));
        Calling
    }
}

impl Drop for Calling {
    fn drop(&mut self) {
        CALLING.with_borrow_mut(Vec::pop);
    }
}

/// Refused on a thread that is in a function of the program: what changes one
/// waits for its calls to end, which could be this one.
pub(crate) fn may_wait() -> Result<(), Failure> {
    if CALLING.with_borrow(|calling| !calling.is_empty()) {
        return Err(Failure::argument(
            "a listener cannot change a listener, its own or another",
        ));
    }
    Ok(())
}

impl<F: Copy> Slot<Option<F>> {
    fn id(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }

    /// What the slot holds, if this thread is calling its listener.
    fn calling(&self) -> Option<usize> {
        CALLING.with_borrow(|calling| {
            calling
                .iter()
                .find(|(slot, _)| *slot == self.id())
                .map(|(_, held)| *held)
        })
    }

    /// Puts `listener` (null: none) with `user`, once no call is in progress.
    /// Refused on a thread that is in any listener.
    pub(crate) fn set(&self, listener: Option<F>, user: *mut c_void) -> Result<(), Failure> {
        may_wait()?;
        self.fill(listener, user);
        Ok(())
    }

    /// The same of a slot nobody else has yet: nothing can be waited for.
    pub(crate) fn fill(&self, listener: Option<F>, user: *mut c_void) {
        *self.0.0.write().unwrap_or_else(PoisonError::into_inner) =
            listener.map(|listener| (Some(listener), User(user)));
    }

    /// Whether this thread is in a call of what the slot holds.
    pub(crate) fn is_calling(&self) -> bool {
        self.calling().is_some()
    }

    /// Takes the listener away once no call is in progress, for a free: it
    /// cannot fail, so from inside another listener it waits all the same.
    pub(crate) fn clear(&self) {
        self.empty(true);
    }

    /// The same, waiting for no call in progress unless it `waits`: none begins
    /// after this.
    pub(crate) fn empty(&self, waits: bool) {
        self.0.1.store(true, Ordering::SeqCst);
        if waits && self.calling().is_none() {
            *self.0.0.write().unwrap_or_else(PoisonError::into_inner) = None;
        }
    }

    /// Calls `call` with the listener and its pointer, if there is one.
    pub(crate) fn with(&self, call: impl FnOnce(F, *mut c_void)) {
        let outer = self.calling();
        let lock = outer
            .is_none()
            .then(|| self.0.0.read().unwrap_or_else(PoisonError::into_inner));
        // Looked at with the lock taken: who empties it waits for the lock.
        if self.0.1.load(Ordering::SeqCst) {
            return;
        }
        let held: &Option<(Option<F>, User)> = match (&lock, outer) {
            (Some(lock), _) => lock,
            // SAFETY: what the slot holds, read-locked by the call of its
            // listener this thread is in, so unchanged until it returns.
            (None, Some(held)) => unsafe { &*(held as *const Option<(Option<F>, User)>) },
            (None, None) => return,
        };
        if let Some((Some(listener), user)) = held {
            let _calling = Calling::enter(self.id(), ptr::from_ref(held) as usize);
            call(*listener, user.0);
        }
    }
}

fn mode_of(number: u32) -> Result<Mode, Failure> {
    match number {
        0 => Ok(Mode::Off),
        1 => Ok(Mode::Warn),
        2 => Ok(Mode::Enforce),
        _ => Err(Failure::argument(format!(
            "{number} is not a KMIP_AGILITY_MODE_*"
        ))),
    }
}

fn number_of_mode(mode: Mode) -> u32 {
    match mode {
        Mode::Warn => 1,
        Mode::Enforce => 2,
        _ => 0,
    }
}

fn tag_of(number: u32) -> Result<PolicyTag, Failure> {
    match number {
        0 => Ok(PolicyTag::ApplicationSpecificInformation),
        1 => Ok(PolicyTag::VendorAttribute),
        2 => Ok(PolicyTag::Description),
        3 => Ok(PolicyTag::Off),
        _ => Err(Failure::argument(format!(
            "{number} is not a KMIP_AGILITY_TAG_*"
        ))),
    }
}

fn number_of_tag(tag: PolicyTag) -> u32 {
    match tag {
        PolicyTag::VendorAttribute => 1,
        PolicyTag::Description => 2,
        PolicyTag::Off => 3,
        _ => 0,
    }
}

/// The guard behind a pointer of the caller.
unsafe fn guard_at<'a>(guard: *const kmip_agility_guard) -> Result<&'a Guard, Failure> {
    // SAFETY: null or a guard of this library.
    unsafe { guard.as_ref() }
        .map(|guard| &guard.guard)
        .ok_or_else(|| Failure::argument("guard is null"))
}

/// The policy behind a pointer of the caller.
unsafe fn policy_at<'a>(policy: *const kmip_agility_policy) -> Result<&'a Arc<Policy>, Failure> {
    // SAFETY: null or a policy of this library.
    unsafe { policy.as_ref() }
        .map(|policy| &policy.policy)
        .ok_or_else(|| Failure::argument("policy is null"))
}

/// A guard with `policy` (copied: free yours when you like) and `mode`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_new(
    policy: *const kmip_agility_policy,
    mode: u32,
    out: *mut *mut kmip_agility_guard,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `policy`.
        let policy = unsafe { policy_at(policy) }?;
        let guard = Guard::new(Policy::clone(policy), mode_of(mode)?);
        // SAFETY: checked not null.
        unsafe { *out = kmip_agility_guard::of(guard) };
        Ok(())
    })
}

/// Frees a guard. A client whose hook it is must stop using it first
/// (`kmip_client_set_request_hook` with null, or free the client). Null is
/// accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_free(guard: *mut kmip_agility_guard) {
    guard_void(|| {
        if !guard.is_null() {
            // SAFETY: a guard this library made, not freed before.
            drop(unsafe { Box::from_raw(guard) });
        }
    })
}

/// Puts `policy` (copied) in force, alone, for the requests sent from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_set_policy(
    guard: *const kmip_agility_guard,
    policy: *const kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for `guard` and `policy`.
        let (guard, policy) = unsafe { (guard_at(guard)?, policy_at(policy)?) };
        guard.set_policy(Policy::clone(policy));
        Ok(())
    })
}

/// Changes the mode, for the requests sent from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_set_mode(
    guard: *const kmip_agility_guard,
    mode: u32,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for `guard`.
        unsafe { guard_at(guard) }?.set_mode(mode_of(mode)?);
        Ok(())
    })
}

/// The mode, `KMIP_AGILITY_MODE_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_mode(guard: *const kmip_agility_guard) -> u32 {
    guard_value(0, || {
        // SAFETY: the header's contract for `guard`.
        unsafe { guard_at(guard) }.map_or(0, |guard| number_of_mode(guard.mode()))
    })
}

/// Where the guard writes which policies each object was made under,
/// `KMIP_AGILITY_TAG_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_set_tag(
    guard: *const kmip_agility_guard,
    tag: u32,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for `guard`.
        unsafe { guard_at(guard) }?.set_tag(tag_of(tag)?);
        Ok(())
    })
}

/// Where the guard writes the mark, `KMIP_AGILITY_TAG_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_tag(guard: *const kmip_agility_guard) -> u32 {
    guard_value(0, || {
        // SAFETY: the header's contract for `guard`.
        unsafe { guard_at(guard) }.map_or(0, |guard| number_of_tag(guard.tag()))
    })
}

/// How many policies are in force.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_policy_count(
    guard: *const kmip_agility_guard,
) -> usize {
    guard_value(0, || {
        // SAFETY: the header's contract for `guard`.
        unsafe { guard_at(guard) }.map_or(0, |guard| guard.policies().len())
    })
}

/// The policy in force `index` (by name), for the caller to free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_policy(
    guard: *const kmip_agility_guard,
    index: usize,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `guard`.
        let policies = unsafe { guard_at(guard) }?.policies();
        let policy = policies.get(index).ok_or_else(|| {
            Failure::argument(format!("there are {} policies in force", policies.len()))
        })?;
        // SAFETY: checked not null.
        unsafe { *out = kmip_agility_policy::of(Arc::clone(policy)) };
        Ok(())
    })
}

// ---- findings ----

/// What a rule did or found (`kmip_agility_finding`), lent to the
/// listener for its call.
#[repr(C)]
pub struct kmip_agility_finding {
    /// `sizeof(kmip_agility_finding)`.
    pub size: usize,
    /// The policy's `name`.
    pub policy: *const c_char,
    /// The rule's `rule`; "" for `KMIP_AGILITY_FINDING_UNAVAILABLE`.
    pub rule: *const c_char,
    /// `KMIP_AGILITY_FINDING_*`.
    pub kind: u32,
    /// The operation (`KMIP_OPERATION_*`), or 0.
    pub operation: u32,
    /// What it found, in words.
    pub message: *const c_char,
    /// Whether it was applied.
    pub enforced: bool,
}

/// The function a guard calls with each finding.
pub type kmip_agility_finding_listener =
    Option<unsafe extern "C" fn(user: *mut c_void, finding: *const kmip_agility_finding)>;

/// The pointer of the caller, sent to the thread that sends a request.
pub(crate) struct User(pub(crate) *mut c_void);
// SAFETY: the header says the listener and its `user` may be called from
// any thread that sends a request.
unsafe impl Send for User {}
// SAFETY: as above.
unsafe impl Sync for User {}

fn kind_number(kind: FindingKind) -> u32 {
    match kind {
        FindingKind::Refused => 1,
        FindingKind::Warned => 2,
        FindingKind::Filled => 3,
        FindingKind::Unavailable => 4,
        FindingKind::NotMarked => 5,
        // A kind this library does not know yet.
        _ => 0,
    }
}

/// Calls `listener` with every finding, on the thread that sends the
/// request, before it is sent. Null stops it: once this returns, the old
/// listener is called no more, on any thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_on_finding(
    guard: *const kmip_agility_guard,
    listener: kmip_agility_finding_listener,
    user: *mut c_void,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: null or a guard of this library.
        let held = unsafe { guard.as_ref() }.ok_or_else(|| Failure::argument("guard is null"))?;
        held.listener.set(listener, user)?;
        let slot = held.listener.clone();
        held.guard.on_finding(move |finding: &Finding| {
            slot.with(|listener, user| tell_finding(listener, user, finding));
        });
        Ok(())
    })
}

fn tell_finding(
    listener: unsafe extern "C" fn(*mut c_void, *const kmip_agility_finding),
    user: *mut c_void,
    finding: &Finding,
) {
    let (policy, rule, message) = (
        text(finding.policy.as_str()),
        text(finding.rule.as_str()),
        text(finding.message.as_str()),
    );
    let lent = kmip_agility_finding {
        size: std::mem::size_of::<kmip_agility_finding>(),
        policy: policy.as_ptr(),
        rule: rule.as_ptr(),
        kind: kind_number(finding.kind),
        operation: finding.operation.map_or(0, Enumeration::value),
        message: message.as_ptr(),
        enforced: finding.enforced,
    };
    // SAFETY: the caller's function, with its own pointer.
    unsafe { listener(user, &lent) };
}

// ---- decisions ----

/// What the guard says of a request message (`kmip_agility_decision`).
#[repr(C)]
pub struct kmip_agility_decision {
    /// `sizeof(kmip_agility_decision)`: set by `KMIP_AGILITY_DECISION_INIT`.
    pub size: usize,
    /// `KMIP_AGILITY_VERDICT_*`.
    pub verdict: u32,
    /// Why it is refused; null otherwise.
    pub reason: *mut c_char,
    /// The message to send in its place (TTLV); null otherwise.
    pub message: *mut u8,
    /// Its length.
    pub message_len: usize,
}

impl kmip_agility_decision {
    /// One of `size` that holds nothing.
    fn empty(size: usize) -> kmip_agility_decision {
        kmip_agility_decision {
            size,
            verdict: 0,
            reason: ptr::null_mut(),
            message: ptr::null_mut(),
            message_len: 0,
        }
    }
}

/// `bytes`, for the caller: copied, and wiped where they were (a message
/// filled may hold a key), as `free_bytes` wipes the copy.
fn give_bytes(mut bytes: Vec<u8>) -> (*mut u8, usize) {
    let given = Box::<[u8]>::from(bytes.as_slice());
    bytes.zeroize();
    let len = given.len();
    (Box::into_raw(given).cast::<u8>(), len)
}

unsafe fn free_bytes(data: *mut u8, len: usize) {
    if !data.is_null() {
        // SAFETY: bytes this library gave with `give_bytes`.
        let mut bytes = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(data, len)) };
        bytes.zeroize();
    }
}

/// The size the caller's structure at `pointer` says it has (its first
/// field, in every structure of the header), if it is at least `least`.
unsafe fn size_at<T>(pointer: *const T, least: usize, what: &str) -> Result<usize, Failure> {
    // SAFETY: not null, and the header's structures begin with a size_t.
    let size = unsafe { pointer.cast::<usize>().read() };
    if size < least {
        return Err(Failure::argument(format!(
            "{what}.size is not set: use its _INIT macro"
        )));
    }
    Ok(size)
}

/// More than any structure of the header has: a size above it was never set.
const MAX_STRUCTURE: usize = 1 << 16;

/// The caller's structure at `pointer`, or `None` if it is null, as the
/// core's `sized` reads one: only `size` bytes of it, so that a program of
/// an older header, whose structure is smaller, works. What it does not
/// have is zero, "not given". What this library does not know must be zero
/// too: a setting the program gave is never ignored. `T` is a structure of
/// the header that may be all zeros.
pub(crate) unsafe fn sized<T>(pointer: *const T, what: &str) -> Result<Option<T>, Failure> {
    if pointer.is_null() {
        return Ok(None);
    }
    // SAFETY: not null; the caller's structure.
    let size = unsafe { size_at(pointer, size_of::<usize>(), what) }?;
    if size > MAX_STRUCTURE {
        return Err(Failure::argument(format!(
            "{what}.size is not a size: use its _INIT macro"
        )));
    }
    let known = size_of::<T>();
    // SAFETY: the caller's structure has `size` bytes.
    if (known..size).any(|at| unsafe { pointer.cast::<u8>().add(at).read() } != 0) {
        return Err(Failure::argument(format!(
            "{what} sets a field this library does not know (it has {size} bytes, and the \
             library knows {known}): the program is made for a kmipkit_agility_c newer than \
             this one, {}",
            env!("CARGO_PKG_VERSION")
        )));
    }
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    // SAFETY: both have at least this many bytes and do not overlap, and
    // all zeros is a `T`.
    unsafe {
        ptr::copy_nonoverlapping(
            pointer.cast::<u8>(),
            value.as_mut_ptr().cast::<u8>(),
            size.min(size_of::<T>()),
        );
        Ok(Some(value.assume_init()))
    }
}

/// The caller's structure at `pointer`, to be filled: not null, and whole
/// before it is borrowed.
unsafe fn sized_mut<'a, T>(pointer: *mut T, what: &str) -> Result<&'a mut T, Failure> {
    if pointer.is_null() {
        return Err(Failure::argument(format!("{what} is null")));
    }
    // SAFETY: not null; the caller's structure.
    unsafe { size_at(pointer.cast_const(), size_of::<T>(), what) }?;
    // SAFETY: not null, and as large as `T`.
    Ok(unsafe { &mut *pointer })
}

/// What the policies say of the request message `message` (TTLV): the
/// hook's answer. `out` starts as `KMIP_AGILITY_DECISION_INIT`, and is
/// freed with `kmip_agility_decision_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_decide(
    guard: *const kmip_agility_guard,
    message: *const u8,
    len: usize,
    out: *mut kmip_agility_decision,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the caller's structure.
        let decision = unsafe { sized_mut(out, "out") }?;
        // Emptied first: what a reused structure points to is not the
        // library's to free.
        *decision = kmip_agility_decision::empty(decision.size);
        // SAFETY: the header's contract for `guard` and `message`.
        let (guard, bytes) = unsafe { (guard_at(guard)?, bytes_at(message, len, "message")?) };
        // The program's own message, however large: only the depth keeps
        // its limit, which protects the stack.
        let mut limits = kmipkit::ttlv::Limits::default();
        limits.max_message_size = limits.max_message_size.max(bytes.len());
        let item = kmipkit::ttlv::decode_with(bytes, &limits)
            .map_err(|why| Failure::argument(format!("message is not TTLV: {why}")))?;
        let request = RequestMessage::decode(&item)
            .map_err(|why| Failure::argument(format!("message is not a request message: {why}")))?;
        match guard.decide(&request) {
            Verdict::Send => {}
            Verdict::Fill(filled) => {
                let encoded = filled
                    .encode()
                    .map_err(|why| Failure::new(INTERNAL, why.to_string()))
                    .and_then(|item| {
                        kmipkit::ttlv::encode(&item)
                            .map_err(|why| Failure::new(INTERNAL, why.to_string()))
                    })?;
                decision.verdict = 2;
                (decision.message, decision.message_len) = give_bytes(encoded);
            }
            // A refusal, or a verdict this library does not know: the
            // policies are always followed, so it is not sent.
            other => {
                let reason = match other {
                    Verdict::Refuse(reason) => reason,
                    _ => "kmipkit-agility: a verdict this library does not know".to_string(),
                };
                decision.verdict = 1;
                decision.reason = text(reason).into_raw();
            }
        }
        Ok(())
    })
}

/// Frees what a decision points to, and empties it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_decision_free(decision: *mut kmip_agility_decision) {
    guard_void(|| {
        // SAFETY: null or the caller's structure.
        let Ok(decision) = (unsafe { sized_mut(decision, "decision") }) else {
            return;
        };
        // SAFETY: what `kmip_agility_guard_decide` gave.
        unsafe {
            kmip_agility_string_free(decision.reason);
            free_bytes(decision.message, decision.message_len);
        }
        *decision = kmip_agility_decision::empty(decision.size);
    })
}

// ---- keys by recipe ----

/// The request that makes a key by recipe (`kmip_agility_key_request`):
/// each list of attributes as an *Attributes* structure in TTLV.
#[repr(C)]
pub struct kmip_agility_key_request {
    /// `sizeof(kmip_agility_key_request)`: set by its `_INIT` macro.
    pub size: usize,
    /// `KMIP_AGILITY_KEY_OBJECT` (a *Create*) or `KMIP_AGILITY_KEY_PAIR`.
    pub kind: u32,
    /// For a *Create*, the *Object Type* (`KMIP_OBJECT_TYPE_*`).
    pub object_type: u32,
    /// The attributes of a *Create*, or the common ones of a pair.
    pub attributes: *mut u8,
    /// Their length.
    pub attributes_len: usize,
    /// The private key's attributes of a pair; null for a *Create*.
    pub private_key_attributes: *mut u8,
    /// Their length.
    pub private_key_attributes_len: usize,
    /// The public key's attributes of a pair; null for a *Create*.
    pub public_key_attributes: *mut u8,
    /// Their length.
    pub public_key_attributes_len: usize,
}

impl kmip_agility_key_request {
    /// One of `size` that holds nothing.
    fn empty(size: usize) -> kmip_agility_key_request {
        kmip_agility_key_request {
            size,
            kind: 0,
            object_type: 0,
            attributes: ptr::null_mut(),
            attributes_len: 0,
            private_key_attributes: ptr::null_mut(),
            private_key_attributes_len: 0,
            public_key_attributes: ptr::null_mut(),
            public_key_attributes_len: 0,
        }
    }

    /// Puts in it what makes a key: `lists` are the attributes, those of the
    /// private key and those of the public key.
    fn fill(&mut self, kind: u32, object_type: u32, lists: [Option<Vec<u8>>; 3]) {
        let [common, private, public] =
            lists.map(|list| list.map_or((ptr::null_mut(), 0), give_bytes));
        self.kind = kind;
        self.object_type = object_type;
        (self.attributes, self.attributes_len) = common;
        (self.private_key_attributes, self.private_key_attributes_len) = private;
        (self.public_key_attributes, self.public_key_attributes_len) = public;
    }
}

fn encoded(attributes: &[Attribute], version: Version) -> Result<Vec<u8>, Failure> {
    // An attribute of the recipe the version does not have.
    let item = Attribute::encode_all(Tag::Attributes, attributes, version)
        .map_err(|why| Failure::new(INVALID_REQUEST, why.to_string()))?;
    kmipkit::ttlv::encode(&item).map_err(|why| Failure::new(INTERNAL, why.to_string()))
}

/// The request `kmip_agility_create_key` sends: the key the recipe
/// `recipe` says, named `name`, in the KMIP version `version`
/// (`KMIP_VERSION_*`, usually `kmip_client_version(client)`), with the mark
/// of the policies. Freed with `kmip_agility_key_request_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_key_request(
    guard: *const kmip_agility_guard,
    recipe: *const c_char,
    name: *const c_char,
    version: u32,
    out: *mut kmip_agility_key_request,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the caller's structure.
        let request = unsafe { sized_mut(out, "out") }?;
        // Emptied first: what a reused structure points to is not the
        // library's to free.
        *request = kmip_agility_key_request::empty(request.size);
        // SAFETY: the header's contract for the arguments.
        let (guard, recipe, name) = unsafe {
            (
                guard_at(guard)?,
                str_at(recipe, "recipe")?,
                str_at(name, "name")?,
            )
        };
        let version = steps::version_of(version)?;
        // Everything is encoded before anything is given: a failure leaves
        // nothing in `out` to free.
        let (kind, object_type, lists) = match guard.key_request(recipe, name, version)? {
            KeyRequest::Object(create) => (
                1,
                create.object_type.value(),
                [Some(encoded(&create.attributes, version)?), None, None],
            ),
            KeyRequest::Pair(pair) => {
                let part = |attributes: &Option<Vec<Attribute>>| {
                    encoded(attributes.as_deref().unwrap_or_default(), version).map(Some)
                };
                (
                    2,
                    0,
                    [
                        part(&pair.common_attributes)?,
                        part(&pair.private_key_attributes)?,
                        part(&pair.public_key_attributes)?,
                    ],
                )
            }
            _ => {
                return Err(Failure::new(
                    INTERNAL,
                    "a kind of request this library does not know",
                ));
            }
        };
        request.fill(kind, object_type, lists);
        Ok(())
    })
}

/// What the recipe `recipe` of `policy` says, in `out`, and its
/// `rotate_every` in seconds in `rotate_every` (0 if it has none). Freed with
/// `kmip_agility_key_request_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_recipe(
    policy: *const kmip_agility_policy,
    recipe: *const c_char,
    out: *mut kmip_agility_key_request,
    rotate_every: *mut u64,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the caller's structure.
        let request = unsafe { sized_mut(out, "out") }?;
        *request = kmip_agility_key_request::empty(request.size);
        // SAFETY: the header's contract for the arguments.
        let (policy, name) = unsafe { (policy_at(policy)?, str_at(recipe, "recipe")?) };
        let recipe = policy
            .recipe(name)
            .ok_or_else(|| Failure::argument(format!("the policy has no recipe {name:?}")))?;
        let list = |attributes: &[Ttlv]| {
            kmipkit::ttlv::encode(&Ttlv::structure(Tag::Attributes, attributes.to_vec()))
                .map(Some)
                .map_err(|why| Failure::new(INTERNAL, why.to_string()))
        };
        let common = list(recipe.attributes())?;
        match recipe.makes() {
            Makes::Object(object_type) => {
                request.fill(1, object_type.value(), [common, None, None]);
            }
            Makes::KeyPair => {
                let private = list(recipe.private_key_attributes())?;
                let public = list(recipe.public_key_attributes())?;
                request.fill(2, 0, [common, private, public]);
            }
            _ => {
                return Err(Failure::new(
                    INTERNAL,
                    "a kind of recipe this library does not know",
                ));
            }
        }
        if !rotate_every.is_null() {
            let seconds = recipe.rotate_every().map_or(0, |every| every.as_secs());
            // SAFETY: checked not null.
            unsafe { *rotate_every = seconds };
        }
        Ok(())
    })
}

/// Frees what a key request points to, and empties it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_key_request_free(request: *mut kmip_agility_key_request) {
    guard_void(|| {
        // SAFETY: null or the caller's structure.
        let Ok(request) = (unsafe { sized_mut(request, "request") }) else {
            return;
        };
        // SAFETY: what `kmip_agility_guard_key_request` gave.
        unsafe {
            free_bytes(request.attributes, request.attributes_len);
            free_bytes(
                request.private_key_attributes,
                request.private_key_attributes_len,
            );
            free_bytes(
                request.public_key_attributes,
                request.public_key_attributes_len,
            );
        }
        *request = kmip_agility_key_request::empty(request.size);
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use kmipkit::protocol::message::RequestBatchItem;
    use kmipkit::spec::{CryptographicAlgorithm, ObjectType, Operation};
    use kmipkit::ttlv::{Ttlv, Value};

    use super::store::*;
    use super::*;

    #[test]
    fn an_identifier_with_a_zero_byte_is_not_that_of_another_object() {
        assert_eq!(text("pub1").as_c_str(), c"pub1");
        assert_eq!(text("pub\x001").to_str(), Ok("pub\u{fffd}1"));
    }

    /// A count that no memory has is refused, and not taken for a slice.
    #[test]
    fn an_array_that_cannot_be_is_refused() {
        let key: *const kmip_agility_trusted_key = ptr::null();
        // SAFETY (each): none of the arrays is looked at.
        let endless = unsafe { signers(&key, usize::MAX) }.err().unwrap();
        assert!(endless.message.contains("more than any memory has"));
        let nowhere = unsafe { trusted(ptr::null(), 1) }.err().unwrap();
        assert_eq!(nowhere.message, "keys is null");
        let endless = unsafe { bytes_at(&7, usize::MAX, "data") }.err().unwrap();
        assert!(endless.message.contains("more than any memory has"));
    }

    /// Every function of the ABI runs inside `catch_unwind` (and makes the
    /// stack ready, and reads the logs' environment): its body begins with
    /// `call(`, `guard_value(` or `guard_void(`, or hands everything to
    /// `mark` or `found`, which do. A function added without one fails here.
    #[test]
    fn every_function_of_the_abi_catches_a_panic() {
        const EXPORTED: &str = "#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn ";
        let starts = [
            "call(",
            "guard_value(",
            "guard_void(",
            "guard_quiet(",
            "unsafe { mark(",
            "unsafe { found(",
        ];
        let (mut seen, mut bare) = (0, Vec::new());
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for file in std::fs::read_dir(src).unwrap() {
            let text = std::fs::read_to_string(file.unwrap().path())
                .unwrap()
                .replace("\r\n", "\n");
            for (at, _) in text.match_indices(EXPORTED) {
                seen += 1;
                let rest = &text[at + EXPORTED.len()..];
                let body = &rest[rest.find("{\n").unwrap() + 2..];
                let first: Vec<&str> = body
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with("//"))
                    .take(2)
                    .collect();
                if !starts
                    .iter()
                    .any(|start| first.join(" ").starts_with(start))
                {
                    bare.push(rest[..rest.find('(').unwrap()].to_string());
                }
            }
        }
        assert!(seen > 60, "only {seen} functions found");
        assert!(bare.is_empty(), "not guarded: {bare:?}");
    }

    const POLICY: &CStr = c"format: 1\nname: payments\nserial: 1\nrules:\n  - rule: note-aes\n    field: Cryptographic Algorithm\n    warn: AES\n";

    fn guard() -> *mut kmip_agility_guard {
        let (mut policy, mut guard) = (ptr::null_mut(), ptr::null_mut());
        unsafe {
            assert_eq!(
                kmip_agility_policy_from_yaml(POLICY.as_ptr(), &mut policy, ptr::null_mut()),
                OK
            );
            assert_eq!(
                kmip_agility_guard_new(policy, 2, &mut guard, ptr::null_mut()),
                OK
            );
            kmip_agility_policy_free(policy);
        }
        guard
    }

    /// A *Create* of an AES key with `more` attributes, in TTLV.
    fn create(more: Vec<Ttlv>) -> Vec<u8> {
        let mut attributes = vec![Ttlv::new(
            Tag::CryptographicAlgorithm,
            Value::Enumeration(CryptographicAlgorithm::Aes.value()),
        )];
        attributes.extend(more);
        let message = RequestMessage::new(
            Version::V2_1,
            vec![RequestBatchItem::new(
                Operation::Create,
                vec![
                    Ttlv::new(
                        Tag::ObjectType,
                        Value::Enumeration(ObjectType::SymmetricKey.value()),
                    ),
                    Ttlv::structure(Tag::Attributes, attributes),
                ],
            )],
        );
        kmipkit::ttlv::encode(&message.encode().unwrap()).unwrap()
    }

    fn decide(
        guard: *const kmip_agility_guard,
        message: &[u8],
        decision: &mut kmip_agility_decision,
    ) -> kmip_status {
        unsafe {
            kmip_agility_guard_decide(
                guard,
                message.as_ptr(),
                message.len(),
                decision,
                ptr::null_mut(),
            )
        }
    }

    /// A reused structure: what it points to is emptied, not freed, even
    /// when the call fails.
    #[test]
    fn a_decision_is_emptied_before_it_is_filled() {
        let guard = guard();
        let mut decision = kmip_agility_decision::empty(size_of::<kmip_agility_decision>());
        decision.reason = ptr::dangling_mut();
        decision.message = ptr::dangling_mut();
        decision.message_len = 3;
        assert_eq!(decide(guard, &[1, 2, 3], &mut decision), INVALID_ARGUMENT);
        assert!(decision.reason.is_null() && decision.message.is_null());
        unsafe {
            kmip_agility_decision_free(&mut decision);
            kmip_agility_guard_free(guard);
        }
    }

    /// A message larger than the default limit of TTLV (16 MiB) is the
    /// program's own, and is read whole.
    #[test]
    fn a_message_larger_than_16_mib_is_decided() {
        let guard = guard();
        let description = Ttlv::new(Tag::Description, Value::TextString("x".repeat(17 << 20)));
        let mut decision = kmip_agility_decision::empty(size_of::<kmip_agility_decision>());
        assert_eq!(decide(guard, &create(vec![description]), &mut decision), OK);
        assert_eq!(decision.verdict, 2, "filled with the mark");
        assert!(decision.message_len > 17 << 20);
        unsafe {
            kmip_agility_decision_free(&mut decision);
            kmip_agility_guard_free(guard);
        }
    }

    static KINDS: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" fn kinds(_: *mut c_void, finding: *const kmip_agility_finding) {
        KINDS.fetch_or(1 << unsafe { (*finding).kind }, Ordering::SeqCst);
    }

    /// The program wrote the attribute the mark goes in: a finding
    /// `KMIP_AGILITY_FINDING_NOT_MARKED` (5).
    #[test]
    fn an_object_not_marked_is_finding_5() {
        let guard = guard();
        unsafe {
            kmip_agility_guard_on_finding(guard, Some(kinds), ptr::null_mut(), ptr::null_mut())
        };
        let information = Ttlv::structure(
            Tag::ApplicationSpecificInformation,
            vec![
                Ttlv::new(
                    Tag::ApplicationNamespace,
                    Value::TextString("billing".into()),
                ),
                Ttlv::new(Tag::ApplicationData, Value::TextString("acct-42".into())),
            ],
        );
        let mut decision = kmip_agility_decision::empty(size_of::<kmip_agility_decision>());
        assert_eq!(decide(guard, &create(vec![information]), &mut decision), OK);
        assert_ne!(KINDS.load(Ordering::SeqCst) & 1 << 5, 0);
        unsafe {
            kmip_agility_decision_free(&mut decision);
            kmip_agility_guard_free(guard);
        }
    }

    static CALLS: AtomicU32 = AtomicU32::new(0);
    static CHANGED: AtomicU32 = AtomicU32::new(OK);

    /// A listener that changes its own listener, and sends a request of its
    /// own through its guard.
    unsafe extern "C" fn reenters(user: *mut c_void, _: *const kmip_agility_finding) {
        if CALLS.fetch_add(1, Ordering::SeqCst) > 0 {
            return;
        }
        let guard = user.cast_const().cast::<kmip_agility_guard>();
        let changed =
            unsafe { kmip_agility_guard_on_finding(guard, None, ptr::null_mut(), ptr::null_mut()) };
        CHANGED.store(changed, Ordering::SeqCst);
        let mut decision = kmip_agility_decision::empty(size_of::<kmip_agility_decision>());
        decide(guard, &create(Vec::new()), &mut decision);
        unsafe { kmip_agility_decision_free(&mut decision) };
    }

    /// Neither waits forever: the change is refused, and the listener is
    /// called again for its own request.
    #[test]
    fn a_listener_may_call_its_own_guard() {
        let guard = guard();
        let status = unsafe {
            kmip_agility_guard_on_finding(guard, Some(reenters), guard.cast(), ptr::null_mut())
        };
        assert_eq!(status, OK);
        let mut decision = kmip_agility_decision::empty(size_of::<kmip_agility_decision>());
        assert_eq!(decide(guard, &create(Vec::new()), &mut decision), OK);
        assert_eq!(CHANGED.load(Ordering::SeqCst), INVALID_ARGUMENT);
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
        unsafe {
            kmip_agility_decision_free(&mut decision);
            kmip_agility_guard_free(guard);
        }
    }

    /// Two listeners that change each other's would wait for ever: a change
    /// is refused inside any listener. A free is not: it takes it away.
    #[test]
    fn a_listener_cannot_change_another() {
        let (one, other) = (Slot::<Option<u8>>::default(), Slot::default());
        assert!(one.set(Some(1), ptr::null_mut()).is_ok());
        assert!(other.set(Some(2), ptr::null_mut()).is_ok());
        let mut told = Vec::new();
        one.with(|_, _| {
            assert!(other.set(None, ptr::null_mut()).is_err());
            other.with(|listener, _| told.push(listener));
            other.clear();
            other.with(|listener, _| told.push(listener));
        });
        assert_eq!(told, [2]);
        assert!(other.set(Some(3), ptr::null_mut()).is_ok());
    }

    /// The policies of a guard at once, in a list of their own.
    #[test]
    fn the_policies_of_a_guard_at_once() {
        let guard = guard();
        let mut list = ptr::null_mut();
        unsafe {
            assert_eq!(
                kmip_agility_guard_policies(guard, &mut list, ptr::null_mut()),
                OK
            );
            kmip_agility_guard_free(guard);
            assert_eq!(kmip_agility_stored_count(list), 1);
            let name = CStr::from_ptr(kmip_agility_policy_name(kmip_agility_stored_policy(
                list, 0,
            )));
            assert_eq!(name, c"payments");
            assert!(kmip_agility_stored_fingerprint(list, 0).is_null());
            kmip_agility_stored_free(list);
        }
    }

    /// Null where the header allows it gives null or 0, and no crash.
    #[test]
    fn null_objects() {
        unsafe {
            assert!(kmip_agility_error_key(ptr::null()).is_null());
            assert!(kmip_agility_error_message(ptr::null()).is_null());
            assert_eq!(kmip_agility_guard_tag(ptr::null()), 0);
            assert_eq!(kmip_agility_guard_mode(ptr::null()), 0);
        }
    }

    /// A connection to a KMIP server as the store makes it, with `edit`
    /// applied; the status of the source.
    fn source_kmip(
        edit: impl FnOnce(&mut kmip_agility_connection),
        names: &[*const c_char],
    ) -> (kmip_status, *mut kmip_agility_source, String) {
        let mut connection = kmip_agility_connection {
            size: size_of::<kmip_agility_connection>(),
            host: c"localhost".as_ptr(),
            port: 0,
            ca_file: ptr::null(),
            certificate_file: c"client.pem".as_ptr(),
            key_file: c"client.key".as_ptr(),
            version: 0,
            profile_product: ptr::null(),
            profile_version: ptr::null(),
            timeout_ms: 0,
            options: ptr::null(),
            credentials: steps::kmip_bytes {
                data: ptr::null(),
                len: 0,
            },
            connect: None,
            connect_user: ptr::null_mut(),
        };
        edit(&mut connection);
        let (mut source, mut error) = (ptr::null_mut(), ptr::null_mut());
        unsafe {
            let status = kmip_agility_source_kmip(
                &connection,
                names.as_ptr(),
                names.len(),
                &mut source,
                &mut error,
            );
            let message = error.as_ref().map_or(String::new(), |error| {
                error.message.to_string_lossy().into_owned()
            });
            kmip_agility_error_free(error);
            (status, source, message)
        }
    }

    /// Without a client certificate and its key, no connection.
    #[test]
    fn a_connection_shows_a_certificate() {
        let names = [c"payments".as_ptr()];
        let (status, _, message) = source_kmip(|c| c.certificate_file = ptr::null(), &names);
        assert_eq!(status, INVALID_ARGUMENT);
        assert!(
            message.contains("connection.certificate_file is required"),
            "{message}"
        );
        let (status, _, message) = source_kmip(|c| c.key_file = ptr::null(), &names);
        assert_eq!(status, INVALID_ARGUMENT);
        assert!(message.contains("connection.key_file"), "{message}");
    }

    /// A profile this library loaded is one a connection may name.
    #[test]
    fn a_profile_loaded_here_is_found() {
        let names = [c"payments".as_ptr()];
        let profile = |c: &mut kmip_agility_connection| {
            c.profile_product = c"Agility Loaded KMS".as_ptr();
            c.profile_version = c"1.0.0".as_ptr();
        };
        assert_eq!(source_kmip(profile, &names).0, 1, "not loaded yet");
        let text = c"format: 1\nproduct: Agility Loaded KMS\nversions: [\"1.0.0\"]\nsource: a test\nsettings: []\n";
        assert_eq!(
            unsafe { kmip_agility_profile_load_text(text.as_ptr(), ptr::null_mut()) },
            OK
        );
        let (status, source, message) = source_kmip(profile, &names);
        assert_eq!(status, OK, "{message}");
        unsafe { kmip_agility_source_free(source) };
        assert_eq!(
            unsafe { kmip_agility_profile_load_text(c"format: 9".as_ptr(), ptr::null_mut()) },
            INVALID_ARGUMENT
        );
    }

    /// A version without its product is a mistake, not standard KMIP.
    #[test]
    fn half_a_profile_is_refused() {
        let names = [c"payments".as_ptr()];
        let (status, _, message) = source_kmip(|c| c.profile_version = c"5.30.0".as_ptr(), &names);
        assert_eq!(status, INVALID_ARGUMENT);
        assert!(message.contains("profile_product"), "{message}");
    }

    /// A KMS with no policy named: the first guard says why, and nothing
    /// is read.
    #[test]
    fn a_kms_source_without_names_is_refused() {
        let (status, source, _) = source_kmip(|_| {}, &[]);
        assert_eq!(status, OK);
        let (mut store, mut guard, mut error) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        unsafe {
            assert_eq!(
                kmip_agility_store_new(source, ptr::null(), &mut store, ptr::null_mut()),
                OK
            );
            assert_eq!(
                kmip_agility_store_guard(store, 2, &mut guard, &mut error),
                123
            );
            let message = CStr::from_ptr(kmip_agility_error_message(error)).to_string_lossy();
            assert!(message.contains("names no policy"), "{message}");
            kmip_agility_error_free(error);
            kmip_agility_store_free(store);
        }
    }
}
