//! Whether OpenSSL's FIPS module is in use ([`fips_state`]).
//!
//! The only file of this crate with `unsafe` code: the `openssl` crate has no
//! way to ask for the name and the version of a provider
//! (docs/decisions/0072-the-state-of-the-fips-module.md). Every function
//! called here is a public one of OpenSSL 3.0 and later, and nothing is
//! changed or loaded by them that using OpenSSL would not.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::ptr;

/// What [`fips_state`] found: facts that OpenSSL gives. It does not say that
/// the program complies with FIPS 140, which no program can know of itself: a
/// certificate is of one version of a module, on the platforms it was tested
/// on (docs/fips.md).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FipsState {
    /// Whether what KMIPKit asks of OpenSSL goes to the FIPS module: both
    /// [`fips_by_default`](Self::fips_by_default) and
    /// [`provider_loaded`](Self::provider_loaded).
    pub in_use: bool,
    /// The OpenSSL that this is about ([`openssl_version`](crate::openssl_version)).
    /// Its version is not that of the module.
    pub openssl_version: String,
    /// Whether the default properties of OpenSSL ask for `fips=yes`: only an
    /// algorithm that a provider declares as such is given.
    pub fips_by_default: bool,
    /// Whether a provider with the name `fips` is loaded and active.
    pub provider_loaded: bool,
    /// The name that provider gives itself (`"OpenSSL FIPS Provider"`).
    /// `None` if it is not loaded, or does not say.
    pub provider_name: Option<String>,
    /// The version that provider gives itself (`"3.5.9"`): the one to look
    /// for in a certificate. `None` if it is not loaded, or does not say.
    pub provider_version: Option<String>,
}

/// Whether OpenSSL's FIPS module is in use, and which: to write it in a log
/// when a program starts, to refuse to start without it, or to show it to an
/// auditor.
///
/// It is about the OpenSSL that KMIPKit runs with, which may be another than
/// the one of the rest of the program. It is read each time, sends nothing
/// and never fails: a configuration that OpenSSL could not load is a module
/// that is not in use. From 1.5.0 on.
///
/// ```
/// let state = kmipkit::fips_state();
/// println!("{}: FIPS module in use: {}", state.openssl_version, state.in_use);
/// if let (Some(name), Some(version)) = (&state.provider_name, &state.provider_version) {
///     println!("{name} {version}");
/// }
/// ```
#[must_use]
pub fn fips_state() -> FipsState {
    // Reads OpenSSL's configuration, as the first use of it would.
    openssl::init();
    let mut found = Found::default();
    // SAFETY: null is the default library context, the one this crate uses.
    // `inspect` has the type OpenSSL asks for, and is called only before
    // `OSSL_PROVIDER_do_all` returns, with the `found` given here.
    let fips_by_default = unsafe {
        OSSL_PROVIDER_do_all(ptr::null_mut(), inspect, (&raw mut found).cast());
        EVP_default_properties_is_fips_enabled(ptr::null_mut()) == 1
    };
    // What failed above is not the reason of a later error.
    let _ = openssl::error::ErrorStack::get();
    FipsState {
        in_use: fips_by_default && found.loaded,
        openssl_version: crate::openssl_version().to_owned(),
        fips_by_default,
        provider_loaded: found.loaded,
        provider_name: found.name,
        provider_version: found.version,
    }
}

#[derive(Default)]
struct Found {
    loaded: bool,
    name: Option<String>,
    version: Option<String>,
}

/// `OSSL_PARAM` (openssl/core.h).
#[repr(C)]
struct Param {
    key: *const c_char,
    data_type: c_uint,
    data: *mut c_void,
    data_size: usize,
    return_size: usize,
}

type Inspect = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;

unsafe extern "C" {
    fn EVP_default_properties_is_fips_enabled(context: *mut c_void) -> c_int;
    fn OSSL_PROVIDER_do_all(context: *mut c_void, inspect: Inspect, data: *mut c_void) -> c_int;
    fn OSSL_PROVIDER_get0_name(provider: *const c_void) -> *const c_char;
    fn OSSL_PROVIDER_get_params(provider: *const c_void, params: *mut Param) -> c_int;
    fn OSSL_PARAM_construct_utf8_ptr(
        key: *const c_char,
        place: *mut *mut c_char,
        size: usize,
    ) -> Param;
    fn OSSL_PARAM_construct_end() -> Param;
}

/// Called by OpenSSL with each active provider; 1 is to go on.
unsafe extern "C" fn inspect(provider: *mut c_void, found: *mut c_void) -> c_int {
    // SAFETY: `provider` is alive during this call, and so is its name;
    // `found` is the one of `fips_state`, which nothing else uses meanwhile.
    // The two places outlive the parameters that point to them, the list has
    // its end, and what a provider writes there is null or a text of its own,
    // alive as long as it, and copied here.
    unsafe {
        if text(OSSL_PROVIDER_get0_name(provider)).as_deref() != Some("fips") {
            return 1;
        }
        let (mut name, mut version) = (ptr::null_mut(), ptr::null_mut());
        let mut params = [
            OSSL_PARAM_construct_utf8_ptr(c"name".as_ptr(), &raw mut name, 0),
            OSSL_PARAM_construct_utf8_ptr(c"version".as_ptr(), &raw mut version, 0),
            OSSL_PARAM_construct_end(),
        ];
        OSSL_PROVIDER_get_params(provider, params.as_mut_ptr());
        *found.cast::<Found>() = Found {
            loaded: true,
            name: text(name),
            version: text(version),
        };
    }
    1
}

/// A copy of a text of C, or `None` if it is null.
///
/// # Safety
/// `text` is null or ends in a zero.
unsafe fn text(text: *const c_char) -> Option<String> {
    // SAFETY: what this function asks.
    (!text.is_null()).then(|| {
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    })
}
