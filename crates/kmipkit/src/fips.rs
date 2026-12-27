//! Whether OpenSSL's FIPS module is in use ([`fips_state`]).
//! The calls to OpenSSL are in `module.rs`.

use crate::module;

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
    let provider = module::fips_provider();
    let fips_by_default = module::fips_by_default();
    // What failed above is not the reason of a later error.
    let _ = openssl::error::ErrorStack::get();
    let provider_loaded = provider.is_some();
    let provider = provider.unwrap_or_default();
    FipsState {
        in_use: fips_by_default && provider_loaded,
        openssl_version: crate::openssl_version().to_owned(),
        fips_by_default,
        provider_loaded,
        provider_name: provider.name,
        provider_version: provider.version,
    }
}
