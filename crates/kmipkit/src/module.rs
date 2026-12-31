//! What OpenSSL does and the crate `openssl` has no function for: which FIPS
//! module is loaded (`docs/decisions/0072-the-state-of-the-fips-module.md`),
//! AES-GCM with a nonce of the module's own, which has to be read
//! afterwards, KBKDF (`docs/decisions/0071-envelope-suite-2.md`), a
//! revocation list that is not in a file
//! (`docs/decisions/0085-revocation-lists-from-memory.md`), the ciphers
//! a TLS context was left with, whether a certificate is for one of several
//! names, offering a TLS session, and where the name of a server is looked for in
//! its certificate (`docs/decisions/0090-the-name-of-the-server.md`). And whether
//! the process has more rights than who started it, which only the system says. It
//! is the only file of the library with `unsafe`, which `cargo xtask check` looks
//! after. Every function of OpenSSL called here is a public one of 3.0 and later.
#![allow(unsafe_code)]

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::ffi::c_ulong;
use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::net::IpAddr;
use std::ptr;

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::error::ErrorStack;
use openssl::ssl::{SslContextBuilder, SslRef, SslSessionRef};
use openssl::x509::store::X509StoreBuilderRef;
use openssl::x509::{GeneralNameRef, X509CrlRef, X509Ref, X509VerifyResult};
use openssl_sys as ffi;

use crate::Secret;

/// The bytes of a nonce of AES-GCM.
pub(crate) const NONCE: usize = 12;
const TAG: usize = 16;

// OSSL_PARAM_UTF8_STRING, OSSL_PARAM_OCTET_STRING, OSSL_PARAM_UNMODIFIED and
// OSSL_PARAM_END of OpenSSL's core.h and params.h.
const TEXT: c_uint = 4;
const OCTETS: c_uint = 5;
const UNWRITTEN: usize = usize::MAX;
const END: ffi::OSSL_PARAM = ffi::OSSL_PARAM {
    key: ptr::null(),
    data_type: 0,
    data: ptr::null_mut(),
    data_size: 0,
    return_size: 0,
};

unsafe extern "C" {
    // Not in `openssl-sys`.
    fn EVP_CIPHER_CTX_get_params(
        context: *mut ffi::EVP_CIPHER_CTX,
        params: *mut ffi::OSSL_PARAM,
    ) -> c_int;
    fn EVP_default_properties_is_fips_enabled(context: *mut c_void) -> c_int;
    fn OSSL_PROVIDER_do_all(context: *mut c_void, inspect: Inspect, data: *mut c_void) -> c_int;
    fn OSSL_PROVIDER_get0_name(provider: *const c_void) -> *const c_char;
    fn OSSL_PROVIDER_get_params(provider: *const c_void, params: *mut ffi::OSSL_PARAM) -> c_int;
    fn OSSL_PARAM_construct_utf8_ptr(
        key: *const c_char,
        place: *mut *mut c_char,
        size: usize,
    ) -> ffi::OSSL_PARAM;
    fn OSSL_PARAM_construct_end() -> ffi::OSSL_PARAM;
    fn SSL_CTX_get_ciphers(context: *const ffi::SSL_CTX) -> *const ffi::OPENSSL_STACK;
    fn X509_STORE_add_crl(store: *mut ffi::X509_STORE, list: *mut ffi::X509_CRL) -> c_int;
    fn SSL_CTX_set_cert_verify_callback(
        context: *mut ffi::SSL_CTX,
        verify: Option<Verify>,
        data: *mut c_void,
    );
    fn X509_STORE_CTX_get0_cert(chain: *const ffi::X509_STORE_CTX) -> *mut ffi::X509;
    fn X509_STORE_CTX_get0_param(chain: *const ffi::X509_STORE_CTX) -> *mut ffi::X509_VERIFY_PARAM;
}

type Verify = unsafe extern "C" fn(*mut ffi::X509_STORE_CTX, *mut c_void) -> c_int;

type Inspect = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;

/// Whether the process has more rights than who started it: a program that is
/// setuid or setgid or has capabilities of its own. Who started it wrote its
/// environment, so nothing there may choose a file or a library for it. The one
/// check of the repository, for what is over this crate too.
pub fn privileged() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        unsafe extern "C" {
            fn getauxval(kind: c_ulong) -> c_ulong;
        }
        /// `AT_SECURE` of `linux/auxvec.h`.
        const SECURE: c_ulong = 23;
        // SAFETY: of the C library; it reads a number the kernel gave the process.
        unsafe { getauxval(SECURE) != 0 }
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    {
        unsafe extern "C" {
            fn issetugid() -> c_int;
        }
        // SAFETY: of the C library; it has no arguments.
        unsafe { issetugid() != 0 }
    }
    #[cfg(not(unix))]
    false
}

/// What the provider `fips` says of itself.
#[derive(Default)]
pub(crate) struct Provider {
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
}

/// Whether the default properties of OpenSSL ask for `fips=yes`.
pub(crate) fn fips_by_default() -> bool {
    // SAFETY: null is the default library context, the one this crate uses.
    unsafe { EVP_default_properties_is_fips_enabled(ptr::null_mut()) == 1 }
}

/// The provider with the name `fips`, if it is loaded and active.
pub(crate) fn fips_provider() -> Option<Provider> {
    let mut found: Option<Provider> = None;
    // SAFETY: null is the default library context. `inspect` has the type
    // OpenSSL asks for, and is called only before this call returns, with
    // the `found` given here.
    let done = unsafe { OSSL_PROVIDER_do_all(ptr::null_mut(), inspect, (&raw mut found).cast()) };
    found.filter(|_| done == 1)
}

/// Called by OpenSSL with each active provider; 1 is to go on.
unsafe extern "C" fn inspect(provider: *mut c_void, found: *mut c_void) -> c_int {
    // SAFETY: `provider` is alive during this call, and so is its name;
    // `found` is the one of `fips_provider`, which nothing else uses
    // meanwhile. The two places outlive the parameters that point to them,
    // the list has its end, and what a provider that says it did it writes
    // there is null or a text of its own, alive as long as it, and copied
    // here.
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
        let told = OSSL_PROVIDER_get_params(provider, params.as_mut_ptr()) == 1;
        *found.cast::<Option<Provider>>() = Some(match told {
            true => Provider {
                name: text(name),
                version: text(version),
            },
            false => Provider::default(),
        });
    }
    1
}

/// A copy of a text of C, or `None` if it is null.
///
/// # Safety
/// `text` is null or ends in a zero.
unsafe fn text(text: *const c_char) -> Option<String> {
    (!text.is_null()).then(|| {
        // SAFETY: what this function asks, and it is not null.
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    })
}

/// The names of the ciphers a TLS context has, those of TLS 1.3 too.
pub(crate) fn ciphers(context: &SslContextBuilder) -> Vec<String> {
    // SAFETY: the context is alive during the call. The list is its own, is
    // only read, and nothing changes it meanwhile: the context is borrowed.
    // Of a null list the length is -1. Each cipher is of the tables of
    // OpenSSL, as is its name, which is copied here.
    unsafe {
        let list = SSL_CTX_get_ciphers(context.as_ptr());
        (0..ffi::OPENSSL_sk_num(list))
            .filter_map(|at| {
                text(ffi::SSL_CIPHER_get_name(
                    ffi::OPENSSL_sk_value(list, at).cast(),
                ))
            })
            .collect()
    }
}

/// Adds a revocation list to a store of certificates, beside those it has.
pub(crate) fn add_revocation_list(
    store: &mut X509StoreBuilderRef,
    list: &X509CrlRef,
) -> Result<(), ErrorStack> {
    // SAFETY: both are alive during the call, and the store is lent to nobody
    // else. The store takes a reference of its own to the list
    // (X509_STORE_add_crl(3)), so the caller still owns the one it has, and
    // frees it.
    let added = unsafe { X509_STORE_add_crl(store.as_ptr(), list.as_ptr()) };
    match added == 1 {
        true => Ok(()),
        false => Err(ErrorStack::get()),
    }
}

/// Whether a certificate is for `name`, an IP address or a host name, as a client
/// looks at the one of its server: with `*` only as a whole label.
pub(crate) fn is_for(certificate: &X509Ref, name: &str, allow_common_name: bool) -> bool {
    let flags = WHOLE_LABELS | place_of(certificate, allow_common_name);
    let certificate = certificate.as_ptr();
    // SAFETY: the certificate is alive during the call, which only reads it. The
    // name and its length are of a text that outlives the call, and need no zero
    // at the end; null asks for no copy of the name that was found.
    let host = |name: &str| unsafe {
        ffi::X509_check_host(
            certificate,
            name.as_ptr().cast(),
            name.len(),
            flags,
            ptr::null_mut(),
        )
    };
    // SAFETY: as above, with the 4 or the 16 bytes of an address.
    let address =
        |bytes: &[u8]| unsafe { ffi::X509_check_ip(certificate, bytes.as_ptr(), bytes.len(), 0) };
    let found = match name.parse() {
        Ok(IpAddr::V4(ip)) => address(&ip.octets()),
        Ok(IpAddr::V6(ip)) => address(&ip.octets()),
        Err(_) => host(name),
    };
    found == 1
}

/// Has the connections of `context` look for the name of the server in the same
/// places of its certificate whatever OpenSSL does by itself: never in the *Common
/// Name*, or there too if there is no host name in the *Subject Alternative Name*
/// (`allow_common_name`).
pub(crate) fn look_for_the_name(context: &mut SslContextBuilder, allow_common_name: bool) {
    let verify: Verify = match allow_common_name {
        true => verify::<true>,
        false => verify::<false>,
    };
    // SAFETY: the context is alive and lent to nobody else; the function is one of
    // the type OpenSSL asks for, and takes no data.
    unsafe { SSL_CTX_set_cert_verify_callback(context.as_ptr(), Some(verify), ptr::null_mut()) }
}

/// What OpenSSL calls to verify a chain, in place of its `X509_verify_cert`, which
/// this calls once it has said where the name is. A certificate that has no host
/// name in the only place that counts ends with a number that OpenSSL leaves for
/// who verifies in its place, `X509_V_ERR_APPLICATION_VERIFICATION`.
unsafe extern "C" fn verify<const ALLOW_COMMON_NAME: bool>(
    chain: *mut ffi::X509_STORE_CTX,
    _: *mut c_void,
) -> c_int {
    // SAFETY: OpenSSL lends the chain for this call. The certificate and the
    // parameters are its own and live as long; either may be null, and is then left
    // alone. Nothing keeps them.
    unsafe {
        let certificate = X509_STORE_CTX_get0_cert(chain);
        let parameters = X509_STORE_CTX_get0_param(chain);
        let mut unnamed = false;
        if !certificate.is_null() && !parameters.is_null() {
            let certificate = X509Ref::from_ptr(certificate);
            unnamed = !has_host_name(certificate);
            let place = place_of(certificate, ALLOW_COMMON_NAME);
            ffi::X509_VERIFY_PARAM_set_hostflags(parameters, WHOLE_LABELS | place);
        }
        let verified = ffi::X509_verify_cert(chain);
        if !ALLOW_COMMON_NAME
            && unnamed
            && ffi::X509_STORE_CTX_get_error(chain) == ffi::X509_V_ERR_HOSTNAME_MISMATCH
        {
            ffi::X509_STORE_CTX_set_error(chain, ffi::X509_V_ERR_APPLICATION_VERIFICATION);
        }
        // Below 0 it could not verify, which is not verified.
        verified.max(0)
    }
}

// X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT and
// X509_CHECK_FLAG_NEVER_CHECK_SUBJECT of OpenSSL's x509v3.h.
const WHOLE_LABELS: c_uint = 0x4;
const LOOK: c_uint = 0x1;
const LEAVE: c_uint = 0x20;

/// What OpenSSL is told of the Common Name: never to look at it or, if it is
/// allowed, to look at it if the certificate has no host name, and only then.
/// OpenSSL 3 and 4.0 do the second when they are told nothing, and 4.1 looks at no
/// Common Name.
fn place_of(certificate: &X509Ref, allow_common_name: bool) -> c_uint {
    match allow_common_name && !has_host_name(certificate) {
        true => LOOK,
        false => LEAVE,
    }
}

/// Whether there is a host name in its *Subject Alternative Name*.
fn has_host_name(certificate: &X509Ref) -> bool {
    let names = certificate.subject_alt_names();
    // SAFETY: the name is alive while its list is, and says of which kind it is.
    let is_host = |name: &GeneralNameRef| unsafe { (*name.as_ptr()).type_ == ffi::GEN_DNS };
    names.is_some_and(|names| names.iter().any(is_host))
}

/// What a certificate that is for none of `names` is refused with, as `verify` does. An
/// address is never looked for in the Common Name.
pub(crate) fn of_another_name(
    certificate: Option<&X509Ref>,
    names: &[String],
    allow_common_name: bool,
) -> X509VerifyResult {
    let hosts = names.iter().any(|name| name.parse::<IpAddr>().is_err());
    let lacks = hosts && !allow_common_name && certificate.is_some_and(|it| !has_host_name(it));
    let why = match lacks {
        true => ffi::X509_V_ERR_APPLICATION_VERIFICATION,
        false => ffi::X509_V_ERR_HOSTNAME_MISMATCH,
    };
    // SAFETY: any number is one: it is only looked up in OpenSSL's table of texts.
    unsafe { X509VerifyResult::from_raw(why) }
}

/// Has the handshake of `ssl` offer `session`, one that a connection of the same
/// context was given (`docs/decisions/0088-the-client-reuses-tls-sessions.md`).
pub(crate) fn offer_session(ssl: &mut SslRef, session: &SslSessionRef) -> Result<(), ErrorStack> {
    // SAFETY: a session has to be of the context of `ssl`. The only caller,
    // transport/sessions.rs, takes it from what that very context keeps, where
    // only its own connections put theirs.
    unsafe { ssl.set_session(session) }
}

/// `data` encrypted with AES-256-GCM: a nonce, the ciphertext and the tag.
/// The nonce is random and made by the provider as it encrypts, which is why
/// it is not a parameter: OpenSSL makes one when it is given none.
pub(crate) fn seal(key: &[u8], additional: &[u8], data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let mut context = CipherCtx::new()?;
    context.encrypt_init(Some(Cipher::aes_256_gcm()), Some(key), None)?;
    context.cipher_update(additional, None)?;
    let end = NONCE + data.len();
    // `cipher_update` wants room for one block more than it writes.
    let mut sealed = vec![0; end + TAG];
    context.cipher_update(data, Some(&mut sealed[NONCE..]))?;
    context.cipher_final(&mut sealed[end..])?;
    context.tag(&mut sealed[end..])?;
    sealed[..NONCE].copy_from_slice(&nonce_of(&context)?);
    Ok(sealed)
}

/// The nonce `context` encrypted with. A provider may pass over a parameter
/// it does not know and say it went well, as
/// `EVP_CIPHER_CTX_get_updated_iv` does then: what tells that it was written
/// is its length.
fn nonce_of(context: &CipherCtx) -> Result<[u8; NONCE], ErrorStack> {
    let mut nonce = [0; NONCE];
    let mut parameters = [
        ffi::OSSL_PARAM {
            key: c"updated-iv".as_ptr(),
            data_type: OCTETS,
            data: nonce.as_mut_ptr().cast(),
            data_size: NONCE,
            return_size: UNWRITTEN,
        },
        END,
    ];
    // SAFETY: the context is alive; the list has its end, and its one
    // parameter the place and the size of `nonce`, which outlives the call.
    let read = unsafe { EVP_CIPHER_CTX_get_params(context.as_ptr(), parameters.as_mut_ptr()) };
    match read == 1 && parameters[0].return_size == NONCE {
        true => Ok(nonce),
        false => Err(ErrorStack::get()),
    }
}

/// 32 bytes derived from `key` with KBKDF (SP 800-108r1, counter mode,
/// HMAC-SHA-256): one block, `HMAC(key, 1 || label || 0 || context || 256)`,
/// both numbers of 32 bits.
pub(crate) fn kbkdf(
    key: &[u8],
    label: &[u8],
    context: &[u8],
) -> Result<Secret<Vec<u8>>, ErrorStack> {
    let text = |name: &'static CStr, value: &'static CStr| ffi::OSSL_PARAM {
        key: name.as_ptr(),
        data_type: TEXT,
        data: value.as_ptr().cast_mut().cast(),
        data_size: value.to_bytes().len(),
        return_size: UNWRITTEN,
    };
    let bytes = |name: &'static CStr, value: &[u8]| ffi::OSSL_PARAM {
        key: name.as_ptr(),
        data_type: OCTETS,
        data: value.as_ptr().cast_mut().cast(),
        data_size: value.len(),
        return_size: UNWRITTEN,
    };
    // The names OpenSSL gives the label and the context are `salt` and `info`.
    // Counter mode, 32 bits, the separator and the length are its defaults.
    let parameters = [
        text(c"mac", c"HMAC"),
        text(c"digest", c"SHA256"),
        bytes(c"key", key),
        bytes(c"salt", label),
        bytes(c"info", context),
        END,
    ];
    let mut derived = Secret::new(vec![0; 32]);
    // SAFETY: the parameters end with the empty one, and what they point to
    // outlives the call, which only reads it; `derived` has the length given;
    // OpenSSL takes a null pointer in both `free`, and the context holds a
    // reference of its own to the function.
    let done = unsafe {
        let function = ffi::EVP_KDF_fetch(ptr::null_mut(), c"KBKDF".as_ptr(), ptr::null());
        let kdf = match function.is_null() {
            true => ptr::null_mut(),
            false => ffi::EVP_KDF_CTX_new(function),
        };
        ffi::EVP_KDF_free(function);
        let length = derived.len();
        let done = !kdf.is_null()
            && ffi::EVP_KDF_derive(
                kdf,
                derived.value_mut().as_mut_ptr(),
                length,
                parameters.as_ptr(),
            ) == 1;
        ffi::EVP_KDF_CTX_free(kdf);
        done
    };
    match done {
        true => Ok(derived),
        false => Err(ErrorStack::get()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::sign::Signer;
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509, X509Name};

    #[test]
    fn kbkdf_is_the_hmac_the_format_writes() {
        let (key, label, context) = ([7; 32], b"a label", [9; 44]);
        let hmac_key = PKey::hmac(&key).unwrap();
        let mut hmac = Signer::new(MessageDigest::sha256(), &hmac_key).unwrap();
        let input = [&[0, 0, 0, 1], &label[..], &[0], &context, &[0, 0, 1, 0]].concat();
        let expected = hmac.sign_oneshot_to_vec(&input).unwrap();
        assert_eq!(kbkdf(&key, label, &context).unwrap()[..], expected);
    }

    /// The Common Name counts if it is allowed and there is no host name, whatever
    /// OpenSSL does by itself: the version that is linked is another on each system.
    #[test]
    fn a_name_is_looked_for_in_the_same_places_with_every_openssl() {
        let key = PKey::generate_ed25519().unwrap();
        let certificate = |names: Option<&SubjectAlternativeName>| {
            let mut subject = X509Name::builder().unwrap();
            subject.append_entry_by_text("CN", "client").unwrap();
            let mut certificate = X509::builder().unwrap();
            certificate.set_subject_name(&subject.build()).unwrap();
            if let Some(names) = names {
                let context = certificate.x509v3_context(None, None);
                let names = names.build(&context).unwrap();
                certificate.append_extension(names).unwrap();
            }
            certificate.set_pubkey(&key).unwrap();
            certificate.build()
        };
        let bare = certificate(None);
        let address = certificate(Some(SubjectAlternativeName::new().ip("192.0.2.1")));
        let host = certificate(Some(SubjectAlternativeName::new().dns("*.example.com")));
        for (has, certificate) in [("no name", &bare), ("an address", &address)] {
            assert!(is_for(certificate, "client", true), "{has}");
            assert!(is_for(certificate, "CLIENT", true), "{has}");
            assert!(!is_for(certificate, "clien", true), "{has}");
            assert!(!is_for(certificate, "client", false), "{has}");
            // Said, and not left to the version of OpenSSL.
            assert_eq!(place_of(certificate, true), 0x1, "{has}");
            assert_eq!(place_of(certificate, false), 0x20, "{has}");
        }
        for allowed in [false, true] {
            assert!(is_for(&address, "192.0.2.1", allowed));
            assert!(!is_for(&bare, "192.0.2.1", allowed));
            assert!(is_for(&host, "kms.example.com", allowed));
            assert!(!is_for(&host, "client", allowed));
            assert_eq!(place_of(&host, allowed), 0x20);
        }
    }

    #[test]
    fn every_nonce_is_another() {
        let nonces: std::collections::HashSet<Vec<u8>> = (0..1000)
            .map(|_| seal(&[7; 32], b"", b"data").unwrap()[..NONCE].to_vec())
            .collect();
        assert_eq!(nonces.len(), 1000);
        assert!(!nonces.contains(&vec![0; NONCE]));
    }

    #[test]
    fn a_nonce_that_was_not_written_is_an_error() {
        // OpenSSL answers that it went well, and there is no nonce in ECB.
        let mut context = CipherCtx::new().unwrap();
        context
            .encrypt_init(Some(Cipher::aes_256_ecb()), Some(&[7; 32]), None)
            .unwrap();
        assert!(nonce_of(&context).is_err());
        context
            .encrypt_init(Some(Cipher::aes_256_gcm()), Some(&[7; 32]), Some(&[9; 12]))
            .unwrap();
        assert_eq!(nonce_of(&context).unwrap(), [9; 12]);
    }
}
