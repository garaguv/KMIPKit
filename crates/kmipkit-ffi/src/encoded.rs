//! Keys and certificates as files have them, in PEM or in DER: the *Register*
//! of one, and the text of one that a server gave (docs/c/keys.md).
//!
//! Nothing here asks for anything on the terminal, and no error says what the
//! bytes were.

use std::ffi::c_char;
use std::mem::offset_of;
use std::ptr::addr_of_mut;

use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::RegisterRequest;
use kmipkit::spec::{CryptographicUsageMask, Enumeration, Mask};
use kmipkit::{Error, Secret};

use crate::attributes::kmip_attributes;
use crate::client::{hand_over, place_for};
use crate::convert::in_any_version;
use crate::envelope::lent;
use crate::generated::register::kmip_register_request;
use crate::item::{kmip_item, required};
use crate::memory::{kmip_buffer, text};
use crate::parameters::known;
use crate::shortcuts::{first, reaching};
use crate::status::{Failure, guard, kmip_error, kmip_status};

/// Gives the program what `made` has: its object, its attributes and, unless
/// it is null, the request that points to them.
///
/// # Safety
/// As `kmip_register_request_set_symmetric_key`.
pub(crate) unsafe fn set(
    request: *mut kmip_register_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    made: &RegisterRequest,
) -> Result<(), Failure> {
    place_for(object)?;
    // SAFETY: the caller's promise.
    unsafe {
        if !request.is_null() {
            let last = offset_of!(kmip_register_request, object);
            reaching(request, last, size_of::<*const kmip_item>())?;
        }
        // In the first version that has it: a later one reads it too.
        let item = in_any_version(|version| made.object.encode(version))?;
        first(attributes, "attributes", &made.attributes)?;
        hand_over(object, item)?;
        if !request.is_null() {
            addr_of_mut!((*request).object_type).write(made.object.object_type().value());
            addr_of_mut!((*request).attributes).write(attributes.cast_const());
            addr_of_mut!((*request).object).write((*object).cast_const());
        }
    }
    Ok(())
}

/// Fills `request` as Rust's `client.register_symmetric_key(algorithm, key,
/// usage)`: a *Register* of the `key_len` bytes of `key`, which are its length,
/// as a key of `algorithm` (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`) for `usage`
/// (`KMIP_CRYPTOGRAPHIC_USAGE_MASK_*` joined with `|`).
///
/// `object` receives the key, which the program frees with `kmip_item_free`
/// after the request is sent. What the shortcut says of it goes first in
/// `attributes` (`kmip_attributes_new`), to which the program adds the rest,
/// and which it frees too. `request` comes from `KMIP_REGISTER_REQUEST_INIT`,
/// or is null: then only `object` and `attributes` are filled.
///
/// An algorithm that is not AES, Triple DES, Camellia, ARIA, SM4, ChaCha20,
/// ChaCha20-Poly1305 or an HMAC, or that has no key of that length, fails with
/// `KMIP_STATUS_CONFIGURATION`, and no usage with
/// `KMIP_STATUS_INVALID_REQUEST`. Nothing is filled then.
///
/// The server decides whether the key may be taken out of it;
/// `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
/// wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
///
/// # Safety
/// `request` is null or a request of the program that starts with its size;
/// `attributes` a list of the program; `object` a place for a pointer; `key`
/// points to `key_len` bytes; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_register_request_set_symmetric_key(
    request: *mut kmip_register_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    algorithm: u32,
    key: *const u8,
    key_len: usize,
    usage: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let key = unsafe { lent(key, key_len, "key") }?;
        let algorithm = known(algorithm, "algorithm")?;
        let usage = CryptographicUsageMask::from_bits(usage);
        let made = RegisterRequest::symmetric_key(algorithm, key, usage)?;
        // SAFETY: the caller's promises.
        unsafe { set(request, attributes, object, &made) }
    })
}

/// Fills `request` as Rust's `client.register_private_key(key, usage,
/// passphrase)`: a *Register* of the private key that the `key_len` bytes of
/// `key` have in PEM or DER (PKCS#8, PKCS#1 or SEC 1), as a file has them. It is
/// sent in PKCS#8, not encrypted, with its algorithm and its length. The rest is
/// as in `kmip_register_request_set_symmetric_key`.
///
/// `passphrase` opens a key that is encrypted, and is null for none; an empty one opens nothing. Without it an
/// encrypted key is an error, and nothing is asked for on the terminal. Bytes
/// with no private key, or with more than one, and a key whose algorithm is not
/// known here fail with `KMIP_STATUS_CONFIGURATION`.
///
/// The server decides whether the key may be taken out of it;
/// `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
/// wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
///
/// # Safety
/// As `kmip_register_request_set_symmetric_key`; `passphrase` is null or a text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_register_request_set_private_key(
    request: *mut kmip_register_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    key: *const u8,
    key_len: usize,
    usage: u32,
    passphrase: *const c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let key = unsafe { lent(key, key_len, "key") }?;
        // SAFETY: the caller's promises.
        let passphrase = unsafe { text(passphrase) }?.map(Secret::new);
        let passphrase = passphrase.as_ref().map(|text| text.as_str());
        let usage = CryptographicUsageMask::from_bits(usage);
        let made = RegisterRequest::private_key(key, usage, passphrase)?;
        // SAFETY: the caller's promises.
        unsafe { set(request, attributes, object, &made) }
    })
}

/// Fills `request` as Rust's `client.register_public_key(key, usage)`: a
/// *Register* of the public key that the `key_len` bytes of `key` have in PEM
/// or DER (a SubjectPublicKeyInfo, or an RSA one of PKCS#1). The rest is as in
/// `kmip_register_request_set_private_key`.
///
/// # Safety
/// As `kmip_register_request_set_symmetric_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_register_request_set_public_key(
    request: *mut kmip_register_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    key: *const u8,
    key_len: usize,
    usage: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let key = unsafe { lent(key, key_len, "key") }?;
        let usage = CryptographicUsageMask::from_bits(usage);
        let made = RegisterRequest::public_key(key, usage)?;
        // SAFETY: the caller's promises.
        unsafe { set(request, attributes, object, &made) }
    })
}

/// Fills `request` as Rust's `client.register_certificate(certificate,
/// usage)`: a *Register* of the X.509 certificate that the `certificate_len`
/// bytes of `certificate` have in PEM or DER, whose key is for `usage`, with the
/// attributes that KMIP requires of one, its *Certificate Length* and the
/// algorithm and the length of its key, and its *Certificate Type*. The rest is as in
/// `kmip_register_request_set_private_key`: of a chain, each is registered on
/// its own.
///
/// # Safety
/// As `kmip_register_request_set_symmetric_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_register_request_set_certificate(
    request: *mut kmip_register_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    certificate: *const u8,
    certificate_len: usize,
    usage: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let certificate = unsafe { lent(certificate, certificate_len, "certificate") }?;
        let usage = CryptographicUsageMask::from_bits(usage);
        let made = RegisterRequest::certificate(certificate, usage)?;
        // SAFETY: the caller's promises.
        unsafe { set(request, attributes, object, &made) }
    })
}

/// Gives `out` what `of` says of the managed object `object`.
///
/// # Safety
/// `out` is null or a buffer from `KMIP_BUFFER_INIT`.
unsafe fn written(
    object: *const kmip_item,
    out: *mut kmip_buffer,
    of: impl Fn(&ManagedObject) -> Result<Vec<u8>, Error>,
) -> Result<(), Failure> {
    let item = required(object).map_err(|failure| failure.at("object"))?;
    if out.is_null() {
        return Err(Failure::argument("out is required"));
    }
    let object = in_any_version(|version| ManagedObject::decode(item, version))?;
    // SAFETY: the caller's promise.
    unsafe { kmip_buffer::give(out, of(&object)?) }
}

/// The DER of a managed object, the `object` of a `kmip_get_response` for
/// example, as Rust's `ManagedObject::to_der`: that of an X.509 certificate, of
/// a PKCS#10 request, of a public key (SubjectPublicKeyInfo) or of a private one
/// (PKCS#8, not encrypted), which is read in PKCS#8, PKCS#1, *ECPrivateKey* or
/// *Transparent EC Private Key*. `out` is freed with `kmip_buffer_free`, which
/// erases it.
///
/// Another object, one that is wrapped, or a format that is not read here fails
/// with `KMIP_STATUS_CONFIGURATION`: a *Get* with the *Key Format Type* PKCS#8 or
/// X.509 may give it.
///
/// # Safety
/// `object` is an item of this library; `out` a buffer from `KMIP_BUFFER_INIT`;
/// `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_to_der(
    object: *const kmip_item,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        unsafe { written(object, out, |object| Ok(object.to_der()?.to_vec())) }
    })
}

/// `kmip_item_to_der` in PEM: the text of a `.pem` file, with no zero at its
/// end.
///
/// # Safety
/// As `kmip_item_to_der`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_to_pem(
    object: *const kmip_item,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        unsafe {
            written(object, out, |object| {
                Ok(object.to_pem()?.as_bytes().to_vec())
            })
        }
    })
}
