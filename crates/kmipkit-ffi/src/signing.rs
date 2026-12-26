//! A private key that stays in the KMS, for the libraries and the TLS stacks
//! that sign, or decrypt, with a key they are given (`kmipkit::signing`,
//! docs/platform-keys.md): the signature as they want it.
//!
//! It is what a callback of a TLS library calls. OpenSSL takes no callback:
//! docs/c/platform-keys.md says what to use with it. A key is read once, when
//! the program starts, and used by any number of threads at once.

use std::ffi::{CString, c_char};

use kmipkit::signing::SigningKey;
use kmipkit::spec::{Enumeration, HashingAlgorithm, PaddingMethod};

use crate::client::{hand_over, kmip_client, place_for};
use crate::envelope::lent;
use crate::memory::{c_string, kmip_buffer, required_text};
use crate::status::{Failure, guard, guard_value, guard_void, kmip_error, kmip_status};

/// A private key of the KMS that signs, by its name, and its public key. Freed
/// with `kmip_signing_key_free`.
pub struct kmip_signing_key {
    key: SigningKey,
    private_key: CString,
}

fn known<'a>(key: *const kmip_signing_key) -> Option<&'a kmip_signing_key> {
    // SAFETY: null or a key this library returned (kmipkit.h).
    unsafe { key.as_ref() }
}

/// The pair of `private_key` and `public_key` (their *Unique Identifiers*).
/// The public key is read with one *Get* of `client`; nothing is asked of the
/// private one. `key` receives it.
///
/// What is not a public key, and what is not RSA of 2048 bits or more, P-256,
/// P-384, P-521 or Ed25519 fail with `KMIP_STATUS_CONFIGURATION`.
///
/// # Safety
/// `client` is of this library; `private_key` and `public_key` C text; `key` a
/// place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_signing_key_read(
    client: *mut kmip_client,
    private_key: *const c_char,
    public_key: *const c_char,
    key: *mut *mut kmip_signing_key,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(key)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let (private_key, public_key) = unsafe {
            (
                required_text(private_key).map_err(|failure| failure.at("private_key"))?,
                required_text(public_key).map_err(|failure| failure.at("public_key"))?,
            )
        };
        let read = SigningKey::read(client, &private_key, &public_key)?;
        let private_key = c_string(read.private_key());
        hand_over(
            key,
            kmip_signing_key {
                key: read,
                private_key,
            },
        )
    })
}

/// The *Unique Identifier* of the private key, as `kmip_signing_key_read` was
/// given it. Of the key: valid until it is freed.
///
/// # Safety
/// `key` is null or of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_signing_key_private_key(
    key: *const kmip_signing_key,
) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(key).map_or(std::ptr::null(), |key| key.private_key.as_ptr())
    })
}

/// The public key as a DER SubjectPublicKeyInfo, and in `length` how many
/// bytes it has. Of the key: valid until it is freed.
///
/// # Safety
/// `key` is null or of this library; `length` a place for a number.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_signing_key_public_key(
    key: *const kmip_signing_key,
    length: *mut usize,
) -> *const u8 {
    guard_value(std::ptr::null(), || {
        let der = known(key).map_or(&[][..], |key| key.key.public_key_der());
        if !length.is_null() {
            // SAFETY: the caller's promise.
            unsafe { length.write(der.len()) };
        }
        match der {
            [] => std::ptr::null(),
            der => der.as_ptr(),
        }
    })
}

/// Signs with one *Sign* of `client`. `signature` receives the signature: of
/// RSA, as RFC 8017 says; of ECDSA, in DER, whatever the server answers with;
/// of Ed25519, its 64 bytes.
///
/// `hashing_algorithm` is `KMIP_HASHING_ALGORITHM_SHA_256`, `..._SHA_384` or
/// `..._SHA_512`, and 0 for Ed25519. `padding_method` is
/// `KMIP_PADDING_METHOD_PKCS1_V1_5` or `KMIP_PADDING_METHOD_PSS` for RSA, and 0
/// for the others. The mask of PSS uses the same hash, and its salt is as long
/// as it. Another value of KMIP fails with `KMIP_STATUS_CONFIGURATION`, and a
/// number that is none with `KMIP_STATUS_INVALID_ARGUMENT`; nothing is sent.
///
/// With `digested` false, `data` is the message, and the server hashes it; one
/// of more than 1 MiB is hashed here. With `digested` true, `data` is the digest
/// of the message with that hash, sent as *Digested Data*. The message is better
/// when it is at hand: some servers hash the digest again.
///
/// The signature is checked here with the public key before it is given. One
/// that is not right fails with `KMIP_STATUS_INVALID_RESPONSE`: the private key
/// is of another pair, or the server signs in another way. One that OpenSSL
/// cannot check fails with `KMIP_STATUS_CONFIGURATION`.
///
/// # Safety
/// `key` and `client` are of this library; `data` null (with a length of 0) or
/// as long as its length says; `signature` a buffer of the caller
/// (`KMIP_BUFFER_INIT`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_signing_key_sign(
    key: *const kmip_signing_key,
    client: *mut kmip_client,
    hashing_algorithm: u32,
    padding_method: u32,
    digested: bool,
    data: *const u8,
    data_len: usize,
    signature: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's buffer, looked at before the server is asked.
        unsafe { kmip_buffer::check(signature) }?;
        let key = &known(key)
            .ok_or_else(|| Failure::argument("key is required"))?
            .key;
        let hash = hash_of(hashing_algorithm, "hashing_algorithm")?;
        let padding = match padding_method {
            0 => None,
            value => Some(PaddingMethod::from_value(value).ok_or_else(|| {
                Failure::argument("padding_method is not one of KMIP_PADDING_METHOD_*")
            })?),
        };
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let data = unsafe { lent(data, data_len, "data") }?;
        let made = match (digested, hash) {
            (false, _) => key.sign(client, hash, padding, data)?,
            (true, Some(hash)) => key.sign_digest(client, hash, padding, data)?,
            (true, None) => {
                return Err(Failure::argument(
                    "hashing_algorithm is required: it says which digest data is",
                ));
            }
        };
        // SAFETY: the caller's buffer.
        unsafe { kmip_buffer::give(signature, made) }
    })
}

/// Decrypts with one *Decrypt* of `client`, with RSA-OAEP, what was encrypted
/// with the public key. `plaintext` receives it: `kmip_buffer_free` erases it. The
/// private key must have *Decrypt* in its *Cryptographic Usage Mask*.
///
/// `hashing_algorithm` is `KMIP_HASHING_ALGORITHM_SHA_1`, `..._SHA_256`,
/// `..._SHA_384` or `..._SHA_512`; `mask_hashing_algorithm` is that of MGF1, one of
/// the same, and 0 for the same as `hashing_algorithm`. Another value of KMIP, and
/// a key that is not RSA, fail with `KMIP_STATUS_CONFIGURATION`, and a number that
/// is none with `KMIP_STATUS_INVALID_ARGUMENT`; nothing is sent.
///
/// There is no PKCS#1 v1.5: who can see whether it failed can decrypt what others
/// encrypted. Nor is there a label.
///
/// # Safety
/// `key` and `client` are of this library; `ciphertext` null (with a length of
/// 0) or as long as its length says; `plaintext` a buffer of the caller
/// (`KMIP_BUFFER_INIT`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_signing_key_decrypt(
    key: *const kmip_signing_key,
    client: *mut kmip_client,
    hashing_algorithm: u32,
    mask_hashing_algorithm: u32,
    ciphertext: *const u8,
    ciphertext_len: usize,
    plaintext: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's buffer, looked at before the server is asked.
        unsafe { kmip_buffer::check(plaintext) }?;
        let key = &known(key)
            .ok_or_else(|| Failure::argument("key is required"))?
            .key;
        let hash = hash_of(hashing_algorithm, "hashing_algorithm")?
            .ok_or_else(|| Failure::argument("hashing_algorithm is required"))?;
        let mask = hash_of(mask_hashing_algorithm, "mask_hashing_algorithm")?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let ciphertext = unsafe { lent(ciphertext, ciphertext_len, "ciphertext") }?;
        let plain = key.decrypt(client, hash, mask, ciphertext)?;
        // SAFETY: the caller's buffer.
        unsafe { kmip_buffer::give(plaintext, plain.to_vec()) }
    })
}

/// A hash by its number; 0 is none.
fn hash_of(value: u32, name: &str) -> Result<Option<HashingAlgorithm>, Failure> {
    match value {
        0 => Ok(None),
        value => HashingAlgorithm::from_value(value)
            .map(Some)
            .ok_or_else(|| {
                Failure::argument(format!("{name} is not one of KMIP_HASHING_ALGORITHM_*"))
            }),
    }
}

/// Frees a key. Null is accepted.
///
/// # Safety
/// `key` is null or a key this library returned, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_signing_key_free(key: *mut kmip_signing_key) {
    guard_void(|| {
        if !key.is_null() {
            // SAFETY: the caller's promise.
            drop(unsafe { Box::from_raw(key) });
        }
    })
}
