//! Signing JSON Web Tokens with a private key of the KMS, and publishing its
//! public key as a JSON Web Key (`kmipkit::jws`, docs/jwt.md, which has the
//! change of a key, how long a JWKS may be cached and what each token costs).
//!
//! It is not a JWT library: the header, the claims and the verification are of
//! the program or of the library it uses. A key is read once, when the program
//! starts, and used by any number of threads at once.

use std::ffi::{CString, c_char};

use kmipkit::jws::{self, JwsKey};

use crate::client::{hand_over, kmip_client, place_for};
use crate::envelope::lent;
use crate::memory::{c_string, kmip_buffer, owned_text, required_text, text};
use crate::status::{Failure, guard, guard_value, guard_void, kmip_error, kmip_status};

/// The public key of a pair of the KMS that signs tokens. Freed with
/// `kmip_jws_key_free`.
pub struct kmip_jws_key {
    key: JwsKey,
    algorithm: CString,
    kid: CString,
    jwk: CString,
}

fn known<'a>(key: *const kmip_jws_key) -> Option<&'a kmip_jws_key> {
    // SAFETY: null or a key this library returned (kmipkit.h).
    unsafe { key.as_ref() }
}

/// Reads the public key `public_key` (its *Unique Identifier*) with one *Get*
/// of `client`. `key` receives it.
///
/// The key says the algorithm: ES256, ES384 or ES512 for P-256, P-384 or
/// P-521; EdDSA for Ed25519 and Ed448; ML-DSA-44, ML-DSA-65 or ML-DSA-87; and
/// RS256 for RSA. `algorithm` is null, or the one wanted of the keys that have
/// several: RS256, RS384, RS512, PS256, PS384 or PS512 for RSA, and the name of
/// the key for Ed25519 and Ed448. It is the program's choice, never what a
/// token says.
///
/// What is not a public key (a private or a symmetric key never gets here), a
/// key JOSE has no algorithm for, one that is not of `algorithm` and an RSA key
/// of less than 2048 bits fail with `KMIP_STATUS_CONFIGURATION`.
///
/// # Safety
/// `client` is of this library; `public_key` C text; `algorithm` null or C
/// text; `key` a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_jws_key_read(
    client: *mut kmip_client,
    public_key: *const c_char,
    algorithm: *const c_char,
    key: *mut *mut kmip_jws_key,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(key)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let (public_key, algorithm) = unsafe {
            (
                required_text(public_key).map_err(|failure| failure.at("public_key"))?,
                text(algorithm).map_err(|failure| failure.at("algorithm"))?,
            )
        };
        let read = JwsKey::read(client, &public_key, algorithm.as_deref())?;
        hand_over(
            key,
            kmip_jws_key {
                algorithm: c_string(read.algorithm()),
                kid: c_string(read.kid()),
                jwk: c_string(read.jwk()),
                key: read,
            },
        )
    })
}

/// The `alg` of the header of its tokens: `ES256`. Of the key: valid until it
/// is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_jws_key_algorithm(key: *const kmip_jws_key) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(key).map_or(std::ptr::null(), |key| key.algorithm.as_ptr())
    })
}

/// The `kid` of the header of its tokens and of its JWK: the thumbprint of the
/// public key (RFC 7638, SHA-256), which does not say how the KMS names it. Of
/// the key: valid until it is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_jws_key_kid(key: *const kmip_jws_key) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(key).map_or(std::ptr::null(), |key| key.kid.as_ptr())
    })
}

/// The public key as a JSON Web Key, with `kid`, `alg` and `"use":"sig"`. Of
/// the key: valid until it is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_jws_key_jwk(key: *const kmip_jws_key) -> *const c_char {
    guard_value(std::ptr::null(), || {
        known(key).map_or(std::ptr::null(), |key| key.jwk.as_ptr())
    })
}

/// Signs the `signing_input_len` bytes of `signing_input` with one *Sign* of
/// the private key `private_key` (its *Unique Identifier*). They are the *JWS
/// Signing Input*: the header and the claims, each in base64url, with a `.`
/// between them. `signature` receives the signature as JWS writes it, before
/// base64url: for ECDSA, R and S, each of the size of the curve, whatever the
/// server answers with.
///
/// The signature is checked here with the public key before it is given. One
/// that is not right fails with `KMIP_STATUS_INVALID_RESPONSE`: the private key
/// is of another pair, or the server signs in another way.
///
/// # Safety
/// `key` and `client` are of this library; `private_key` C text;
/// `signing_input` null (with a length of 0) or as long as its length says;
/// `signature` a buffer of the caller (`KMIP_BUFFER_INIT`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_jws_key_sign(
    key: *const kmip_jws_key,
    client: *mut kmip_client,
    private_key: *const c_char,
    signing_input: *const u8,
    signing_input_len: usize,
    signature: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's buffer, looked at before the server is asked.
        unsafe { kmip_buffer::check(signature) }?;
        let key = known(key).ok_or_else(|| Failure::argument("key is required"))?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let (private_key, input) = unsafe {
            (
                required_text(private_key).map_err(|failure| failure.at("private_key"))?,
                lent(signing_input, signing_input_len, "signing_input")?,
            )
        };
        let made = key.key.sign(client, &private_key, input)?;
        // SAFETY: the caller's buffer.
        unsafe { kmip_buffer::give(signature, made) }
    })
}

/// The JWK Set of the `count` keys of `keys` (RFC 7517), `{"keys":[...]}`:
/// what a program answers at the address its verifiers read. `jwk_set` receives
/// it, to free with `kmip_string_free`. The same key twice is there once. It
/// has public keys only.
///
/// # Safety
/// `keys` is null (with a `count` of 0) or points to `count` keys of this
/// library; `jwk_set` a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_jws_jwk_set(
    keys: *const *const kmip_jws_key,
    count: usize,
    jwk_set: *mut *mut c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(jwk_set)?;
        if keys.is_null() && count > 0 {
            return Err(Failure::argument("keys is null and count is not 0"));
        }
        let mut read = Vec::new();
        for index in 0..count {
            // SAFETY: the caller's promise.
            let key = known(unsafe { *keys.add(index) });
            let missing = || Failure::argument(format!("keys[{index}] is null"));
            read.push(&key.ok_or_else(missing)?.key);
        }
        // SAFETY: the caller gave a place for one pointer.
        unsafe { jwk_set.write(owned_text(&jws::jwk_set(read))) };
        Ok(())
    })
}

/// Frees a key. Null is accepted.
///
/// # Safety
/// `key` is null or a key this library returned, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_jws_key_free(key: *mut kmip_jws_key) {
    guard_void(|| {
        if !key.is_null() {
            // SAFETY: the caller's promise.
            drop(unsafe { Box::from_raw(key) });
        }
    })
}
