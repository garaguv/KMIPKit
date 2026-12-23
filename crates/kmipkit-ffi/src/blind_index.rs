//! A blind index: finding a row by the exact value of an encrypted column,
//! through a second column with a keyed fingerprint of the value
//! (`kmipkit::blind_index`, docs/blind-index.md, which says what it reveals).
//!
//! Its key is made once and kept by the program sealed by its envelope. An
//! index is opened for each column when the program starts, and used by any
//! number of threads at once.

use std::ffi::c_char;

use kmipkit::blind_index::BlindIndex;

use crate::client::{hand_over, kmip_client, place_for};
use crate::envelope::{envelope, kmip_envelope, lent};
use crate::memory::{kmip_buffer, owned_text};
use crate::status::{Failure, guard, guard_void, kmip_error, kmip_status};

/// The fingerprints of one column. Freed with `kmip_blind_index_free`.
pub struct kmip_blind_index(BlindIndex);

/// A new random key for the fingerprints, sealed by `envelope`, with one
/// *Encrypt* of `client`: `sealed_key` receives it. The program keeps it, and
/// every program that uses the column needs the same: if it is lost, every
/// fingerprint must be computed again. `kmip_envelope_rewrap` moves it to
/// another KMS key, and the fingerprints do not change.
///
/// # Safety
/// `envelope` and `client` are of this library; `sealed_key` a buffer of the
/// caller (`KMIP_BUFFER_INIT`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_blind_index_new_key(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    sealed_key: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's buffer, looked at before the server is asked.
        unsafe { kmip_buffer::check(sealed_key) }?;
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let made = BlindIndex::new_key(&envelope.0, client)?;
        // SAFETY: the caller's buffer.
        unsafe { kmip_buffer::give(sealed_key, made) }
    })
}

/// The index of one column, with the key that `kmip_blind_index_new_key`
/// gave, with one *Decrypt* of `client`. `context` names the column, as
/// `customers.iban`: equal values of columns with different contexts have
/// different fingerprints. `index` receives it. The envelope and the client
/// are not needed after this. What is not such a key fails with
/// `KMIP_STATUS_INTEGRITY`.
///
/// # Safety
/// `envelope` and `client` are of this library; `sealed_key` and `context`
/// null (with a length of 0) or as long as their length says; `index` a place
/// for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_blind_index_open(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    sealed_key: *const u8,
    sealed_key_len: usize,
    context: *const u8,
    context_len: usize,
    index: *mut *mut kmip_blind_index,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(index)?;
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let (sealed_key, context) = unsafe {
            (
                lent(sealed_key, sealed_key_len, "sealed_key")?,
                lent(context, context_len, "context")?,
            )
        };
        let opened = BlindIndex::open(&envelope.0, client, sealed_key, context)?;
        hand_over(index, kmip_blind_index(opened))
    })
}

/// The fingerprint of the `value_len` bytes of `value`: 64 hexadecimal digits
/// in lower case, always the same for the same bytes. `fingerprint` receives
/// it, to free with `kmip_string_free`. The KMS is not asked. Upper case,
/// accents and spaces are other bytes: the program writes a value in one way
/// before this, when it stores it and when it looks for it.
///
/// # Safety
/// `index` is an index of this library; `value` null (with a length of 0) or
/// as long as its length says; `fingerprint` a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_blind_index_fingerprint(
    index: *const kmip_blind_index,
    value: *const u8,
    value_len: usize,
    fingerprint: *mut *mut c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(fingerprint)?;
        // SAFETY: null or an index this library returned (kmipkit.h).
        let index =
            unsafe { index.as_ref() }.ok_or_else(|| Failure::argument("index is required"))?;
        // SAFETY: the caller's promise.
        let made = index
            .0
            .fingerprint(unsafe { lent(value, value_len, "value") }?)?;
        // SAFETY: the caller gave a place for one pointer.
        unsafe { fingerprint.write(owned_text(&made)) };
        Ok(())
    })
}

/// Frees an index, erasing its key. Null is accepted.
///
/// # Safety
/// `index` is null or an index this library returned, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_blind_index_free(index: *mut kmip_blind_index) {
    guard_void(|| {
        if !index.is_null() {
            // SAFETY: the caller's promise.
            drop(unsafe { Box::from_raw(index) });
        }
    })
}
