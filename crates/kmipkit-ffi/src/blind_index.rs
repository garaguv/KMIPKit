//! A blind index: finding a row by the exact value of an encrypted column,
//! through a second column with a keyed fingerprint of the value
//! (`kmipkit::blind_index`, docs/blind-index.md, which says what it reveals).
//!
//! Its key is made once and kept by the program sealed by its envelope. An
//! index is opened for each column when the program starts, and used by any
//! number of threads at once.

use std::ffi::c_char;

use kmipkit::blind_index::BlindIndex;
use kmipkit::envelope::Envelope;
use kmipkit::{Client, Error};

use crate::client::{hand_over, kmip_client, place_for};
use crate::envelope::{envelope, kmip_envelope, lent};
use crate::memory::{kmip_buffer, owned_text};
use crate::status::{Failure, guard, guard_void, kmip_error, kmip_status};

/// The fingerprints of one column. Freed with `kmip_blind_index_free`.
pub struct kmip_blind_index(BlindIndex);

/// Gives `sealed_key` what `make` returns.
///
/// # Safety
/// As `kmip_blind_index_new_key_for_any_column`.
unsafe fn made(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    sealed_key: *mut kmip_buffer,
    make: impl FnOnce(&Envelope, &mut Client) -> Result<Vec<u8>, Error>,
) -> Result<(), Failure> {
    // SAFETY: the caller's buffer, looked at before the server is asked.
    unsafe { kmip_buffer::check(sealed_key) }?;
    let envelope = envelope(envelope_pointer)?;
    // SAFETY: the caller's promises.
    let made = make(&envelope.0, unsafe { kmip_client::of(client) }?)?;
    // SAFETY: the caller's buffer.
    unsafe { kmip_buffer::give(sealed_key, made) }
}

/// A new random key for the fingerprints that opens for any column, as those
/// of 1.5, sealed by `envelope`, with one *Encrypt* of `client` (none if a data
/// key is reused): `sealed_key`
/// receives it. For one that several columns share, or that a program older
/// than 1.6.0 reads; for any other, `kmip_blind_index_new_key`. The program
/// keeps it: if it is lost, every fingerprint must be computed again. From 2.0.0 on.
///
/// # Safety
/// `envelope` and `client` are of this library; `sealed_key` a buffer of the
/// caller (`KMIP_BUFFER_INIT`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_blind_index_new_key_for_any_column(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    sealed_key: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        unsafe {
            made(
                envelope_pointer,
                client,
                sealed_key,
                BlindIndex::new_key_for_any_column,
            )
        }
    })
}

/// A new random key for the fingerprints of the column that `context` names,
/// as `kmip_blind_index_open` is given it, sealed by `envelope`, with one
/// *Encrypt* of `client` (none if a data key is reused): `sealed_key` receives it. It opens for that column
/// alone. The program keeps it, and every program that uses the column needs
/// the same: if it is lost, every fingerprint must be computed again.
/// `kmip_envelope_rewrap` moves it to another KMS key, and the fingerprints do
/// not change. From 1.6.0 on.
///
/// # Safety
/// `envelope` and `client` are of this library; `context` null (with a length
/// of 0) or as long as its length says; `sealed_key` a buffer of the caller
/// (`KMIP_BUFFER_INIT`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_blind_index_new_key(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    context: *const u8,
    context_len: usize,
    sealed_key: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        unsafe {
            let context = lent(context, context_len, "context")?;
            made(envelope_pointer, client, sealed_key, |envelope, client| {
                BlindIndex::new_key(envelope, client, context)
            })
        }
    })
}

/// The key `sealed_key`, of no column (`kmip_blind_index_new_key_for_any_column`, and every
/// one before 1.6.0) or already of the column that `context` names, sealed
/// again for that column alone, with one *Decrypt* and one *Encrypt* of
/// `client` (none if the data key is in the cache, or one is reused): `bound_key`
/// receives it. The fingerprints do not change. One key
/// that several columns share gives one for each. From 1.6.0 on.
///
/// # Safety
/// `envelope` and `client` are of this library; `sealed_key` and `context`
/// null (with a length of 0) or as long as their length says; `bound_key` a
/// buffer of the caller (`KMIP_BUFFER_INIT`), and not the one `sealed_key`
/// points into.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_blind_index_bind_key(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    sealed_key: *const u8,
    sealed_key_len: usize,
    context: *const u8,
    context_len: usize,
    bound_key: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        unsafe {
            let sealed_key = lent(sealed_key, sealed_key_len, "sealed_key")?;
            let context = lent(context, context_len, "context")?;
            made(envelope_pointer, client, bound_key, |envelope, client| {
                BlindIndex::bind_key(envelope, client, sealed_key, context)
            })
        }
    })
}

/// The functions that open a key: `BlindIndex::open` and `open_bound`.
type Open = fn(&Envelope, &mut Client, &[u8], &[u8]) -> Result<BlindIndex, Error>;

/// Gives `index` what `open` returns.
///
/// # Safety
/// As `kmip_blind_index_open`.
unsafe fn opened(
    open: Open,
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    sealed_key: (*const u8, usize),
    context: (*const u8, usize),
    index: *mut *mut kmip_blind_index,
) -> Result<(), Failure> {
    place_for(index)?;
    let envelope = envelope(envelope_pointer)?;
    // SAFETY: the caller's promises.
    let client = unsafe { kmip_client::of(client) }?;
    let (sealed_key, context) = unsafe {
        (
            lent(sealed_key.0, sealed_key.1, "sealed_key")?,
            lent(context.0, context.1, "context")?,
        )
    };
    let opened = open(&envelope.0, client, sealed_key, context)?;
    hand_over(index, kmip_blind_index(opened))
}

/// The index of one column, with the key that `kmip_blind_index_new_key`
/// or `kmip_blind_index_new_key_for_any_column` gave, with one *Decrypt* of `client` (none if
/// the data key is in the cache). `context`
/// names the column, as `customers.iban`: equal values of columns with different
/// contexts have different fingerprints, and the key of another column does not
/// open. `index` receives it. The envelope and the client are not needed after
/// this. What is not such a key fails with `KMIP_STATUS_INTEGRITY`. A key of no
/// column opens for any, and a line of the logs says so
/// (`kmip_blind_index_open_bound` takes none).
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
        let (sealed_key, context) = ((sealed_key, sealed_key_len), (context, context_len));
        let open = BlindIndex::open;
        // SAFETY: the caller's promises.
        unsafe { opened(open, envelope_pointer, client, sealed_key, context, index) }
    })
}

/// `kmip_blind_index_open` of a key that is of the column `context` names, and
/// no other: one of no column, as every one before 1.6.0, fails with
/// `KMIP_STATUS_INTEGRITY` until `kmip_blind_index_bind_key` binds it. From
/// 1.6.0 on.
///
/// # Safety
/// As `kmip_blind_index_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_blind_index_open_bound(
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
        let (sealed_key, context) = ((sealed_key, sealed_key_len), (context, context_len));
        let open = BlindIndex::open_bound;
        // SAFETY: the caller's promises.
        unsafe { opened(open, envelope_pointer, client, sealed_key, context, index) }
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
