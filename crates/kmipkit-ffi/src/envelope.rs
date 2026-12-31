//! Envelope encryption: data sealed here with a key of its own, used once,
//! that a key of the KMS protects (`kmipkit::envelope`, docs/envelope.md).
//!
//! An envelope is made with the identifier of the KMS key, set up with the
//! `kmip_envelope_set_*` functions, and then used by any number of threads
//! at once, each with its own client (`kmip_pool_acquire` gives them). It is
//! synchronous only. Its settings must not change while another thread
//! uses it.

use std::ffi::{CString, c_char, c_void};
use std::io;
use std::ptr;
use std::time::Duration;

use kmipkit::envelope::{self, Envelope, Info};

use crate::client::{hand_over, kmip_client, place_for};
use crate::convert::get::given_id;
use crate::convert::{KeptId, kmip_id};
use crate::memory::{self, kmip_buffer, kmip_bytes, kmip_list, owned_text, required_text};
use crate::status::{Failure, guard, guard_value, guard_void, kmip_error, kmip_status};

/// The size of the segments an envelope seals unless
/// `kmip_envelope_set_segment_size` says another: 64 KiB.
pub const KMIP_ENVELOPE_SEGMENT_SIZE: u32 = 65536;
/// The smallest size `kmip_envelope_set_segment_size` takes: 16 bytes.
pub const KMIP_ENVELOPE_MIN_SEGMENT_SIZE: u32 = 16;
/// The largest size `kmip_envelope_set_segment_size` takes: 16 MiB.
pub const KMIP_ENVELOPE_MAX_SEGMENT_SIZE: u32 = 16777216;
/// How many bytes one reused data key seals unless
/// `kmip_envelope_set_reuse_data_key_bytes` says another number: 1 GiB.
pub const KMIP_ENVELOPE_REUSE_BYTES: u64 = 1073741824;
/// The most messages one data key seals, whatever
/// `kmip_envelope_set_reuse_data_key` is told: 2^32.
pub const KMIP_ENVELOPE_MAX_REUSE_MESSAGES: u64 = 4294967296;
/// The most bytes one reused data key seals, whatever
/// `kmip_envelope_set_reuse_data_key_bytes` is told: 2^40 (1 TiB).
pub const KMIP_ENVELOPE_MAX_REUSE_BYTES: u64 = 1099511627776;

// Those of the library: the header needs each as a number.
const _: () = assert!(
    KMIP_ENVELOPE_SEGMENT_SIZE == envelope::SEGMENT_SIZE
        && KMIP_ENVELOPE_MIN_SEGMENT_SIZE == envelope::MIN_SEGMENT_SIZE
        && KMIP_ENVELOPE_MAX_SEGMENT_SIZE == envelope::MAX_SEGMENT_SIZE
        && KMIP_ENVELOPE_REUSE_BYTES == envelope::REUSE_BYTES
        && KMIP_ENVELOPE_MAX_REUSE_MESSAGES == envelope::MAX_REUSE_MESSAGES
        && KMIP_ENVELOPE_MAX_REUSE_BYTES == envelope::MAX_REUSE_BYTES
);

/// An envelope: the KMS key it seals with and its settings. Freed with
/// `kmip_envelope_free`.
pub struct kmip_envelope(pub(crate) Envelope, KeptId);

/// The function a stream of the caller is read with: it fills `buffer`
/// with up to `capacity` bytes, says how many in `*read` (0 at the end) and
/// returns 0; any other number is a failure, and the call fails with
/// `KMIP_STATUS_CONFIGURATION`. `context` is the one given with it.
pub type kmip_read_function =
    Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> i32>;

/// The function a stream of the caller is written with: it takes all of the
/// `length` bytes of `bytes`, lent for the call, and returns 0; any other
/// number is a failure, and the call fails with `KMIP_STATUS_CONFIGURATION`.
/// It cannot say that it took a part: one that writes to a socket or a pipe
/// goes round until it has written them all.
pub type kmip_write_function = Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32>;

/// An envelope that seals with the KMS key `key` (its *Unique Identifier*)
/// and opens only what that key sealed. `envelope` receives it. The sealed data
/// keeps the text of the identifier, so a *Name* or a place in a batch does not
/// seal: `kmip_envelope_seal` says so.
///
/// # Safety
/// `key` is an identifier; `envelope` a place for a pointer; `error` null or a
/// place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_new(
    key: *const kmip_id,
    envelope: *mut *mut kmip_envelope,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(envelope)?;
        let key = given_id(key, "key")?;
        let kept = KeptId::new(&key)?;
        hand_over(envelope, kmip_envelope(Envelope::new(key), kept))
    })
}

/// Frees an envelope, erasing the data keys it kept. Null is accepted.
///
/// # Safety
/// `envelope` is null or an envelope this library returned, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_free(envelope: *mut kmip_envelope) {
    guard_void(|| {
        if !envelope.is_null() {
            // SAFETY: the caller's promise.
            drop(unsafe { Box::from_raw(envelope) });
        }
    })
}

/// The *Unique Identifier* of the KMS key the envelope seals with, as
/// `kmip_envelope_new` was given it: lent, valid until the envelope is freed.
/// Null for null.
///
/// # Safety
/// `envelope` is null or an envelope of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_key(envelope: *const kmip_envelope) -> *const kmip_id {
    guard_value(ptr::null(), || {
        // SAFETY: the caller's promise.
        unsafe { envelope.as_ref() }.map_or(ptr::null(), |held| held.1.lent())
    })
}

/// Shared: many threads seal and open with one envelope at once.
pub(crate) fn envelope<'a>(envelope: *mut kmip_envelope) -> Result<&'a kmip_envelope, Failure> {
    // SAFETY: null or an envelope this library returned (kmipkit.h).
    unsafe { envelope.as_ref() }.ok_or_else(|| Failure::argument("envelope is required"))
}

/// Changes the envelope with `change`.
fn set(
    pointer: *mut kmip_envelope,
    change: impl FnOnce(Envelope) -> Envelope,
) -> Result<(), Failure> {
    // SAFETY: null or an envelope this library returned, and no other call
    // uses it while a setting changes (kmipkit.h).
    let held =
        unsafe { pointer.as_mut() }.ok_or_else(|| Failure::argument("envelope is required"))?;
    let old = std::mem::replace(&mut held.0, Envelope::new(String::new()));
    held.0 = change(old);
    Ok(())
}

/// Also opens (and rewraps) data sealed with the KMS key `key`: an older
/// key, after a rotation. The identifier written in sealed data is not
/// trusted: an envelope opens only with the keys it was told.
///
/// # Safety
/// `envelope` is an envelope of this library; `key` an identifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_accept(
    envelope: *mut kmip_envelope,
    key: *const kmip_id,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let key = given_id(key, "key")?;
        set(envelope, |envelope| envelope.accept(key))
    })
}

/// Opens data sealed with any KMS key the client may use. Off by default:
/// whoever can write sealed data then chooses the key it is opened with.
///
/// # Safety
/// `envelope` is an envelope of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_accept_any_key(
    envelope: *mut kmip_envelope,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || set(envelope, Envelope::accept_any_key))
}

/// The suite of what it seals: 1, the default, which every library since 1.1.0
/// opens, or 2, which needs 1.5.0 to open. In 2 the nonces of AES-GCM are made
/// inside OpenSSL's provider and the keys are derived with SP 800-108: for a
/// program that must use approved services (docs/fips.md). It takes 12 bytes
/// more for each segment. Any other number makes sealing fail. Opening reads
/// the suite from the data, and rewrapping keeps it.
///
/// # Safety
/// `envelope` is an envelope of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_set_suite(
    envelope: *mut kmip_envelope,
    suite: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || set(envelope, |envelope| envelope.suite(suite)))
}

/// The size of the segments of what it seals, from 16 bytes to 16 MiB; 64
/// KiB by default. A size out of those bounds makes sealing fail.
///
/// # Safety
/// `envelope` is an envelope of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_set_segment_size(
    envelope: *mut kmip_envelope,
    size: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        set(envelope, |envelope| envelope.segment_size(size))
    })
}

/// Seals up to `messages` messages with one data key, for at most
/// `time_ms` milliseconds and up to the bytes of
/// `kmip_envelope_set_reuse_data_key_bytes`. Off by default; zero for either
/// turns it off, and more than 2^32 messages count as 2^32. A KMS key revoked
/// still seals until the time passes, or `kmip_envelope_clear_data_keys`.
/// docs/envelope.md says what it costs in safety.
///
/// # Safety
/// `envelope` is an envelope of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_set_reuse_data_key(
    envelope: *mut kmip_envelope,
    messages: u64,
    time_ms: u64,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        set(envelope, |envelope| {
            envelope.reuse_data_key(messages, Duration::from_millis(time_ms))
        })
    })
}

/// How many bytes of data a data key reused by
/// `kmip_envelope_set_reuse_data_key` seals: 1 GiB by default, and more than
/// 1 TiB (2^40) counts as 1 TiB. A message that would pass it gets a new data
/// key; the size of a stream counts at its end. Zero turns the reuse off.
///
/// # Safety
/// `envelope` is an envelope of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_set_reuse_data_key_bytes(
    envelope: *mut kmip_envelope,
    bytes: u64,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        set(envelope, |envelope| envelope.reuse_data_key_bytes(bytes))
    })
}

/// Keeps up to `entries` data keys the KMS opened, each for at most
/// `time_ms` milliseconds. Off by default; zero for either turns it off. A
/// KMS key revoked, or a permission withdrawn, still opens until the time
/// passes, or `kmip_envelope_clear_data_keys`; and the keys kept open for
/// every client the envelope is used with. docs/envelope.md says what it
/// costs in safety.
///
/// # Safety
/// `envelope` is an envelope of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_set_cache_data_keys(
    envelope: *mut kmip_envelope,
    entries: usize,
    time_ms: u64,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        set(envelope, |envelope| {
            envelope.cache_data_keys(entries, Duration::from_millis(time_ms))
        })
    })
}

/// Erases the data keys the envelope kept to seal and to open with, those
/// of calls in course too: the next message of each kind asks the KMS. For
/// when the KMS key was revoked or a permission withdrawn. Unlike a setting,
/// it may be called while other threads use the envelope.
///
/// # Safety
/// `envelope` is an envelope of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_clear_data_keys(
    envelope_pointer: *mut kmip_envelope,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        envelope(envelope_pointer)?.0.clear_data_keys();
        Ok(())
    })
}

/// The bytes `data` points to; empty if `len` is 0, even with a null pointer.
///
/// # Safety
/// `data` is null or points to `len` bytes.
pub(crate) unsafe fn lent<'a>(
    data: *const u8,
    len: usize,
    name: &str,
) -> Result<&'a [u8], Failure> {
    let bytes = kmip_bytes { data, len };
    match len {
        0 => Ok(&[]),
        _ if data.is_null() => Err(Failure::argument(format!("{name} is required"))),
        // SAFETY: the caller's promise.
        _ => Ok(unsafe { bytes.lent() }
            .map_err(|failure| failure.at(name))?
            .unwrap_or_default()),
    }
}

/// Seals the `data_len` bytes of `data`, bound to the `context_len` bytes
/// of `context` (not stored; the same are needed to open), with one
/// *Encrypt* of `client`. `sealed` receives the sealed data.
///
/// # Safety
/// `envelope` and `client` are of this library; `data` and `context` null
/// (with a length of 0) or as long as their length says; `sealed` a
/// buffer of the caller (`KMIP_BUFFER_INIT`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_seal(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    data: *const u8,
    data_len: usize,
    context: *const u8,
    context_len: usize,
    sealed: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let (data, context) = unsafe {
            (
                lent(data, data_len, "data")?,
                lent(context, context_len, "context")?,
            )
        };
        // SAFETY: null or a buffer of the caller.
        unsafe { kmip_buffer::check(sealed) }.map_err(|failure| failure.at("sealed"))?;
        let made = envelope.0.seal(client, data, context)?;
        // SAFETY: the caller's buffer.
        unsafe { kmip_buffer::give(sealed, made) }
    })
}

/// Opens the `sealed_len` bytes of `sealed`, which must have been sealed
/// with the same context, with one *Decrypt* of `client` (none if the data
/// key is in the cache). `opened` receives the data, erased when it is
/// freed. Data that was changed, or a context or key that is another, fail
/// with `KMIP_STATUS_INTEGRITY`.
///
/// # Safety
/// As `kmip_envelope_seal`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_open(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    sealed: *const u8,
    sealed_len: usize,
    context: *const u8,
    context_len: usize,
    opened: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let (sealed, context) = unsafe {
            (
                lent(sealed, sealed_len, "sealed")?,
                lent(context, context_len, "context")?,
            )
        };
        // SAFETY: null or a buffer of the caller.
        unsafe { kmip_buffer::check(opened) }.map_err(|failure| failure.at("opened"))?;
        let made = envelope.0.open(client, sealed, context)?;
        // SAFETY: the caller's buffer.
        unsafe { kmip_buffer::give(opened, made.to_vec()) }
    })
}

/// The same sealed data for the KMS key `new_key`: only its key part
/// changes, the data is copied. Its key must be one the envelope accepts.
///
/// # Safety
/// As `kmip_envelope_seal`; `new_key` an identifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_rewrap(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    sealed: *const u8,
    sealed_len: usize,
    new_key: *const kmip_id,
    rewrapped: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let sealed = unsafe { lent(sealed, sealed_len, "sealed") }?;
        let new_key = given_id(new_key, "new_key")?;
        // SAFETY: null or a buffer of the caller.
        unsafe { kmip_buffer::check(rewrapped) }.map_err(|failure| failure.at("rewrapped"))?;
        let made = envelope.0.rewrap(client, sealed, new_key)?;
        // SAFETY: the caller's buffer.
        unsafe { kmip_buffer::give(rewrapped, made) }
    })
}

/// A stream of the caller, read through its function.
struct Reader(
    unsafe extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> i32,
    *mut c_void,
);

impl io::Read for Reader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut read = 0;
        // SAFETY: the function and its context are the caller's (kmipkit.h);
        // the buffer is writable for its length.
        let failed = unsafe { (self.0)(self.1, buffer.as_mut_ptr(), buffer.len(), &mut read) };
        match failed {
            0 if read <= buffer.len() => Ok(read),
            0 => Err(io::Error::other(
                "the read function said it read more than it was given",
            )),
            code => Err(io::Error::other(format!(
                "the read function failed ({code})"
            ))),
        }
    }
}

/// A stream of the caller, written through its function.
struct Writer(
    unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32,
    *mut c_void,
);

impl io::Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // SAFETY: as `Reader::read`.
        match unsafe { (self.0)(self.1, bytes.as_ptr(), bytes.len()) } {
            0 => Ok(bytes.len()),
            code => Err(io::Error::other(format!(
                "the write function failed ({code})"
            ))),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn streams(
    read: kmip_read_function,
    reader: *mut c_void,
    write: kmip_write_function,
    writer: *mut c_void,
) -> Result<(Reader, Writer), Failure> {
    let read = read.ok_or_else(|| Failure::argument("read is required"))?;
    let write = write.ok_or_else(|| Failure::argument("write is required"))?;
    Ok((Reader(read, reader), Writer(write, writer)))
}

/// Seals what `read` gives until its end, a segment at a time, and gives
/// it to `write`. Each function is called on this thread only, with its
/// context, during this call.
///
/// # Safety
/// `envelope` and `client` are of this library; the functions and their
/// contexts as the types say; `context` as in `kmip_envelope_seal`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_seal_stream(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    read: kmip_read_function,
    reader: *mut c_void,
    write: kmip_write_function,
    writer: *mut c_void,
    context: *const u8,
    context_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let context = unsafe { lent(context, context_len, "context") }?;
        let (reader, writer) = streams(read, reader, write, writer)?;
        Ok(envelope.0.seal_stream(client, reader, writer, context)?)
    })
}

/// Opens what `read` gives, a segment at a time, and gives the data to
/// `write`. **Bytes are written before the end is verified**: if this
/// fails, the caller must discard everything `write` was given.
/// `kmip_envelope_open_file` does it for files.
///
/// # Safety
/// As `kmip_envelope_seal_stream`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_open_stream(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    read: kmip_read_function,
    reader: *mut c_void,
    write: kmip_write_function,
    writer: *mut c_void,
    context: *const u8,
    context_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let context = unsafe { lent(context, context_len, "context") }?;
        let (reader, writer) = streams(read, reader, write, writer)?;
        Ok(envelope.0.open_stream(client, reader, writer, context)?)
    })
}

/// The two paths of a call on files.
///
/// # Safety
/// Both are C text.
unsafe fn paths(source: *const c_char, target: *const c_char) -> Result<(String, String), Failure> {
    // SAFETY: the caller's promise.
    let source = unsafe { required_text(source) }.map_err(|failure| failure.at("source"))?;
    let target = unsafe { required_text(target) }.map_err(|failure| failure.at("target"))?;
    Ok((source, target))
}

/// Seals the file `source` into the file `target`, written to a new file
/// beside it and renamed at the end: whole or not at all. If all that fails is
/// to write that rename to the disk (Unix), the error says that `target` was
/// replaced.
///
/// # Safety
/// `envelope` and `client` are of this library; `source` and `target` C
/// text; `context` as in `kmip_envelope_seal`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_seal_file(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    source: *const c_char,
    target: *const c_char,
    context: *const u8,
    context_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let context = unsafe { lent(context, context_len, "context") }?;
        let (source, target) = unsafe { paths(source, target) }?;
        Ok(envelope.0.seal_file(client, source, target, context)?)
    })
}

/// Opens the file `source` into the file `target`. The data is written to
/// a new file beside `target` that only its owner may read (on Unix), and
/// renamed to `target` only once the last segment is verified: a failure
/// leaves `target` as it was and removes what was written, but for the one
/// after the rename, whose error says that `target` was replaced.
///
/// # Safety
/// As `kmip_envelope_seal_file`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_open_file(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    source: *const c_char,
    target: *const c_char,
    context: *const u8,
    context_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let context = unsafe { lent(context, context_len, "context") }?;
        let (source, target) = unsafe { paths(source, target) }?;
        Ok(envelope.0.open_file(client, source, target, context)?)
    })
}

/// `kmip_envelope_rewrap` of the file `source` into the file `target`
/// (which may be `source`), written whole or not at all. An error after the
/// rename says that `target` was replaced. A `target` that is a link to another
/// file is an error, and so is a `source` that is not a regular file.
///
/// # Safety
/// As `kmip_envelope_seal_file`; `new_key` an identifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_rewrap_file(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    source: *const c_char,
    target: *const c_char,
    new_key: *const kmip_id,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let (source, target) = unsafe { paths(source, target) }?;
        let new_key = given_id(new_key, "new_key")?;
        Ok(envelope.0.rewrap_file(client, source, target, new_key)?)
    })
}

/// What `kmip_envelope_rewrap_files` did: how many files it rewrapped, how
/// many were already done, and each that failed with its error. Freed with
/// `kmip_rewrap_report_free`.
pub struct kmip_rewrap_report {
    rewrapped: usize,
    already: usize,
    failed: Vec<(CString, kmip_error)>,
}

/// Moves the `count` sealed files of `files` to the envelope's key, in
/// place (`Envelope::rewrap_files` in Rust): a file already under it is
/// left alone, any other is rewrapped, so its key must be one the envelope
/// accepts. The header of each file is read, every time, so a run that was
/// stopped goes on where it was when it is run again. A file that fails is
/// in the report with its error and the others go on; the call itself fails
/// only for its arguments. A path given twice is done, and counted, once.
/// `report` receives the report.
///
/// # Safety
/// `envelope` and `client` are of this library; `files` holds `count` C
/// texts (null if `count` is 0); `report` a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_rewrap_files(
    envelope_pointer: *mut kmip_envelope,
    client: *mut kmip_client,
    files: *const *const c_char,
    count: usize,
    report: *mut *mut kmip_rewrap_report,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let envelope = envelope(envelope_pointer)?;
        // SAFETY: the caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        if files.is_null() && count != 0 {
            return Err(Failure::argument("files is required"));
        }
        let list = kmip_list {
            items: files,
            count,
        };
        // SAFETY: the caller gave `count` texts (kmipkit.h).
        let files = unsafe { list.values() }?
            .iter()
            // SAFETY: each is C text.
            .map(|text| unsafe { required_text(*text) })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|failure| failure.at("files"))?;
        // Before any file changes: a program that has nowhere to receive the
        // report would not know which.
        place_for(report)?;
        let done = envelope.0.rewrap_files(client, &files);
        hand_over(
            report,
            kmip_rewrap_report {
                rewrapped: done.rewrapped,
                already: done.already,
                failed: done
                    .failed
                    .iter()
                    .map(|(path, error)| {
                        (
                            memory::c_string(&path.to_string_lossy()),
                            kmip_error::of(error),
                        )
                    })
                    .collect(),
            },
        )
    })
}

/// A report of the caller: null, or one the library gave.
fn report_of<'a>(report: *const kmip_rewrap_report) -> Option<&'a kmip_rewrap_report> {
    // SAFETY: null or a report of this library, not freed (kmipkit.h).
    unsafe { report.as_ref() }
}

/// How many files the run rewrapped; 0 for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_rewrap_report_rewrapped(report: *const kmip_rewrap_report) -> usize {
    guard_value(0, || report_of(report).map_or(0, |r| r.rewrapped))
}

/// How many files were already under the envelope's key; 0 for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_rewrap_report_already(report: *const kmip_rewrap_report) -> usize {
    guard_value(0, || report_of(report).map_or(0, |r| r.already))
}

/// How many files failed; they were left as they were, unless the error says
/// that the file was replaced. 0 for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_rewrap_report_failed_count(
    report: *const kmip_rewrap_report,
) -> usize {
    guard_value(0, || report_of(report).map_or(0, |r| r.failed.len()))
}

/// The path of the failed file at `index` (from 0), lent with the report;
/// null beyond the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_rewrap_report_failed_path(
    report: *const kmip_rewrap_report,
    index: usize,
) -> *const c_char {
    guard_value(ptr::null(), || {
        report_of(report)
            .and_then(|r| r.failed.get(index))
            .map_or(ptr::null(), |(path, _)| path.as_ptr())
    })
}

/// The error of the failed file at `index` (from 0), lent with the report:
/// read it with `kmip_error_status`, `kmip_error_message` and the others,
/// never free it. Null beyond the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_rewrap_report_failed_error(
    report: *const kmip_rewrap_report,
    index: usize,
) -> *const kmip_error {
    guard_value(ptr::null(), || {
        report_of(report)
            .and_then(|r| r.failed.get(index))
            .map_or(ptr::null(), |(_, error)| ptr::from_ref(error))
    })
}

/// Frees a report and everything it lent. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_rewrap_report_free(report: *mut kmip_rewrap_report) {
    guard_void(|| {
        if !report.is_null() {
            // SAFETY: a report this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(report) });
        }
    })
}

/// What sealed data says of itself, read without the KMS
/// (`kmip_envelope_info`). Freed with `kmip_sealed_info_free`.
#[repr(C)]
pub struct kmip_sealed_info {
    /// The *Unique Identifier* of the KMS key it names: not authenticated
    /// until the data is opened.
    pub key: *mut c_char,
    /// The size of its segments.
    pub segment_size: u32,
    /// The size of its header.
    pub header_size: u64,
    /// Its size, header included.
    pub sealed_size: u64,
    /// The size of the data once opened.
    pub plaintext_size: u64,
}

fn give_info(out: *mut *mut kmip_sealed_info, info: Info) -> Result<(), Failure> {
    hand_over(
        out,
        kmip_sealed_info {
            key: owned_text(&info.key),
            segment_size: info.segment_size,
            header_size: info.header_size,
            sealed_size: info.sealed_size,
            plaintext_size: info.plaintext_size,
        },
    )
}

/// What the `sealed_len` bytes of `sealed` say of themselves: the KMS key
/// and the sizes, without the KMS. Data that is not sealed data fails with
/// `KMIP_STATUS_INTEGRITY`.
///
/// # Safety
/// `sealed` is as long as `sealed_len` says; `info` a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_info(
    sealed: *const u8,
    sealed_len: usize,
    info: *mut *mut kmip_sealed_info,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(info)?;
        // SAFETY: the caller's promise.
        let sealed = unsafe { lent(sealed, sealed_len, "sealed") }?;
        give_info(info, envelope::info(sealed)?)
    })
}

/// `kmip_envelope_info` of the file `path`.
///
/// # Safety
/// `path` is C text; `info` a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_envelope_info_file(
    path: *const c_char,
    info: *mut *mut kmip_sealed_info,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(info)?;
        // SAFETY: the caller's promise.
        let path = unsafe { required_text(path) }.map_err(|failure| failure.at("path"))?;
        give_info(info, envelope::info_file(path)?)
    })
}

/// Frees what `kmip_envelope_info` gave. Null is accepted.
///
/// # Safety
/// `info` is null or what `kmip_envelope_info` gave, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_sealed_info_free(info: *mut kmip_sealed_info) {
    guard_void(|| {
        if !info.is_null() {
            // SAFETY: the caller's promise; the key is the library's text.
            let info = unsafe { Box::from_raw(info) };
            unsafe { crate::memory::kmip_string_free(info.key) };
        }
    })
}
