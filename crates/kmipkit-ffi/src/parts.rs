//! Data in several requests (`kmipkit::client::Parts`): `kmip_parts_new`, and what
//! adds to it and ends it.

use std::ffi::{c_char, c_void};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use kmipkit::client::{InParts, Machine};
use kmipkit::spec::{Enumeration, Operation};
use kmipkit::{Client, Error};

use crate::client::kmip_client;
use crate::convert::Context;
use crate::generated::{
    decrypt::{kmip_decrypt_request, kmip_decrypt_response},
    encrypt::{kmip_encrypt_request, kmip_encrypt_response},
    hash::{kmip_hash_request, kmip_hash_response},
    mac::{kmip_mac_request, kmip_mac_response},
    mac_verify::{kmip_mac_verify_request, kmip_mac_verify_response},
    sign::{kmip_sign_request, kmip_sign_response},
    signature_verify::{kmip_signature_verify_request, kmip_signature_verify_response},
};
use crate::memory::{self, kmip_buffer, kmip_bytes};
use crate::operations::{Structure, called, check_response, give, kmip_call};
use crate::status::{Failure, guard, guard_void, kmip_error, kmip_status};

/// The client that a stream uses, shared by both. Neither frees what is of the other, so
/// that either may go first.
pub(crate) type Lent = Arc<Lending>;

pub(crate) struct Lending {
    /// The stream takes more. Apart from the lock, which is also had by who frees them.
    open: AtomicBool,
    /// A part is under way.
    busy: AtomicBool,
    /// `None` once the client is freed.
    client: Mutex<Option<ClientPointer>>,
}

/// A client of the caller, there while it is in its cell: who frees it takes it out
/// before.
pub(crate) struct ClientPointer(*mut kmip_client);

// SAFETY: it is used only with its cell locked, by one thread at a time.
unsafe impl Send for ClientPointer {}

impl Lending {
    fn client(&self) -> MutexGuard<'_, Option<ClientPointer>> {
        self.client.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether a stream uses the client of this cell.
pub(crate) fn is_open(lent: &Lent) -> bool {
    lent.open.load(Ordering::SeqCst) || lent.busy.load(Ordering::SeqCst)
}

/// The stream has no client any more. Waits for a part that is under way.
pub(crate) fn close(lent: &Lent) {
    lent.open.store(false, Ordering::SeqCst);
    *lent.client() = None;
}

/// A part under way: unless it ends well, the stream takes no more.
struct UnderWay<'a> {
    lent: &'a Lending,
    well: bool,
}

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        if !self.well {
            self.lent.open.store(false, Ordering::SeqCst);
        }
        self.lent.busy.store(false, Ordering::SeqCst);
    }
}

/// Data that goes to the server in several requests: made by `kmip_parts_new`, and
/// freed with `kmip_parts_free`. Used by one thread at a time. From 2.0.0 on.
pub struct kmip_parts {
    stream: Box<dyn Stream>,
    lent: Lent,
    context: Context,
}

/// A stream of any of the operations.
pub(crate) trait Stream: Send {
    fn operation(&self) -> Operation;
    fn add(&mut self, client: &mut Client, data: &[u8]) -> Result<Vec<u8>, Error>;
    fn add_file(&mut self, client: &mut Client, path: &Path, size: usize) -> Result<(), Error>;
    /// # Safety
    /// `response` is a response of the operation that `check_response` looked at.
    unsafe fn finish(
        &mut self,
        client: &mut Client,
        response: *mut c_void,
        context: Context,
    ) -> Result<(), Failure>;
    fn ended(&self) -> bool;
    /// Takes nothing more.
    #[cfg(feature = "async")]
    fn close(&mut self);
    #[cfg(feature = "async")]
    fn add_async<'a>(
        &'a mut self,
        client: &'a mut kmipkit::aio::Client,
        data: &'a [u8],
    ) -> Doing<'a, Vec<u8>>;
    #[cfg(feature = "async")]
    fn add_file_async<'a>(
        &'a mut self,
        client: &'a mut kmipkit::aio::Client,
        path: &'a Path,
        size: usize,
    ) -> Doing<'a, ()>;
    /// The answer, as what gives it to the function of the program.
    #[cfg(feature = "async")]
    fn finish_async<'a>(&'a mut self, client: &'a mut kmipkit::aio::Client) -> Doing<'a, Giving>;
}

#[cfg(feature = "async")]
type Doing<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;
#[cfg(feature = "async")]
pub(crate) type Giving = Box<dyn FnOnce(crate::aio::Completed, Context) + Send>;

struct Of<O: InParts, Rs> {
    machine: Machine<O>,
    response: std::marker::PhantomData<fn() -> Rs>,
}

impl<O, Rs> Stream for Of<O, Rs>
where
    O: InParts + Send + Sync + 'static,
    O::Response: Send + 'static,
    O::Piece: Send,
    Rs: Structure<Rust = O::Response> + 'static,
{
    fn operation(&self) -> Operation {
        O::OPERATION
    }

    fn add(&mut self, client: &mut Client, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.machine.add_with(client, data).map(O::bytes)
    }

    fn add_file(&mut self, client: &mut Client, path: &Path, size: usize) -> Result<(), Error> {
        self.machine.add_file_with(client, path, size)
    }

    unsafe fn finish(
        &mut self,
        client: &mut Client,
        response: *mut c_void,
        context: Context,
    ) -> Result<(), Failure> {
        let answer = self.machine.finish_with(client)?;
        // SAFETY: the caller's promise.
        unsafe { give::<Rs>(response, &answer, context) }
    }

    fn ended(&self) -> bool {
        self.machine.ended()
    }

    #[cfg(feature = "async")]
    fn close(&mut self) {
        self.machine.close();
    }

    #[cfg(feature = "async")]
    fn add_async<'a>(
        &'a mut self,
        client: &'a mut kmipkit::aio::Client,
        data: &'a [u8],
    ) -> Doing<'a, Vec<u8>> {
        Box::pin(async { self.machine.add_async(client, data).await.map(O::bytes) })
    }

    #[cfg(feature = "async")]
    fn add_file_async<'a>(
        &'a mut self,
        client: &'a mut kmipkit::aio::Client,
        path: &'a Path,
        size: usize,
    ) -> Doing<'a, ()> {
        Box::pin(self.machine.add_file_async(client, path, size))
    }

    #[cfg(feature = "async")]
    fn finish_async<'a>(&'a mut self, client: &'a mut kmipkit::aio::Client) -> Doing<'a, Giving> {
        Box::pin(async {
            let answer = self.machine.finish_async(client).await?;
            let giving: Giving = Box::new(move |completion, context| {
                completion.complete::<Rs>(Ok(answer), context);
            });
            Ok(giving)
        })
    }
}

/// The stream of the request of an operation that takes data in parts.
///
/// # Safety
/// `request` and `call` as in `called`.
pub(crate) unsafe fn stream(
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    context: Context,
) -> Result<Box<dyn Stream>, Failure> {
    macro_rules! of {
        ($request:ty, $response:ty) => {{
            // SAFETY: the caller's promise.
            let (request, options) = unsafe { called::<$request>(request, call, context) }?;
            Ok(Box::new(Of::<_, $response> {
                machine: Machine::new(request, options)?,
                response: std::marker::PhantomData,
            }))
        }};
    }
    match Operation::from_value(operation) {
        Some(Operation::Encrypt) => of!(kmip_encrypt_request, kmip_encrypt_response),
        Some(Operation::Decrypt) => of!(kmip_decrypt_request, kmip_decrypt_response),
        Some(Operation::Sign) => of!(kmip_sign_request, kmip_sign_response),
        Some(Operation::SignatureVerify) => {
            of!(
                kmip_signature_verify_request,
                kmip_signature_verify_response
            )
        }
        Some(Operation::Mac) => of!(kmip_mac_request, kmip_mac_response),
        Some(Operation::MacVerify) => of!(kmip_mac_verify_request, kmip_mac_verify_response),
        Some(Operation::Hash) => of!(kmip_hash_request, kmip_hash_response),
        _ => Err(Failure::argument(
            "the operation does not take data in parts: they are Encrypt, Decrypt, Sign, \
             Signature Verify, MAC, MAC Verify and Hash",
        )),
    }
}

/// The operation of the parts of the caller.
///
/// # Safety
/// `parts` is null or parts of the caller, not in use by another thread.
unsafe fn operation_of(parts: *const kmip_parts) -> Result<Operation, Failure> {
    if parts.is_null() {
        return Err(Failure::argument("parts is required"));
    }
    // SAFETY: the caller's promise.
    Ok(unsafe { &(*parts).stream }.operation())
}

/// Does something with the client of the parts, which can send again if they end there.
///
/// # Safety
/// `parts` are parts of the caller, not in use by another thread.
unsafe fn with<T>(
    parts: *mut kmip_parts,
    body: impl FnOnce(&mut dyn Stream, &mut Client, Context) -> Result<T, Failure>,
) -> Result<T, Failure> {
    // SAFETY: the caller's promise. Each field apart: a function that the client calls
    // meanwhile may close the parts.
    let (lent, context) = unsafe { (Arc::clone(&(*parts).lent), (*parts).context) };
    let client = lent.client();
    // Before it looks at `open`: who closes them looks at the two the other way round, and
    // so one of the two threads sees the other.
    lent.busy.store(true, Ordering::SeqCst);
    let mut under_way = UnderWay {
        lent: &lent,
        well: false,
    };
    let Some(client) = client.as_ref().filter(|_| lent.open.load(Ordering::SeqCst)) else {
        return Err(Error::Closed.into());
    };
    // SAFETY: it is there while it is in the cell, which is locked.
    let client = unsafe { kmip_client::of_stream(client.0) }?;
    // SAFETY: as above.
    let stream = unsafe { &mut *(*parts).stream };
    let done = body(stream, client, context)?;
    under_way.well = !stream.ended();
    Ok(done)
}

/// Adds, and closes the parts if it did not go in: with the rest, the result would be of
/// other data.
///
/// # Safety
/// `parts` is null or parts of the caller, there when this begins: another thread may free
/// them before it ends.
unsafe fn closing_if_not<T>(
    parts: *const kmip_parts,
    add: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    // SAFETY: the caller's promise; only of this field.
    let lent = (!parts.is_null()).then(|| unsafe { Arc::clone(&(*parts).lent) });
    let done = add();
    if let (Err(_), Some(lent)) = (&done, lent) {
        lent.open.store(false, Ordering::SeqCst);
    }
    done
}

/// Sends the data of `request` in several requests, for what is not whole in memory:
/// `operation` is *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *MAC Verify* or
/// *Hash* (`KMIP_OPERATION_*`), and `request` its structure, whose `data`, if it has any,
/// is the first part. `call` may be null. Nothing is sent yet. `kmip_encrypt_parts` and
/// the like are this with the types of each.
///
/// ```c
/// kmip_parts *parts = NULL;
/// kmip_encrypt_parts(client, &request, NULL, &parts, &error);
/// while ((len = fread(block, 1, sizeof block, source)) > 0) {
///     kmip_buffer out = KMIP_BUFFER_INIT;
///     kmip_parts_add(parts, block, len, &out, &error);
///     fwrite(out.data, 1, out.len, target);
///     kmip_buffer_free(&out);
/// }
/// kmip_encrypt_response end = KMIP_ENCRYPT_RESPONSE_INIT;
/// kmip_encrypt_parts_finish(parts, &end, &error); // the rest, the IV and the tag
/// kmip_parts_free(parts);
/// ```
///
/// One part is always held back here, so what `kmip_parts_add` gave lacks the end until
/// it is finished. The parameters have to say the *Block Cipher Mode* of an *Encrypt* or
/// a *Decrypt*, for what comes back is checked: that there is a tag where there has to be
/// one, and how much came out. With GCM, CTR and the like it is as much as went in; an
/// *Encrypt* with CBC, ECB or PCBC gives no less than that, and a *Decrypt* at most a block
/// less, if its *Padding Method* is said and is not *Zeros*.
///
/// **Whatever cannot be added closes the parts**: if a function that adds fails, for any
/// reason, each later one fails too, and the data has to begin again. No part is sent again
/// by `retry_also`.
///
/// **Meanwhile the client sends nothing else**: a function that would fails with
/// `KMIP_STATUS_INVALID_ARGUMENT`. What sends nothing may be called. The client and the
/// parts are freed in any order: without its client the parts are closed. From 2.0.0 on.
///
/// Fails, and sends nothing, if the data cannot go in parts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parts_new(
    client: *mut kmip_client,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    parts: *mut *mut kmip_parts,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if parts.is_null() {
            return Err(Failure::argument("parts is required"));
        }
        // SAFETY: null or a client of the caller (kmipkit.h); refused if it has a stream.
        let version = unsafe { kmip_client::of(client) }?.version();
        let context = Context { version };
        // SAFETY: the caller's promises (kmipkit.h).
        let stream = unsafe { stream(operation, request, call, context) }?;
        let lent = Lent::new(Lending {
            open: AtomicBool::new(true),
            busy: AtomicBool::new(false),
            client: Mutex::new(Some(ClientPointer(client))),
        });
        // SAFETY: as above; and `parts` is a place of the caller.
        unsafe {
            kmip_client::lend(client, &lent);
            parts.write(Box::into_raw(Box::new(kmip_parts {
                stream,
                lent,
                context,
            })));
        }
        Ok(())
    })
}

/// Adds data, of any length. The part before leaves, and what the server gave for it
/// fills `out`, freed with `kmip_buffer_free`: often nothing, which is no sign of a
/// failure. Only an *Encrypt* gives something: for the others `out` may be null. A
/// *Decrypt* is refused: `kmip_decrypt_parts_add`. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parts_add(
    parts: *mut kmip_parts,
    data: *const u8,
    len: usize,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    guard(error, || unsafe {
        closing_if_not(parts, || add(parts, (data, len), out, false))
    })
}

/// `kmip_parts_add` of a *Decrypt*. **Nothing says yet that the plaintext is right**: a
/// server may give it before it looks at the tag, and if the end is refused all of it is
/// false. Without a tag (CBC, CTR) nothing ever says it. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_decrypt_parts_add(
    parts: *mut kmip_parts,
    data: *const u8,
    len: usize,
    unverified: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    guard(error, || unsafe {
        closing_if_not(parts, || add(parts, (data, len), unverified, true))
    })
}

/// Whether the function that adds is the one of the operation.
pub(crate) fn check_piece(operation: Operation, unverified: bool) -> Result<(), Failure> {
    if unverified == (operation == Operation::Decrypt) {
        return Ok(());
    }
    Err(Failure::argument(if unverified {
        "this function is of a Decrypt: for the others, the one of every operation adds"
    } else {
        "what a Decrypt gives is not verified: the function of a Decrypt adds its parts"
    }))
}

/// How many bytes go in each part of a file, if the operation takes files.
pub(crate) fn file_size(operation: Operation, part_size: usize) -> Result<usize, Failure> {
    if matches!(operation, Operation::Encrypt | Operation::Decrypt) {
        return Err(Failure::argument(
            "the ciphertext of a file needs its IV and its tag beside it: \
             kmip_envelope_seal_file keeps them together",
        ));
    }
    Ok(if part_size == 0 { 64 * 1024 } else { part_size })
}

/// # Safety
/// `parts` as in `of`; `data` points to so many bytes; `out` is null or a buffer of the
/// caller.
unsafe fn add(
    parts: *mut kmip_parts,
    (data, len): (*const u8, usize),
    out: *mut kmip_buffer,
    unverified: bool,
) -> Result<(), Failure> {
    // SAFETY: the caller's promises, for each.
    let operation = unsafe { operation_of(parts) }?;
    let data = unsafe { (kmip_bytes { data, len }).lent() }?.unwrap_or_default();
    check_piece(operation, unverified)?;
    let gives = matches!(operation, Operation::Encrypt | Operation::Decrypt);
    if gives || !out.is_null() {
        // SAFETY: as above.
        unsafe { kmip_buffer::check(out) }?;
    }
    // SAFETY: as above.
    let given = unsafe { with(parts, |stream, client, _| Ok(stream.add(client, data)?)) }?;
    if out.is_null() {
        return Ok(());
    }
    // SAFETY: as above.
    unsafe { kmip_buffer::give(out, given) }
}

/// Adds a file, from its beginning to its end, in parts of `part_size` bytes (from 16 to
/// 16 MiB; 0: 64 KiB); then `kmip_parts_finish`. Not for an *Encrypt* or a *Decrypt*, which
/// are refused: `kmip_envelope_seal_file` is for files. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parts_add_file(
    parts: *mut kmip_parts,
    path: *const c_char,
    part_size: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let add = || {
            // SAFETY: the caller's promises (kmipkit.h), for each.
            let operation = unsafe { operation_of(parts) }?;
            let path = unsafe { memory::text(path) }.map_err(|failure| failure.at("path"))?;
            let path = path.ok_or_else(|| Failure::argument("path is required"))?;
            let size = file_size(operation, part_size)?;
            let add = |stream: &mut dyn Stream, client: &mut Client, _| {
                Ok(stream.add_file(client, Path::new(&path), size)?)
            };
            // SAFETY: as above.
            unsafe { with(parts, add) }
        };
        // SAFETY: as above.
        unsafe { closing_if_not(parts, add) }
    })
}

/// Sends the last part, and fills `response`, that of the operation from its `_INIT`
/// macro, freed with `kmip_response_free`: what was left of the output, and the tag and
/// the IV, the signature, the MAC, the digest or whether it is valid. Those are never
/// missing: if the server gives none, it is an error. The parts are closed after it,
/// whatever its end, and are freed all the same. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parts_finish(
    parts: *mut kmip_parts,
    response: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises (kmipkit.h), for each.
        unsafe { operation_of(parts) }?;
        unsafe { check_response(response) }?;
        let end = |stream: &mut dyn Stream, client: &mut Client, context| {
            // SAFETY: looked at above.
            unsafe { stream.finish(client, response, context) }
        };
        // SAFETY: as above.
        unsafe { with(parts, end) }
    })
}

/// The parts take nothing more, and the client can send again: for a program that had to
/// add something and could not. After it, to add or to finish is an error. They are freed all
/// the same. Null is accepted. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parts_close(parts: *const kmip_parts) {
    guard_void(|| {
        // SAFETY: null, or parts of the caller (kmipkit.h).
        let closed = || Err::<(), _>(Failure::Library(Error::Closed));
        // SAFETY: as above.
        let _ = unsafe { closing_if_not(parts, closed) };
    })
}

/// Frees the parts, finished or not, before or after their client, which can send again.
/// Null is accepted. From 2.0.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parts_free(parts: *mut kmip_parts) {
    guard_void(|| {
        if !parts.is_null() {
            // SAFETY: parts this library returned, freed once (kmipkit.h).
            let parts = unsafe { Box::from_raw(parts) };
            close(&parts.lent);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Who frees parts that ended has the lock for a moment, on another thread: their
    /// client is free all the same.
    #[test]
    fn a_client_is_free_while_its_finished_parts_are_freed() {
        let lent = Lent::new(Lending {
            open: AtomicBool::new(true),
            busy: AtomicBool::new(false),
            client: Mutex::new(None),
        });
        assert!(is_open(&lent));
        close(&lent);
        let freeing = lent.client();
        assert!(!is_open(&lent));
        drop(freeing);
    }
}
