//! Batches: several operations in one message.
//!
//! A batch is a handle because its content is not known beforehand: the
//! requests are added one by one, each with the structure of its operation,
//! and each gives a receipt to ask for its result once the batch is sent.

use std::ffi::c_void;

use kmipkit::client::{Batch, BatchResults, Receipt, Settings};
use kmipkit::protocol::operations::{Operation, Response};
use kmipkit::spec::{AsynchronousIndicator, BatchErrorContinuationOption, Enumeration};
use kmipkit::{Client, Error};

use crate::client::kmip_client;
use crate::convert::Context;
use crate::memory::kmip_bytes;
use crate::operations::{self, Structure, Visitor, kmip_call};
use crate::status::{Failure, guard, guard_value, guard_void, kmip_error, kmip_status};

/// A request waiting in a batch.
pub(crate) trait Waiting: Send + Sync {
    /// Adds itself to the real batch, ephemeral if asked, and says how to
    /// read its result.
    fn add(&self, batch: &mut Batch<'_>, ephemeral: bool) -> Result<Box<dyn Outcome>, Error>;

    /// The same for a batch of the asynchronous client.
    #[cfg(feature = "async")]
    fn add_async(
        &self,
        batch: &mut Batch<'_, kmipkit::aio::Client>,
        ephemeral: bool,
    ) -> Result<Box<dyn Outcome>, Error>;
}

/// How to read the result of one request of a batch that was sent.
pub(crate) trait Outcome: Send {
    /// The operation it was.
    fn operation(&self) -> u32;

    /// Fills the response structure of that operation.
    fn give(
        &self,
        results: &BatchResults,
        response: *mut c_void,
        context: Context,
    ) -> Result<(), Failure>;
}

struct Request<Rq: Structure, Rs> {
    request: Rq::Rust,
    response: std::marker::PhantomData<fn() -> Rs>,
}

struct Result_<O: Operation, Rs> {
    receipt: Receipt<O>,
    response: std::marker::PhantomData<fn() -> Rs>,
}

impl<Rq, Rs> Waiting for Request<Rq, Rs>
where
    Rq: Structure,
    Rs: Structure,
    Rq::Rust: Operation<Response = Rs::Rust>,
    Rs::Rust: Response,
{
    fn add(&self, batch: &mut Batch<'_>, ephemeral: bool) -> Result<Box<dyn Outcome>, Error> {
        let receipt = batch.add(&self.request)?;
        if ephemeral {
            batch.ephemeral(&receipt)?;
        }
        Ok(Box::new(Result_::<Rq::Rust, Rs> {
            receipt,
            response: std::marker::PhantomData,
        }))
    }

    #[cfg(feature = "async")]
    fn add_async(
        &self,
        batch: &mut Batch<'_, kmipkit::aio::Client>,
        ephemeral: bool,
    ) -> Result<Box<dyn Outcome>, Error> {
        let receipt = batch.add(&self.request)?;
        if ephemeral {
            batch.ephemeral(&receipt)?;
        }
        Ok(Box::new(Result_::<Rq::Rust, Rs> {
            receipt,
            response: std::marker::PhantomData,
        }))
    }
}

impl<O, Rs> Outcome for Result_<O, Rs>
where
    O: Operation<Response = Rs::Rust> + Send + 'static,
    Rs: Structure,
    Rs::Rust: Response,
{
    fn operation(&self) -> u32 {
        O::OPERATION.value()
    }

    fn give(
        &self,
        results: &BatchResults,
        response: *mut c_void,
        context: Context,
    ) -> Result<(), Failure> {
        let result = results.get(&self.receipt)?;
        // SAFETY: `kmip_batch_get` checked that the structure is the one of
        // this operation as far as C lets it: by the number the caller gave.
        unsafe { operations::give::<Rs>(response, &result, context) }
    }
}

/// A batch being filled. It belongs to the client it was made for, which
/// must outlive it and is not to be used until the batch is sent or freed.
pub struct kmip_batch {
    /// Null in a batch made for an asynchronous pool.
    pub(crate) client: *mut kmip_client,
    pub(crate) context: Context,
    pub(crate) waiting: Vec<Box<dyn Waiting>>,
    /// The receipts of the requests `kmip_batch_set_ephemeral` marked.
    pub(crate) ephemeral: std::collections::BTreeSet<usize>,
    pub(crate) on_error: Option<BatchErrorContinuationOption>,
    pub(crate) asynchronous: Option<AsynchronousIndicator>,
    /// How the message is written and read, before the connection's.
    pub(crate) settings: Settings,
    /// `kmip_call.exchange_timeout_ms`, read.
    pub(crate) timeout: Option<Option<std::time::Duration>>,
    /// `kmip_call.client_correlation_value`, read.
    pub(crate) client_correlation_value: Option<String>,
}

impl kmip_batch {
    pub(crate) fn new(client: *mut kmip_client, context: Context) -> kmip_batch {
        kmip_batch {
            client,
            context,
            waiting: Vec::new(),
            ephemeral: std::collections::BTreeSet::new(),
            on_error: None,
            asynchronous: None,
            settings: Settings::new(),
            timeout: None,
            client_correlation_value: None,
        }
    }
}

/// The results of a batch that was sent.
pub struct kmip_batch_results {
    pub(crate) results: BatchResults,
    pub(crate) outcomes: Vec<Box<dyn Outcome>>,
    pub(crate) context: Context,
}

pub(crate) fn batch<'a>(batch: *mut kmip_batch) -> Result<&'a mut kmip_batch, Failure> {
    // SAFETY: null or a batch this library returned (kmipkit.h).
    unsafe { batch.as_mut() }.ok_or_else(|| Failure::argument("batch is required"))
}

fn client_of<'a>(batch: &kmip_batch) -> Result<&'a mut Client, Failure> {
    if batch.client.is_null() {
        return Err(Failure::argument(
            "the batch was made for an asynchronous pool: send it with kmip_async_batch_send",
        ));
    }
    // SAFETY: the client the batch was made for, alive (kmipkit.h).
    unsafe { kmip_client::of(batch.client) }
}

/// An empty batch for `client`, to free with `kmip_batch_free` (also after
/// sending it). Null if `client` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_new(client: *mut kmip_client) -> *mut kmip_batch {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: null or a client of the caller (kmipkit.h).
        let Ok(version) = (unsafe { kmip_client::of(client) }).map(|client| client.version())
        else {
            return std::ptr::null_mut();
        };
        Box::into_raw(Box::new(kmip_batch::new(client, Context { version })))
    })
}

/// Frees a batch. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_free(batch: *mut kmip_batch) {
    guard_void(|| {
        if !batch.is_null() {
            // SAFETY: a batch this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(batch) });
        }
    })
}

/// What the server does with the rest of the batch when an operation fails
/// (`KMIP_BATCH_ERROR_CONTINUATION_OPTION_*`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_error_continuation(
    batch_pointer: *mut kmip_batch,
    option: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let option = BatchErrorContinuationOption::from_value(option).ok_or_else(|| {
            Failure::argument("not one of KMIP_BATCH_ERROR_CONTINUATION_OPTION_*")
        })?;
        batch(batch_pointer)?.on_error = Some(option);
        Ok(())
    })
}

/// Whether the server may answer later (`KMIP_ASYNCHRONOUS_INDICATOR_*`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_asynchronous(
    batch_pointer: *mut kmip_batch,
    indicator: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let indicator = AsynchronousIndicator::from_value(indicator)
            .ok_or_else(|| Failure::argument("not one of KMIP_ASYNCHRONOUS_INDICATOR_*"))?;
        batch(batch_pointer)?.asynchronous = Some(indicator);
        Ok(())
    })
}

/// Sends the batch as `call` says (from `KMIP_CALL_INIT`): its
/// `asynchronous`, as `kmip_batch_set_asynchronous`, and its settings
/// (`tag_names`, `mask_names`...), which come before those of the
/// connection for the message of the batch. A batch has no fields of a
/// vendor of its own nor values sent as given: `extensions` and
/// `values_as_given` must be empty.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_call(
    batch_pointer: *mut kmip_batch,
    call: *const kmip_call,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        // SAFETY: the caller's promise (kmipkit.h).
        let call: kmip_call = unsafe { crate::memory::sized(call) }?;
        if call.extensions.count != 0 || call.values_as_given {
            return Err(Failure::argument(
                "a batch has no extensions nor values_as_given: send a request that needs them on its \
                 own, with kmip_send_with or kmip_async_send_with",
            ));
        }
        // Everything is read before the batch changes.
        let settings = operations::settings_of(&call)?;
        // SAFETY: null or C text of the caller (kmipkit.h).
        let correlation = unsafe { crate::memory::text(call.client_correlation_value) }
            .map_err(|failure| failure.at("client_correlation_value"))?;
        if call.asynchronous != 0 {
            let indicator =
                AsynchronousIndicator::from_value(call.asynchronous).ok_or_else(|| {
                    Failure::argument("asynchronous: not one of KMIP_ASYNCHRONOUS_INDICATOR_*")
                })?;
            batch.asynchronous = Some(indicator);
        }
        batch.settings = settings.or(batch.settings);
        if let Some(timeout) = crate::client::wait(call.exchange_timeout_ms) {
            batch.timeout = Some(timeout);
        }
        if correlation.is_some() {
            batch.client_correlation_value = correlation;
        }
        Ok(())
    })
}

struct Add<'a> {
    batch: &'a mut kmip_batch,
    request: *const c_void,
    context: Context,
}

impl Visitor for Add<'_> {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        // SAFETY: the structure is the one of the operation (kmipkit.h).
        let request = unsafe { operations::request::<Rq>(self.request, self.context) }?;
        self.batch.waiting.push(Box::new(Request::<Rq, Rs> {
            request,
            response: std::marker::PhantomData,
        }));
        Ok(())
    }
}

/// Adds the operation `operation` with its request structure; `receipt`
/// receives what to give to `kmip_batch_get`. The typed
/// `kmip_batch_add_<operation>` functions of the header call this.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_add(
    batch_pointer: *mut kmip_batch,
    operation: u32,
    request: *const c_void,
    receipt: *mut usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        let context = batch.context;
        let index = batch.waiting.len();
        operations::dispatch(
            operation,
            Add {
                batch,
                request,
                context,
            },
        )??;
        if !receipt.is_null() {
            // SAFETY: the caller gave a place for one number.
            unsafe { receipt.write(index) };
        }
        Ok(())
    })
}

/// Asks the server not to return the *Data* output of the request with
/// receipt `receipt` (*Ephemeral*): what it makes stays on the server, for a
/// later request of the batch to name (`KMIP_DATA_OUTPUT_OF`). So a key can
/// be changed under encrypted data without the plaintext reaching the
/// program: *Decrypt* with the old key, ephemeral, then *Encrypt* with the
/// new one of the output of that *Decrypt*. Its response then has no data.
/// Fails if `receipt` is beyond the requests of this batch; a receipt of
/// another batch is not detected.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_ephemeral(
    batch_pointer: *mut kmip_batch,
    receipt: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        if receipt >= batch.waiting.len() {
            return Err(Failure::argument("the receipt is not of this batch"));
        }
        batch.ephemeral.insert(receipt);
        Ok(())
    })
}

/// Sends the batch and waits for the answer. `results` receives the
/// results, to free with `kmip_batch_results_free`; the batch is left empty.
/// `results` null is refused before anything is sent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_send(
    batch_pointer: *mut kmip_batch,
    results: *mut *mut kmip_batch_results,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        if results.is_null() {
            return Err(Failure::argument("results is required"));
        }
        let client = client_of(batch)?;
        let context = Context {
            version: client.version(),
        };
        let mut real = client.batch();
        if let Some(option) = batch.on_error {
            real = real.on_error(option);
        }
        if let Some(indicator) = batch.asynchronous {
            real = real.asynchronous(indicator);
        }
        real = real.settings(batch.settings);
        if let Some(timeout) = batch.timeout {
            real = real.timeout(timeout);
        }
        if let Some(value) = &batch.client_correlation_value {
            real = real.client_correlation_value(value);
        }
        let mut outcomes = Vec::with_capacity(batch.waiting.len());
        let ephemeral = std::mem::take(&mut batch.ephemeral);
        for (index, waiting) in batch.waiting.drain(..).enumerate() {
            outcomes.push(waiting.add(&mut real, ephemeral.contains(&index))?);
        }
        let sent = kmip_batch_results {
            results: real.send()?,
            outcomes,
            context,
        };
        // SAFETY: the caller gave a place for one pointer.
        unsafe { results.write(Box::into_raw(Box::new(sent))) };
        Ok(())
    })
}

fn results<'a>(results: *const kmip_batch_results) -> Result<&'a kmip_batch_results, Failure> {
    // SAFETY: null or results this library returned (kmipkit.h).
    unsafe { results.as_ref() }.ok_or_else(|| Failure::argument("results is required"))
}

/// The result of the request with receipt `receipt`, which was the
/// operation `operation`: fills its response structure, or fails as the
/// operation alone would have. The typed `kmip_batch_get_<operation>`
/// functions of the header call this. A receipt is the place of the request in
/// its batch: one of another batch is not detected.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_get(
    results_pointer: *const kmip_batch_results,
    receipt: usize,
    operation: u32,
    response: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let sent = results(results_pointer)?;
        let outcome = sent
            .outcomes
            .get(receipt)
            .ok_or_else(|| Failure::argument("the receipt is not of this batch"))?;
        if outcome.operation() != operation {
            return Err(Failure::argument(
                "the receipt is of another operation: the response structure would not match",
            ));
        }
        outcome.give(&sent.results, response, sent.context)
    })
}

/// How many requests the batch had.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_results_count(
    results_pointer: *const kmip_batch_results,
) -> usize {
    guard_value(0, || {
        results(results_pointer).map_or(0, |sent| sent.outcomes.len())
    })
}

/// The whole response message as it arrived in `encoding`
/// (`KMIP_ENCODING_*`); `data` is null if it did not arrive in that one.
/// The bytes belong to the results.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_results_raw(
    results_pointer: *const kmip_batch_results,
    encoding: u32,
) -> kmip_bytes {
    guard_value(kmip_bytes::NONE, || {
        let Ok(sent) = results(results_pointer) else {
            return kmip_bytes::NONE;
        };
        let raw = match encoding {
            crate::item::KMIP_ENCODING_TTLV => sent.results.raw_ttlv(),
            crate::item::KMIP_ENCODING_JSON => sent.results.raw_json(),
            crate::item::KMIP_ENCODING_XML => sent.results.raw_xml(),
            _ => return kmip_bytes::NONE,
        };
        if raw.is_empty() {
            kmip_bytes::NONE
        } else {
            kmip_bytes::of(raw.bytes())
        }
    })
}

/// Frees the results of a batch. What their response structures point to
/// is freed apart, with `kmip_response_free`. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_results_free(results: *mut kmip_batch_results) {
    guard_void(|| {
        if !results.is_null() {
            // SAFETY: results this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(results) });
        }
    })
}
