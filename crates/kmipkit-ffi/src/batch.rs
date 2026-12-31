//! Batches: several operations in one message.
//!
//! A batch is a handle because its content is not known beforehand: the
//! requests are added one by one, each with the structure of its operation,
//! and each gives a receipt to ask for its result once the batch is sent.

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use kmipkit::client::{BatchResults, Receipt, Requests};
use kmipkit::protocol::message::MessageExtension;
use kmipkit::protocol::operations::{Operation, Response};
use kmipkit::spec::{AsynchronousIndicator, BatchErrorContinuationOption, Enumeration, Tag};
use kmipkit::ttlv::Ttlv;
use kmipkit::{Client, Error};

use crate::client::kmip_client;
use crate::convert::Context;
use crate::item::kmip_item;
use crate::memory::kmip_bytes;
use crate::operations::{self, Structure, Visitor, kmip_call};
use crate::status::{Failure, guard, guard_value, guard_void, kmip_error, kmip_status};

/// One request of a batch: what may be said of it while it waits, and how to
/// read its result once it was sent.
pub(crate) trait Outcome: Send {
    /// The operation it was.
    fn operation(&self) -> u32;

    /// `kmip_batch_set_ephemeral`.
    fn set_ephemeral(&self, requests: &mut Requests) -> Result<(), Error>;

    /// `kmip_batch_set_extensions`.
    fn add_extensions(&self, requests: &mut Requests, fields: Vec<Ttlv>) -> Result<(), Error>;

    /// `kmip_batch_set_message_extensions`.
    fn add_message_extensions(
        &self,
        requests: &mut Requests,
        extensions: Vec<MessageExtension>,
    ) -> Result<(), Error>;

    /// Fills the response structure of that operation.
    fn give(
        &self,
        results: &BatchResults,
        response: *mut c_void,
        context: Context,
    ) -> Result<(), Failure>;

    /// The payload of the response as the server sent it.
    fn payload(&self, results: &BatchResults) -> Result<Ttlv, Failure>;
}

struct Result_<O: Operation, Rs> {
    receipt: Receipt<O>,
    response: std::marker::PhantomData<fn() -> Rs>,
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

    fn set_ephemeral(&self, requests: &mut Requests) -> Result<(), Error> {
        requests.ephemeral(&self.receipt)
    }

    fn add_extensions(&self, requests: &mut Requests, fields: Vec<Ttlv>) -> Result<(), Error> {
        requests.extensions(&self.receipt, fields)
    }

    fn add_message_extensions(
        &self,
        requests: &mut Requests,
        extensions: Vec<MessageExtension>,
    ) -> Result<(), Error> {
        requests.message_extensions(&self.receipt, extensions)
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

    fn payload(&self, results: &BatchResults) -> Result<Ttlv, Failure> {
        Ok(results.payload(&self.receipt)?)
    }
}

/// A request of an operation by its number: its result is read as an item.
struct NumberedResult {
    operation: u32,
    receipt: Receipt<Ttlv>,
}

impl Outcome for NumberedResult {
    fn operation(&self) -> u32 {
        self.operation
    }

    fn set_ephemeral(&self, requests: &mut Requests) -> Result<(), Error> {
        requests.ephemeral(&self.receipt)
    }

    fn add_extensions(&self, requests: &mut Requests, fields: Vec<Ttlv>) -> Result<(), Error> {
        requests.extensions(&self.receipt, fields)
    }

    fn add_message_extensions(
        &self,
        requests: &mut Requests,
        extensions: Vec<MessageExtension>,
    ) -> Result<(), Error> {
        requests.message_extensions(&self.receipt, extensions)
    }

    fn give(&self, _: &BatchResults, _: *mut c_void, _: Context) -> Result<(), Failure> {
        Err(Failure::argument(
            "the result of a request added with kmip_batch_add_operation has no structure: read \
             it with kmip_batch_get_payload",
        ))
    }

    fn payload(&self, results: &BatchResults) -> Result<Ttlv, Failure> {
        Ok(results.payload(&self.receipt)?)
    }
}

/// A batch being filled. It belongs to the client it was made for, which
/// must outlive it and is not to be used until the batch is sent or freed.
///
/// It is sent once. After that it takes no more requests and is not sent
/// again: make another. One that failed with nothing sent
/// (`kmip_error_nothing_was_sent`) stays as it was, and can be sent again.
pub struct kmip_batch {
    /// Null in a batch made for an asynchronous pool.
    pub(crate) client: *mut kmip_client,
    pub(crate) context: Context,
    /// What says the asynchronous pool it was made for, that of a client taken
    /// from it too: 0 in one made for a client.
    #[cfg_attr(
        not(feature = "async"),
        expect(dead_code, reason = "read by the asynchronous pool alone")
    )]
    pub(crate) pool: usize,
    receipts: Receipts,
    /// None while it is being sent.
    contents: Arc<Mutex<Option<Contents>>>,
}

/// The requests of a batch, and how the result of each is read.
struct Contents {
    requests: Requests,
    outcomes: Vec<Box<dyn Outcome>>,
}

/// The contents of a batch while it is sent: they go back to it when this is
/// dropped.
pub(crate) struct Sending {
    of: Arc<Mutex<Option<Contents>>>,
    contents: Option<Contents>,
    context: Context,
    receipts: Receipts,
}

fn locked(contents: &Mutex<Option<Contents>>) -> MutexGuard<'_, Option<Contents>> {
    contents.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Drop for Sending {
    fn drop(&mut self) {
        *locked(&self.of) = self.contents.take();
    }
}

impl Sending {
    pub(crate) fn requests(&mut self) -> &mut Requests {
        &mut self.contents.as_mut().expect("kept until dropped").requests
    }

    /// What the program is given, of the results of these requests.
    pub(crate) fn results(mut self, results: BatchResults) -> kmip_batch_results {
        let contents = self.contents.as_mut().expect("kept until dropped");
        kmip_batch_results {
            results,
            outcomes: std::mem::take(&mut contents.outcomes),
            context: self.context,
            receipts: self.receipts,
        }
    }
}

/// What the receipts of a batch are: the number of the batch, in the high
/// half, and the place of the request.
#[derive(Clone, Copy)]
pub(crate) struct Receipts {
    /// From 1.
    batch: usize,
}

impl Receipts {
    const HALF: u32 = usize::BITS / 2;
    const PLACES: usize = usize::MAX >> Receipts::HALF;

    /// Those of another batch.
    fn new() -> Receipts {
        static LAST: AtomicUsize = AtomicUsize::new(0);
        Receipts {
            // shortcut: the numbers start again after 2^32 batches (2^16 on a
            // 32-bit system), if a receipt is ever kept that long.
            batch: LAST.fetch_add(1, Ordering::Relaxed) % Receipts::PLACES + 1,
        }
    }

    /// Fails for more requests than it has room for: 2^16 on a 32-bit system.
    fn of(self, place: usize) -> Result<usize, Failure> {
        if place > Receipts::PLACES {
            return Err(Failure::argument("the batch has too many requests"));
        }
        Ok(self.batch << Receipts::HALF | place)
    }

    /// The request `receipt` is of, among those of its batch.
    fn outcome(self, receipt: usize, all: &[Box<dyn Outcome>]) -> Result<&dyn Outcome, Failure> {
        (receipt >> Receipts::HALF == self.batch)
            .then(|| all.get(receipt & Receipts::PLACES))
            .flatten()
            .map(|outcome| &**outcome)
            .ok_or_else(|| Failure::argument("the receipt is not of this batch"))
    }
}

impl kmip_batch {
    pub(crate) fn new(client: *mut kmip_client, context: Context) -> kmip_batch {
        let mut requests = Requests::new(context.version);
        // As the options of a call (`kmip_call::read`).
        requests.texts_as_given = true;
        kmip_batch {
            client,
            context,
            pool: 0,
            receipts: Receipts::new(),
            contents: Arc::new(Mutex::new(Some(Contents {
                requests,
                outcomes: Vec::new(),
            }))),
        }
    }

    /// Changes the batch, if it was not sent.
    fn change<T>(
        &self,
        change: impl FnOnce(&mut Contents) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let mut contents = locked(&self.contents);
        let contents = contents.as_mut().ok_or_else(being_sent)?;
        contents.requests.not_sent()?;
        change(contents)
    }

    /// Fails if it cannot be sent: it was, or it has no request.
    #[cfg(feature = "async")]
    pub(crate) fn can_be_sent(&self) -> Result<(), Failure> {
        let contents = locked(&self.contents);
        Ok(contents
            .as_ref()
            .ok_or_else(being_sent)?
            .requests
            .can_be_sent()?)
    }

    /// Takes what the batch has, to send it.
    pub(crate) fn sending(&self) -> Result<Sending, Failure> {
        let contents = locked(&self.contents).take().ok_or_else(being_sent)?;
        Ok(Sending {
            of: Arc::clone(&self.contents),
            contents: Some(contents),
            context: self.context,
            receipts: self.receipts,
        })
    }
}

fn being_sent() -> Failure {
    Failure::argument("the batch is being sent")
}

/// The results of a batch that was sent.
pub struct kmip_batch_results {
    pub(crate) results: BatchResults,
    pub(crate) outcomes: Vec<Box<dyn Outcome>>,
    pub(crate) context: Context,
    pub(crate) receipts: Receipts,
}

impl kmip_batch_results {
    /// What became of the request `receipt` was given for.
    fn outcome(&self, receipt: usize) -> Result<&dyn Outcome, Failure> {
        self.receipts.outcome(receipt, &self.outcomes)
    }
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
/// sending it). Null if `client` is null. Any thread may call it, also while
/// another uses the client.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_new(client: *mut kmip_client) -> *mut kmip_batch {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: null or a client of the caller (kmipkit.h).
        let Some(version) = (unsafe { kmip_client::version_of(client) }) else {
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
        batch(batch_pointer)?.change(|batch| {
            batch.requests.on_error = Some(option);
            Ok(())
        })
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
        batch(batch_pointer)?.change(|batch| {
            batch.requests.asynchronous = Some(indicator);
            Ok(())
        })
    })
}

/// Whether the server may perform the requests in any order, and not in the
/// one they were added in (the *Batch Order Option*, false): for requests
/// that do not depend on one another. None of them may name the object of
/// another by the *ID Placeholder*. KMIP 2.0 and 2.1 only: in 3.0, where the
/// field does not exist, sending the batch fails before anything is sent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_any_order(
    batch_pointer: *mut kmip_batch,
    any_order: bool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        batch(batch_pointer)?.change(|batch| {
            batch.requests.any_order = any_order;
            Ok(())
        })
    })
}

/// Sends the batch as `call` says (from `KMIP_CALL_INIT`): its
/// `asynchronous`, as `kmip_batch_set_asynchronous`, its settings
/// (`tag_names`, `mask_names`...) and its `header_fields`, which come before
/// those of the connection for the message of the batch. Its
/// `values_as_given`, from 1.5.0 on, is for the requests added after; it was
/// refused before. Its `extensions` and `message_extensions` must be empty:
/// what a vendor adds is of one request (`kmip_batch_set_extensions`,
/// `kmip_batch_set_message_extensions`).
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
        if call.message_extensions.count != 0 {
            return Err(Failure::argument(
                "a batch has no message_extensions: give them to one request with \
                 kmip_batch_set_message_extensions",
            ));
        }
        if call.extensions.count != 0 {
            return Err(Failure::argument(
                "a batch has no extensions: give them to one request with kmip_batch_set_extensions",
            ));
        }
        // Everything is read before the batch changes.
        let settings = operations::settings_of(&call)?;
        // SAFETY: null or C text of the caller (kmipkit.h).
        let correlation = unsafe { crate::memory::text(call.client_correlation_value) }
            .map_err(|failure| failure.at("client_correlation_value"))?;
        // SAFETY: null or fields of the caller, which start with their size.
        let header_fields = unsafe { crate::client::header_fields_of(call.header_fields) }?;
        let asynchronous = match call.asynchronous {
            0 => None,
            number => Some(AsynchronousIndicator::from_value(number).ok_or_else(|| {
                Failure::argument("asynchronous: not one of KMIP_ASYNCHRONOUS_INDICATOR_*")
            })?),
        };
        batch.change(|batch| {
            let batch = &mut batch.requests;
            batch.asynchronous = asynchronous.or(batch.asynchronous);
            batch.values_as_given |= call.values_as_given;
            batch.once |= call.send_once;
            batch.settings = settings.or(batch.settings);
            if let Some(timeout) = crate::client::wait(call.exchange_timeout_ms) {
                batch.timeout = Some(timeout);
            }
            if correlation.is_some() {
                batch.client_correlation_value = correlation;
            }
            batch.header_fields = header_fields.or(&batch.header_fields);
            Ok(())
        })
    })
}

/// Takes back what was said of how the batch is sent, as if nothing had been:
/// `kmip_batch_set_error_continuation`, `kmip_batch_set_asynchronous`,
/// `kmip_batch_set_any_order` and `kmip_batch_set_call`, but for its
/// `values_as_given` and `send_once`, which are of the requests. Its requests stay as they are.
/// For a batch that is sent again after an attempt that sent nothing, and in
/// another way. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_clear_settings(
    batch_pointer: *mut kmip_batch,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        batch(batch_pointer)?.change(|batch| {
            batch.requests.clear_settings();
            Ok(())
        })
    })
}

struct Add<'a> {
    batch: &'a mut Contents,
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
        let receipt = self.batch.requests.add(&request)?;
        self.batch.outcomes.push(Box::new(Result_::<Rq::Rust, Rs> {
            receipt,
            response: std::marker::PhantomData,
        }));
        Ok(())
    }
}

/// Adds the operation `operation` with its request structure; `receipt`
/// receives what to give to `kmip_batch_get`. The typed
/// `kmip_batch_add_<operation>` functions of the header call this.
///
/// A request the KMIP version of the connection does not have, or that cannot
/// be written, is refused now (`KMIP_STATUS_INVALID_REQUEST`), and the batch
/// keeps the others. A receipt is only to be given back to the functions of
/// this batch and of its results: those of any other batch refuse it.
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
        let given = batch.change(|contents| {
            let given = batch.receipts.of(contents.outcomes.len())?;
            operations::dispatch(
                operation,
                Add {
                    batch: contents,
                    request,
                    context,
                },
            )??;
            Ok(given)
        })?;
        if !receipt.is_null() {
            // SAFETY: the caller gave a place for one number.
            unsafe { receipt.write(given) };
        }
        Ok(())
    })
}

/// Adds a request of an operation by its number, as `kmip_send_operation`
/// takes it: `operation` one of a vendor, 0x80000000 to 0x8FFFFFFF, or, from
/// 1.5.0 on, of KMIP, and `payload` a *Request Payload* item, which is copied,
/// or null. `receipt` receives what to give to `kmip_batch_get_payload`. An
/// operation that the version of the connection does not have is refused, as
/// `kmip_batch_add` does.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_add_operation(
    batch_pointer: *mut kmip_batch,
    operation: u32,
    payload: *const kmip_item,
    receipt: *mut usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        let payload = operations::given_payload(payload)?;
        let given = batch.change(|contents| {
            let given = batch.receipts.of(contents.outcomes.len())?;
            let receipt = contents.requests.add_operation(operation, payload)?;
            contents
                .outcomes
                .push(Box::new(NumberedResult { operation, receipt }));
            Ok(given)
        })?;
        if !receipt.is_null() {
            // SAFETY: the caller gave a place for one number.
            unsafe { receipt.write(given) };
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
/// Fails if `receipt` is not of this batch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_ephemeral(
    batch_pointer: *mut kmip_batch,
    receipt: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        batch.change(|contents| {
            let outcome = batch.receipts.outcome(receipt, &contents.outcomes)?;
            Ok(outcome.set_ephemeral(&mut contents.requests)?)
        })
    })
}

/// Adds `count` fields of a vendor to the payload of the request with
/// receipt `receipt`, after the fields it has: what `kmip_call.extensions` is
/// for a request sent alone. No other request of the batch has them. The items
/// are copied, and are still the caller's. Called again for the same request,
/// it adds after those of before. Fails if `receipt` is not of this batch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_extensions(
    batch_pointer: *mut kmip_batch,
    receipt: usize,
    extensions: *const *const kmip_item,
    count: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        // Everything is read before the batch changes.
        let list = crate::memory::kmip_list {
            items: extensions,
            count,
        };
        let fields = crate::convert::get::items(&list, batch.context)
            .map_err(|failure| failure.at("extensions"))?;
        batch.change(|contents| {
            let outcome = batch.receipts.outcome(receipt, &contents.outcomes)?;
            Ok(outcome.add_extensions(&mut contents.requests, fields)?)
        })
    })
}

/// Adds `count` *Message Extensions* to the request with receipt `receipt`:
/// what `kmip_call.message_extensions` is for a request sent alone. The rest
/// is as `kmip_batch_set_extensions` says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_message_extensions(
    batch_pointer: *mut kmip_batch,
    receipt: usize,
    message_extensions: *const *const kmip_item,
    count: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        // Everything is read before the batch changes.
        let list = crate::memory::kmip_list {
            items: message_extensions,
            count,
        };
        let read = crate::convert::get::structures(&list, Tag::MessageExtension, batch.context)
            .map_err(|failure| failure.at("message_extensions"))?;
        batch.change(|contents| {
            let outcome = batch.receipts.outcome(receipt, &contents.outcomes)?;
            Ok(outcome.add_message_extensions(&mut contents.requests, read)?)
        })
    })
}

/// Sends the batch and waits for the answer. `results` receives the
/// results, to free with `kmip_batch_results_free`. A batch is sent once: then
/// it is only to be freed. If the error says that nothing was sent
/// (`kmip_error_nothing_was_sent`), it stays as it was, and can be sent again.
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
        let mut sending = batch.sending()?;
        let answered = client.send_requests(sending.requests())?;
        let sent = sending.results(answered);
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
/// functions of the header call this.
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
        let outcome = sent.outcome(receipt)?;
        if outcome.operation() != operation {
            return Err(Failure::argument(
                "the receipt is of another operation: the response structure would not match",
            ));
        }
        outcome.give(&sent.results, response, sent.context)
    })
}

/// The payload of the response to the request with receipt `receipt`, as the
/// server sent it, or why there is none, as `kmip_batch_get` says it: a
/// *Response Payload* item for the caller to free with `kmip_item_free`. It
/// is how the answer to a request of `kmip_batch_add_operation` is read; for
/// any other request it is what
/// `kmip_send_raw` is for one alone.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_get_payload(
    results_pointer: *const kmip_batch_results,
    receipt: usize,
    payload: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let sent = results(results_pointer)?;
        crate::client::place_for(payload)?;
        let outcome = sent.outcome(receipt)?;
        crate::client::hand_over(payload, outcome.payload(&sent.results)?)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_is_of_one_request() {
        let receipts = Receipts::new();
        assert!(receipts.of(Receipts::PLACES).is_ok());
        assert!(receipts.of(Receipts::PLACES + 1).is_err());
    }
}
