//! Batches: several operations in one message.
//!
//! A batch is a handle because its content is not known beforehand: the
//! requests are added one by one, each with the structure of its operation,
//! and each gives a receipt to ask for its result once the batch is sent.

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

use kmipkit::client::{Batch, BatchResults, HeaderFields, Receipt, Settings};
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

/// What a vendor adds to one request of a batch.
#[derive(Default)]
pub(crate) struct Given {
    /// Those of `kmip_batch_set_extensions`.
    fields: Vec<Ttlv>,
    /// Those of `kmip_batch_set_message_extensions`.
    message_extensions: Vec<MessageExtension>,
}

/// A request waiting in a batch.
pub(crate) trait Waiting: Send + Sync {
    /// Adds itself to the real batch, ephemeral if asked and with what it was
    /// given of a vendor, and says how to read its result.
    fn add(
        &self,
        batch: &mut Batch<'_>,
        ephemeral: bool,
        given: Given,
    ) -> Result<Box<dyn Outcome>, Error>;

    /// The same for a batch of the asynchronous client.
    #[cfg(feature = "async")]
    fn add_async(
        &self,
        batch: &mut Batch<'_, kmipkit::aio::Client>,
        ephemeral: bool,
        given: Given,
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

    /// The payload of the response as the server sent it.
    fn payload(&self, results: &BatchResults) -> Result<Ttlv, Failure>;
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
    fn add(
        &self,
        batch: &mut Batch<'_>,
        ephemeral: bool,
        given: Given,
    ) -> Result<Box<dyn Outcome>, Error> {
        let receipt = batch.add(&self.request)?;
        if ephemeral {
            batch.ephemeral(&receipt)?;
        }
        batch.extensions(&receipt, given.fields)?;
        batch.message_extensions(&receipt, given.message_extensions)?;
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
        given: Given,
    ) -> Result<Box<dyn Outcome>, Error> {
        let receipt = batch.add(&self.request)?;
        if ephemeral {
            batch.ephemeral(&receipt)?;
        }
        batch.extensions(&receipt, given.fields)?;
        batch.message_extensions(&receipt, given.message_extensions)?;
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

    fn payload(&self, results: &BatchResults) -> Result<Ttlv, Failure> {
        Ok(results.payload(&self.receipt)?)
    }
}

/// A request of an operation by its number, with a payload of the program.
struct NumberedRequest {
    operation: u32,
    payload: Vec<Ttlv>,
}

/// How to read its result: only as an item.
struct NumberedResult {
    operation: u32,
    receipt: Receipt<Ttlv>,
}

impl NumberedRequest {
    fn add_to<C>(
        &self,
        batch: &mut Batch<'_, C>,
        ephemeral: bool,
        given: Given,
    ) -> Result<Box<dyn Outcome>, Error> {
        let receipt = batch.add_operation(self.operation, self.payload.clone())?;
        if ephemeral {
            batch.ephemeral(&receipt)?;
        }
        batch.extensions(&receipt, given.fields)?;
        batch.message_extensions(&receipt, given.message_extensions)?;
        Ok(Box::new(NumberedResult {
            operation: self.operation,
            receipt,
        }))
    }
}

impl Waiting for NumberedRequest {
    fn add(
        &self,
        batch: &mut Batch<'_>,
        ephemeral: bool,
        given: Given,
    ) -> Result<Box<dyn Outcome>, Error> {
        self.add_to(batch, ephemeral, given)
    }

    #[cfg(feature = "async")]
    fn add_async(
        &self,
        batch: &mut Batch<'_, kmipkit::aio::Client>,
        ephemeral: bool,
        given: Given,
    ) -> Result<Box<dyn Outcome>, Error> {
        self.add_to(batch, ephemeral, given)
    }
}

impl Outcome for NumberedResult {
    fn operation(&self) -> u32 {
        self.operation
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
pub struct kmip_batch {
    /// Null in a batch made for an asynchronous pool.
    pub(crate) client: *mut kmip_client,
    pub(crate) context: Context,
    pub(crate) waiting: Vec<Box<dyn Waiting>>,
    /// The receipts of the requests `kmip_batch_set_ephemeral` marked.
    pub(crate) ephemeral: std::collections::BTreeSet<usize>,
    /// What was given to one request, by receipt.
    pub(crate) given: std::collections::BTreeMap<usize, Given>,
    pub(crate) on_error: Option<BatchErrorContinuationOption>,
    pub(crate) asynchronous: Option<AsynchronousIndicator>,
    /// How the message is written and read, before the connection's.
    pub(crate) settings: Settings,
    /// `kmip_call.exchange_timeout_ms`, read.
    pub(crate) timeout: Option<Option<std::time::Duration>>,
    /// `kmip_call.client_correlation_value`, read.
    pub(crate) client_correlation_value: Option<String>,
    /// `kmip_call.header_fields`, read.
    pub(crate) header_fields: HeaderFields,
    /// `kmip_batch_set_any_order`.
    pub(crate) any_order: bool,
    /// `kmip_batch_set_own_receipts`.
    pub(crate) receipts: Receipts,
}

/// What the receipts of a batch are: the place of each request, or, in a
/// batch with receipts of its own, that and the number of the batch, which
/// is in the high half.
#[derive(Clone, Copy, Default)]
pub(crate) struct Receipts {
    /// The number of the batch, from 1; 0 for the place alone.
    batch: usize,
}

impl Receipts {
    const HALF: u32 = usize::BITS / 2;
    const PLACES: usize = usize::MAX >> Receipts::HALF;

    /// Those of another batch: with a number of its own, if `own`.
    fn new(own: bool) -> Receipts {
        static LAST: AtomicUsize = AtomicUsize::new(0);
        Receipts {
            // shortcut: the numbers start again after 2^32 batches (2^16 on a
            // 32-bit system), if a receipt is ever kept that long.
            batch: usize::from(own) * (LAST.fetch_add(1, Ordering::Relaxed) % Receipts::PLACES + 1),
        }
    }

    /// The batch was sent, and is empty: those of what is added next.
    pub(crate) fn renewed(&mut self) -> Receipts {
        std::mem::replace(self, Receipts::new(self.batch != 0))
    }

    fn of(self, place: usize) -> usize {
        self.batch << Receipts::HALF | place
    }

    /// The place `receipt` is of, among the `count` requests of its batch.
    fn place(self, receipt: usize, count: usize) -> Result<usize, Failure> {
        let place = match self.batch {
            0 => Some(receipt),
            batch => (receipt >> Receipts::HALF == batch).then_some(receipt & Receipts::PLACES),
        };
        place
            .filter(|place| *place < count)
            .ok_or_else(|| Failure::argument("the receipt is not of this batch"))
    }
}

impl kmip_batch {
    pub(crate) fn new(client: *mut kmip_client, context: Context) -> kmip_batch {
        kmip_batch {
            client,
            context,
            waiting: Vec::new(),
            ephemeral: std::collections::BTreeSet::new(),
            given: std::collections::BTreeMap::new(),
            on_error: None,
            asynchronous: None,
            settings: Settings::new(),
            timeout: None,
            client_correlation_value: None,
            header_fields: HeaderFields::new(),
            any_order: false,
            receipts: Receipts::default(),
        }
    }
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
        let place = self.receipts.place(receipt, self.outcomes.len())?;
        Ok(&*self.outcomes[place])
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
        batch(batch_pointer)?.any_order = any_order;
        Ok(())
    })
}

/// Whether the receipts of the batch say which batch they are of. Then one of
/// another batch is refused, by the functions of the batch and by those of its
/// results; and so is, in any batch, a receipt of the other kind. Said before
/// the first request is added; what is added once the batch was sent is of
/// another batch.
///
/// Without it a receipt is the place of its request, 0, 1, 2..., which a
/// program may use as a number of its own, and one of another batch gives the
/// result in the same place. With it a receipt is only to be given back to
/// these functions. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_own_receipts(
    batch_pointer: *mut kmip_batch,
    own: bool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        if !batch.waiting.is_empty() {
            return Err(Failure::argument(
                "the batch has requests already: say it before the first is added",
            ));
        }
        batch.receipts = Receipts::new(own);
        Ok(())
    })
}

/// Sends the batch as `call` says (from `KMIP_CALL_INIT`): its
/// `asynchronous`, as `kmip_batch_set_asynchronous`, its settings
/// (`tag_names`, `mask_names`...) and its `header_fields`, which come before
/// those of the connection for the message of the batch. Its `extensions`,
/// `message_extensions` and `values_as_given` must be empty: what a vendor
/// adds is of one request (`kmip_batch_set_extensions`,
/// `kmip_batch_set_message_extensions`), and a batch has no values sent as
/// given.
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
        if call.extensions.count != 0 || call.values_as_given {
            return Err(Failure::argument(
                "a batch has no extensions nor values_as_given: give the extensions to one request \
                 with kmip_batch_set_extensions, and send a request that needs values_as_given on \
                 its own, with kmip_send_with or kmip_async_send_with",
            ));
        }
        // Everything is read before the batch changes.
        let settings = operations::settings_of(&call)?;
        // SAFETY: null or C text of the caller (kmipkit.h).
        let correlation = unsafe { crate::memory::text(call.client_correlation_value) }
            .map_err(|failure| failure.at("client_correlation_value"))?;
        // SAFETY: null or fields of the caller, which start with their size.
        let header_fields = unsafe { crate::client::header_fields_of(call.header_fields) }?;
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
        batch.header_fields = header_fields.or(&batch.header_fields);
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
        let given = batch.receipts.of(batch.waiting.len());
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
            unsafe { receipt.write(given) };
        }
        Ok(())
    })
}

/// Adds a request of an operation by its number, as `kmip_send_operation`
/// takes it: `operation` one of a vendor, 0x80000000 to 0x8FFFFFFF, or, from
/// 1.5.0 on, of KMIP, and `payload` a *Request Payload* item, which is copied,
/// or null. `receipt` receives what to give to `kmip_batch_get_payload`. An
/// operation that the version of the connection does not have fails when the
/// batch is sent, before anything is.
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
        let given = batch.receipts.of(batch.waiting.len());
        kmipkit::client::operation_numbered(operation)?;
        batch.waiting.push(Box::new(NumberedRequest {
            operation,
            payload: operations::given_payload(payload)?,
        }));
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
/// Fails if `receipt` is beyond the requests of this batch; a receipt of
/// another batch is detected with `kmip_batch_set_own_receipts` only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_batch_set_ephemeral(
    batch_pointer: *mut kmip_batch,
    receipt: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let batch = batch(batch_pointer)?;
        let place = batch.receipts.place(receipt, batch.waiting.len())?;
        batch.ephemeral.insert(place);
        Ok(())
    })
}

/// Adds `count` fields of a vendor to the payload of the request with
/// receipt `receipt`, after the fields it has: what `kmip_call.extensions` is
/// for a request sent alone. No other request of the batch has them. The items
/// are copied, and are still the caller's. Called again for the same request,
/// it adds after those of before. Fails if `receipt` is beyond the requests of
/// this batch; a receipt of another batch is detected with
/// `kmip_batch_set_own_receipts` only.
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
        let place = batch.receipts.place(receipt, batch.waiting.len())?;
        // Everything is read before the batch changes.
        let list = crate::memory::kmip_list {
            items: extensions,
            count,
        };
        let fields = crate::convert::get::items(&list, batch.context)
            .map_err(|failure| failure.at("extensions"))?;
        batch.given.entry(place).or_default().fields.extend(fields);
        Ok(())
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
        let place = batch.receipts.place(receipt, batch.waiting.len())?;
        // Everything is read before the batch changes.
        let list = crate::memory::kmip_list {
            items: message_extensions,
            count,
        };
        let read = crate::convert::get::structures(&list, Tag::MessageExtension, batch.context)
            .map_err(|failure| failure.at("message_extensions"))?;
        let given = batch.given.entry(place).or_default();
        given.message_extensions.extend(read);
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
        real = real.header_fields(batch.header_fields.clone());
        if batch.any_order {
            real = real.any_order();
        }
        let mut outcomes = Vec::with_capacity(batch.waiting.len());
        let ephemeral = std::mem::take(&mut batch.ephemeral);
        let mut given = std::mem::take(&mut batch.given);
        let receipts = batch.receipts.renewed();
        for (index, waiting) in batch.waiting.drain(..).enumerate() {
            let given = given.remove(&index).unwrap_or_default();
            outcomes.push(waiting.add(&mut real, ephemeral.contains(&index), given)?);
        }
        let sent = kmip_batch_results {
            results: real.send()?,
            outcomes,
            context,
            receipts,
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
/// its batch: one of another batch is detected with
/// `kmip_batch_set_own_receipts` only.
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
