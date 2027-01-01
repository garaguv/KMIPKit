//! Sending an operation: the one function behind the `kmip_<operation>`
//! functions of the header, which only add the types.

use std::ffi::{c_char, c_void};

use kmipkit::client::rotation::only_there;
use kmipkit::client::{CallOptions, Pool, Settings};
use kmipkit::protocol::operations::{Operation, Payload as _, Raw, RawMessages, Response};
use kmipkit::spec::{AsynchronousIndicator, Enumeration, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};

use crate::client::{SettingNumbers, kmip_client, kmip_header_fields, kmip_pool};
use crate::convert::Context;
use crate::generated::{self, poll::kmip_poll_response};
use crate::item::{self, kmip_item};
use crate::memory::{self, kmip_buffer, kmip_bytes, kmip_list, kmip_owner};
use crate::status::{Failure, guard, guard_void, kmip_error, kmip_status};

/// A C structure that mirrors a payload.
///
/// # Safety
/// The structure is `repr(C)` and valid when all its bytes are zero.
pub(crate) unsafe trait Structure: Copy + 'static {
    /// The payload of `kmipkit`.
    type Rust: Send + Sync + 'static;

    /// The payload the structure describes.
    fn read(&self, context: Context) -> Result<Self::Rust, Failure>;

    /// Fills the structure with a payload; what it points to is kept by
    /// `owner`.
    fn write(
        &mut self,
        rust: &Self::Rust,
        owner: &mut kmip_owner,
        context: Context,
    ) -> Result<(), Failure>;

    /// The structure with nothing set.
    fn empty() -> Self {
        // SAFETY: the promise of the trait.
        unsafe { std::mem::zeroed() }
    }
}

/// Something to do with the structures of one operation, whichever it is
/// ([`generated::dispatch`] finds them from the number of the operation).
pub(crate) trait Visitor {
    /// What doing it gives.
    type Output;

    /// Does it for the operation whose structures are `Rq` and `Rs`.
    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response;
}

/// The operation a number names, done with `visitor`.
pub(crate) fn dispatch<V: Visitor>(operation: u32, visitor: V) -> Result<V::Output, Failure> {
    generated::dispatch(operation, visitor)
        .ok_or_else(|| Failure::argument("the operation is not one the library has"))
}

/// Reads the request structure `request` points to.
///
/// # Safety
/// `request` is null or points to a `Rq` the caller initialised.
pub(crate) unsafe fn request<Rq: Structure>(
    request: *const c_void,
    context: Context,
) -> Result<Rq::Rust, Failure> {
    // SAFETY: the caller's promise; every request starts with its size.
    let structure: Rq = unsafe { memory::sized(request.cast()) }?;
    structure.read(context)
}

/// How much of a response the library needs to write anything in it: its
/// `size` and its `owner`, the first two fields of every response.
pub(crate) const RESPONSE_MINIMUM: usize = size_of::<usize>() + size_of::<*mut kmip_owner>();

/// Checks that the library can fill the response structure `response`
/// points to: it is not null and its `size` has room for at least its size
/// and its owner. Called before a request is sent, so that a response the
/// caller got wrong is refused while nothing has left: a state-changing
/// operation is never performed for an answer that cannot be given.
///
/// # Safety
/// `response` is null or points to a response structure whose first field
/// is its size.
pub(crate) unsafe fn check_response(response: *mut c_void) -> Result<(), Failure> {
    if response.is_null() {
        return Err(Failure::argument("response is required"));
    }
    // SAFETY: the caller's promise.
    unsafe { memory::check_size(response.cast::<usize>(), RESPONSE_MINIMUM) }
        .map_err(|failure| failure.at("response"))?;
    Ok(())
}

/// Fills the structure `response` points to with `rust`, and gives it the
/// owner of what it points to: as much of it as its `size` has room for,
/// and nothing past it.
///
/// # Safety
/// `response` is null or points to a response structure whose first field
/// is its size, with at least that many writable bytes.
pub(crate) unsafe fn give<Rs: Structure>(
    response: *mut c_void,
    rust: &Rs::Rust,
    context: Context,
) -> Result<(), Failure> {
    // SAFETY: the caller's promise.
    unsafe { check_response(response) }?;
    let mut owner = Box::new(kmip_owner::default());
    let mut structure = Rs::empty();
    structure.write(rust, &mut owner, context)?;
    let full = response.cast::<Rs>();
    // SAFETY: every response starts with its size, then its owner; what
    // the fields that do not fit point to is still the owner's.
    unsafe {
        std::ptr::from_mut(&mut structure)
            .cast::<usize>()
            .add(1)
            .cast::<*mut kmip_owner>()
            .write(Box::into_raw(owner));
        memory::write_sized(full, &structure)
    }
}

/// What a request is sent with, besides its own fields.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_call {
    /// `sizeof(kmip_call)`: set by `KMIP_CALL_INIT`.
    pub size: usize,
    /// Whether the server may perform the request asynchronously
    /// (`KMIP_ASYNCHRONOUS_INDICATOR_*`): Optional lets it, Mandatory
    /// requires it, Prohibited forbids it. 0: nothing is said, which a
    /// server takes as Prohibited. A server that takes the request without
    /// performing it yet answers `KMIP_STATUS_PENDING`, with the value to
    /// give to Poll or Cancel in `kmip_error_correlation_value`.
    pub asynchronous: u32,
    /// Fields of a vendor to send after those of the request: items built
    /// from a tag of the vendor (`kmip_vendor_tag`). For a vendor's
    /// *attribute*, `kmip_attributes_add_item` instead.
    pub extensions: kmip_list<*const kmip_item>,
    /// Sends the values of enumerations as the numbers given, without
    /// checking that the version of KMIP in use defines them: a value of
    /// KMIP 3.0 in a message of 2.1, wherever it is in the request (a
    /// field, a structure, an attribute). Everything else is checked as
    /// always. For what a server accepts and KMIP does not say, and for
    /// testing servers; never needed for a value of a vendor, which is
    /// always sent as given.
    pub values_as_given: bool,
    /// How this call is written and read where servers differ, before what
    /// the connection says (its `kmip_options` and their profile). Each is
    /// the field of `kmip_options` of the same name, with the same
    /// constants; 0 says nothing: the connection decides.
    /// `KMIP_TAG_NAMES_*`.
    pub tag_names: u32,
    /// `KMIP_ENUMERATION_NAMES_*`.
    pub enumeration_names: u32,
    /// `KMIP_MASK_NAMES_*`.
    pub mask_names: u32,
    /// `KMIP_EXTENSION_NAMES_*`.
    pub extension_names: u32,
    /// `KMIP_JSON_NUMBERS_*`.
    pub json_numbers: u32,
    /// `KMIP_JSON_DATE_TIMES_*`.
    pub json_date_times: u32,
    /// `KMIP_STRUCTURE_TYPES_*`.
    pub structure_types: u32,
    /// `KMIP_XML_NAMESPACE_*`.
    pub xml_namespace: u32,
    /// `KMIP_TEXT_READING_*`.
    pub text_reading: u32,
    /// `KMIP_UNREADABLE_ATTRIBUTES_*`.
    pub unreadable_attributes: u32,
    /// The most bytes of an answer that cannot be read kept in the error
    /// (`kmip_error_unread_answer`), as `kmip_options.keep_unread_answer`
    /// says: 0, what the connection says; negative, nothing. It can hold
    /// secrets: for diagnosing a server only.
    pub keep_unread_answer: i64,
    /// `KMIP_IDENTIFIER_CHECK_*`: whether the response must be about the
    /// object the request named. 0: what the connection says.
    pub identifier_check: u32,
    /// The longest the exchange of this call may take, in milliseconds,
    /// instead of `kmip_options.exchange_timeout_ms`: 0, what the
    /// connection says; negative, no limit. When it passes the call fails
    /// with `KMIP_STATUS_TIMEOUT` and the connection is closed; the server
    /// may still do what was asked.
    pub exchange_timeout_ms: i64,
    /// The *Client Correlation Value* of the request's header: a text of
    /// the program's own, such as the number of the order or of the trace
    /// the request is made for, that a server may write in its logs and
    /// return, so that both sides find the same request. Not a place for a
    /// secret. Null: the header has none.
    pub client_correlation_value: *const c_char,
    /// Other fields of the request's header, before those of
    /// `kmip_options.header_fields`, one by one. Null: those of the
    /// connection.
    pub header_fields: *const kmip_header_fields,
    /// The *Message Extensions* of the request, what a vendor lets a client
    /// say beside the payload: items that `kmip_message_extension_to_item`
    /// makes. A server that does not know a critical one refuses the
    /// request, and ignores one that is not critical. Those of the answer
    /// are in the `message_extensions` of the response.
    pub message_extensions: kmip_list<*const kmip_item>,
    /// The request is never sent again once it may have reached the server,
    /// whatever `kmip_options.retry_also` says of its operation: for a request that
    /// is one of several, which `kmipkit-agility` sends. One of a client (not of a pool) that
    /// changes an object that is there (*Re-key*, *Re-key Key Pair*, *Activate*, *Add*,
    /// *Modify* and *Delete Attribute*) goes only on the connection that is open, where that
    /// object was read: if it is lost, nothing is sent. With
    /// `kmip_batch_set_call`, of the whole batch. From 2.0.0 on.
    pub send_once: bool,
}

/// How long to wait for the answer of a request, and how. Starts as
/// `KMIP_WAIT_INIT`. From 2.0.0 on.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_wait {
    /// `sizeof(kmip_wait)`: set by `KMIP_WAIT_INIT`.
    pub size: usize,
    /// How long all of it may take, in milliseconds: opening a connection, each
    /// *Poll* and the pauses. It has to be said: 0 is refused. `KMIP_NO_WAIT` is
    /// one *Poll*; `KMIP_NO_LIMIT`, as long as it takes. Any other negative is a time
    /// that has ended, as that of a date that passed: `KMIP_STATUS_PENDING`, and
    /// nothing is sent.
    pub up_to_ms: i64,
    /// The pause between two *Poll*s, always the same. 0: 200 ms, doubling up to
    /// 5 seconds. A negative is refused.
    pub every_ms: i64,
    /// How long without any answer of the server before it gives up, counted from
    /// the last one. 0: 60 seconds; `KMIP_NO_LIMIT`: it never does. A negative is
    /// refused. A pause that is longer (`every_ms`) does not end the wait: the
    /// next *Poll* is sent.
    pub silence_ms: i64,
    /// Stops the wait when it answers true: it is asked with `stop_user` before
    /// each *Poll* and at least every 100 ms of a pause, on the thread of the call,
    /// and may not use the client. A *Poll* under way ends by its own limit. Null:
    /// nothing stops it. `kmip_async_wait_for` does not ask it: there it is
    /// `kmip_async_pool_cancel`.
    pub stop: Option<unsafe extern "C" fn(*mut c_void) -> bool>,
    /// Given to `stop`.
    pub stop_user: *mut c_void,
}

impl kmip_call {
    /// What the call says.
    ///
    /// # Safety
    /// `call` is null or points to a `kmip_call` the caller initialised.
    pub(crate) unsafe fn read(
        call: *const kmip_call,
        context: Context,
    ) -> Result<CallOptions, Failure> {
        // A text with a zero byte is one that the program gave as an item.
        let mut options = CallOptions::new();
        options.texts_as_given = true;
        if call.is_null() {
            return Ok(options);
        }
        // SAFETY: the caller's promise; the structure starts with its size.
        let call: kmip_call = unsafe { memory::sized(call) }?;
        let asynchronous = match call.asynchronous {
            0 => None,
            indicator => Some(AsynchronousIndicator::from_value(indicator).ok_or_else(|| {
                Failure::argument("asynchronous: not one of KMIP_ASYNCHRONOUS_INDICATOR_*")
            })?),
        };
        let extensions = crate::convert::get::items(&call.extensions, context)
            .map_err(|e| e.at("extensions"))?;
        options.settings = settings_of(&call)?;
        options.asynchronous = asynchronous;
        options.once = call.send_once;
        options.extensions = extensions;
        options.message_extensions = crate::convert::get::structures(
            &call.message_extensions,
            Tag::MessageExtension,
            context,
        )
        .map_err(|e| e.at("message_extensions"))?;
        options.timeout = crate::client::wait(call.exchange_timeout_ms);
        // SAFETY: null or C text of the caller (kmipkit.h).
        options.client_correlation_value = unsafe { memory::text(call.client_correlation_value) }?;
        // SAFETY: null or fields of the caller, which start with their size.
        options.header_fields = unsafe { crate::client::header_fields_of(call.header_fields) }?;
        options.values_as_given = call.values_as_given;
        Ok(options)
    }
}

/// The settings of a `kmip_call`.
pub(crate) fn settings_of(call: &kmip_call) -> Result<Settings, Failure> {
    SettingNumbers {
        tag_names: call.tag_names,
        enumeration_names: call.enumeration_names,
        mask_names: call.mask_names,
        extension_names: call.extension_names,
        json_numbers: call.json_numbers,
        json_date_times: call.json_date_times,
        structure_types: call.structure_types,
        xml_namespace: call.xml_namespace,
        text_reading: call.text_reading,
        unreadable_attributes: call.unreadable_attributes,
        keep_unread_answer: call.keep_unread_answer,
        identifier_check: call.identifier_check,
    }
    .settings()
}

/// Reads a request structure and the call it is sent with.
///
/// # Safety
/// `request` is null or points to a `Rq` the caller initialised; `call` is
/// null or points to a `kmip_call` the caller initialised.
pub(crate) unsafe fn called<Rq: Structure>(
    request_pointer: *const c_void,
    call: *const kmip_call,
    context: Context,
) -> Result<(Rq::Rust, CallOptions), Failure> {
    // SAFETY: the caller's promises.
    unsafe {
        Ok((
            request::<Rq>(request_pointer, context)?,
            kmip_call::read(call, context)?,
        ))
    }
}

/// Where the answer of a request goes.
#[derive(Clone, Copy)]
enum Answer {
    /// A response structure of the operation.
    Structure(*mut c_void),
    /// The payload as an item, undecoded.
    Payload(*mut *mut kmip_item),
}

struct Sending<'a> {
    client: &'a mut Client,
    request: *const c_void,
    call: *const kmip_call,
    answer: Answer,
}

impl Visitor for Sending<'_> {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        let context = Context {
            version: self.client.version(),
        };
        // Where the answer goes is checked before anything is sent: a
        // refusal of the caller's arguments means nothing was sent, and a
        // Create or a Destroy is not performed for an answer that cannot
        // be given.
        match self.answer {
            // SAFETY: the structure is the one of the operation (kmipkit.h).
            Answer::Structure(response) => unsafe { check_response(response) }?,
            Answer::Payload(payload) if payload.is_null() => {
                return Err(Failure::argument("payload is required"));
            }
            Answer::Payload(_) => {}
        }
        // SAFETY: the structures are those of the operation (kmipkit.h).
        let (request, mut options) = unsafe { called::<Rq>(self.request, self.call, context) }?;
        if options.once && only_there(Rq::Rust::OPERATION) {
            self.client.stays(&mut options);
        }
        match self.answer {
            Answer::Structure(response) => {
                let answer = self.client.send_with(&request, &options)?;
                // SAFETY: as above.
                unsafe { give::<Rs>(response, &answer, context) }
            }
            Answer::Payload(payload) => {
                let item = self.client.send_raw(&request, &options)?;
                // SAFETY: the caller gave a place for one pointer.
                unsafe { payload.write(Box::into_raw(Box::new(item))) };
                Ok(())
            }
        }
    }
}

/// Sends the operation `operation` (`KMIP_OPERATION_*`) with the request
/// structure `request` and fills the response structure `response`, both
/// those of that operation. The typed `kmip_<operation>` functions of the
/// header call this; a binding for another language can call it directly.
///
/// Every argument is checked before anything is sent, the response
/// structure too (not null, its `size` set by its `_INIT` macro): a
/// `KMIP_STATUS_INVALID_ARGUMENT` always means that nothing was sent, and
/// the server performed nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_send(
    client: *mut kmip_client,
    operation: u32,
    request: *const c_void,
    response: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        kmip_send_with(
            client,
            operation,
            request,
            std::ptr::null(),
            response,
            error,
        )
    }
}

/// `kmip_send` with what a request is sent with besides its own fields:
/// the *Asynchronous Indicator*, fields of a vendor, and whether the
/// values of enumerations are checked, in a `kmip_call` that starts as
/// `KMIP_CALL_INIT`. `call` null is `kmip_send`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_send_with(
    client: *mut kmip_client,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    response: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: null or a client of the caller (kmipkit.h).
        let client = unsafe { kmip_client::of(client) }?;
        let answer = Answer::Structure(response);
        dispatch(
            operation,
            Sending {
                client,
                request,
                call,
                answer,
            },
        )?
    })
}

/// `kmip_send_with` through a client of the pool, taken for this request as
/// `kmip_pool_acquire` takes one and given back at the end. Several threads may
/// call it at once. `call` may be null. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_send_with(
    pool_pointer: *const kmip_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    response: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let mut client = crate::client::pool(pool_pointer)?.acquire()?;
        dispatch(
            operation,
            Sending {
                client: &mut client,
                request,
                call,
                answer: Answer::Structure(response),
            },
        )?
    })
}

/// Sends a request and gives the payload of the response as the server
/// sent it, without reading it: a *Response Payload* item with its fields,
/// for the caller to free with `kmip_item_free`. For a response the
/// library would refuse to read (`KMIP_STATUS_INVALID_RESPONSE`), to see
/// what a server that does not follow KMIP answered. The request is checked
/// and sent as always (`payload` null is refused before anything is sent),
/// and a refusal of the server is an error as always.
/// Nothing is taken out of the payload or rewritten:
/// `KMIP_UNREADABLE_ATTRIBUTES_KEEP` does not set attributes apart here,
/// whether the call, the connection or its profile says it; the settings of
/// JSON and XML still say how the message is written and read. `call` may
/// be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_send_raw(
    client: *mut kmip_client,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    payload: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: null or a client of the caller (kmipkit.h).
        let client = unsafe { kmip_client::of(client) }?;
        let answer = Answer::Payload(payload);
        dispatch(
            operation,
            Sending {
                client,
                request,
                call,
                answer,
            },
        )?
    })
}

struct FromPoll {
    polled: *const kmip_poll_response,
    version: Version,
    response: *mut c_void,
}

impl Visitor for FromPoll {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        // SAFETY: the structure is the one of the operation (kmipkit.h).
        unsafe { check_response(self.response) }?;
        // SAFETY: a structure of the caller, which starts with its size.
        let c = unsafe { memory::sized(self.polled) }.map_err(|failure| failure.at("polled"))?;
        // Items are copied as they are, whatever the version.
        let mut polled = c
            .read(Context {
                version: Version::V2_1,
            })
            .map_err(|failure| failure.at("polled"))?;
        // SAFETY: bytes of the caller (kmipkit.h).
        let raw = |bytes: kmip_bytes| match unsafe { bytes.secret() }? {
            Some(message) => Ok::<_, Failure>(Raw::new(message.to_vec())),
            None => Ok(Raw::default()),
        };
        let mut messages = RawMessages::default();
        messages.ttlv = raw(c.raw_ttlv)?;
        messages.json = raw(c.raw_json)?;
        messages.xml = raw(c.raw_xml)?;
        polled.set_raw(messages);
        let version = self.version;
        let answer = polled.response::<Rs::Rust>(version);
        let answer = answer.map_err(|why| Failure::detailed(&why))?;
        // SAFETY: as above.
        unsafe { give::<Rs>(self.response, &answer, Context { version }) }
    }
}

/// Reads the answer of a *Poll* as the response of the operation polled:
/// `polled` is the `kmip_poll_response` that `kmip_poll` filled,
/// `operation` the operation that was left pending (`KMIP_OPERATION_*`),
/// `version` that of the connection (`kmip_client_version`,
/// `kmip_async_pool_version`), and `response` its response structure, filled as
/// if the server had answered at once and freed with `kmip_response_free`.
/// `polled` is only read, and is freed apart. Nothing is sent. An answer that
/// is not one of that operation in that version is a
/// `KMIP_STATUS_INVALID_ARGUMENT`. The typed `kmip_<operation>_from_poll`
/// functions of the header call this. From 1.5.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_from_poll(
    polled: *const c_void,
    operation: u32,
    version: u32,
    response: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let from = FromPoll {
            polled: polled.cast(),
            version: crate::client::version(version)?,
            response,
        };
        dispatch(operation, from)?
    })
}

/// Between the structure of a request or of a response and the item of its
/// payload.
enum Through {
    WriteRequest(*const c_void, *mut *mut kmip_item),
    WriteResponse(*const c_void, *mut *mut kmip_item),
    ReadRequest(*const kmip_item, *mut c_void, *mut *mut kmip_owner),
    ReadResponse(*const kmip_item, *mut c_void),
}

/// The fields of the payload `item`, whose tag has to be `tag`.
fn payload_fields<'a>(item: *const kmip_item, tag: Tag) -> Result<&'a [Ttlv], Failure> {
    match &item::given(item)?.map(|item| (item.tag, &item.value)) {
        Some((found, Value::Structure(fields))) if *found == tag => Ok(fields),
        _ => Err(Failure::argument(format!(
            "the item is not a {} structure",
            tag.name()
        ))),
    }
}

impl Visitor for (Through, Version) {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        let (payload, version) = self;
        let context = Context { version };
        match payload {
            Through::WriteRequest(structure, item) => {
                crate::client::place_for(item)?;
                // SAFETY: the structure is the one of the operation (kmipkit.h).
                let rust = unsafe { request::<Rq>(structure, context) }?;
                let made = Ttlv::structure(Tag::RequestPayload, rust.encode(version)?);
                crate::client::hand_over(item, made)
            }
            Through::WriteResponse(structure, item) => {
                crate::client::place_for(item)?;
                // SAFETY: as above; every response starts with its size too.
                let rust = unsafe { memory::sized(structure.cast::<Rs>()) }?.read(context)?;
                let fields = rust.encode(version);
                let fields = fields.map_err(|why| Failure::detailed(&why))?;
                crate::client::hand_over(item, Ttlv::structure(Tag::ResponsePayload, fields))
            }
            Through::ReadRequest(item, structure, owner) => {
                crate::client::place_for(owner)?;
                let fields = payload_fields(item, Tag::RequestPayload)?;
                let rust = Rq::Rust::decode(fields, version);
                let rust = rust.map_err(|why| Failure::detailed(&why))?;
                let mut kept = kmip_owner::default();
                let mut filled = Rq::empty();
                filled.write(&rust, &mut kept, context)?;
                // SAFETY: the structure is the one of the operation, and
                // starts with its size (kmipkit.h).
                unsafe { memory::write_sized(structure.cast::<Rq>(), &filled) }?;
                crate::client::hand_over(owner, kept)
            }
            Through::ReadResponse(item, structure) => {
                // SAFETY: as above.
                unsafe { check_response(structure) }?;
                let fields = payload_fields(item, Tag::ResponsePayload)?;
                let rust = Rs::Rust::decode(fields, version);
                let rust = rust.map_err(|why| Failure::detailed(&why))?;
                // SAFETY: as above.
                unsafe { give::<Rs>(structure, &rust, context) }
            }
        }
    }
}

/// The *Request Payload* item of a request, as `version` (`KMIP_VERSION_*`)
/// writes it: what goes in the *Batch Item* of a message the program writes
/// itself (`kmip_exchange_message`). `request` is the request structure of
/// `operation` (`KMIP_OPERATION_*`), only read; `payload` receives the item,
/// for the caller to free with `kmip_item_free`. Nothing is sent. A request
/// that `version` cannot say is a `KMIP_STATUS_INVALID_REQUEST`, as when it
/// is sent. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_request_to_item(
    operation: u32,
    request: *const c_void,
    version: u32,
    payload: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let version = crate::client::version(version)?;
        dispatch(
            operation,
            (Through::WriteRequest(request, payload), version),
        )?
    })
}

/// Fills a request structure with what a *Request Payload* item says: that of
/// a request hook, or of a message a transport of the program carries.
/// `request` is the request structure of `operation` (`KMIP_OPERATION_*`),
/// started from its `_INIT` macro. What its fields point to belongs to
/// `owner`, which the caller frees with `kmip_owner_free`, whatever becomes of
/// the item. An item that is not the payload of that operation in `version`
/// is a `KMIP_STATUS_INVALID_ARGUMENT` that names the field, and nothing is
/// written. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_request_from_item(
    operation: u32,
    payload: *const kmip_item,
    version: u32,
    request: *mut c_void,
    owner: *mut *mut kmip_owner,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let version = crate::client::version(version)?;
        let from = Through::ReadRequest(payload, request, owner);
        dispatch(operation, (from, version))?
    })
}

/// Frees what `kmip_request_from_item` gave a request, and erases its
/// secrets. Null is accepted. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_owner_free(owner: *mut kmip_owner) {
    guard_void(|| {
        if !owner.is_null() {
            // SAFETY: an owner this library gave, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(owner) });
        }
    })
}

/// The *Response Payload* item of a response, as `version` (`KMIP_VERSION_*`)
/// writes it: for a transport of the program that answers by itself.
/// `response` is the response structure of `operation` (`KMIP_OPERATION_*`),
/// only read, whose `extensions` go after its fields; the message it came in,
/// its `unread_attributes` and its `message_extensions` are not of the
/// payload. `payload` receives the item, for the caller to free with
/// `kmip_item_free`. A response that `version` cannot say is a
/// `KMIP_STATUS_INVALID_ARGUMENT`. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_response_to_item(
    operation: u32,
    response: *const c_void,
    version: u32,
    payload: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let version = crate::client::version(version)?;
        dispatch(
            operation,
            (Through::WriteResponse(response, payload), version),
        )?
    })
}

/// Fills a response structure with what a *Response Payload* item says: that
/// of an answer of `kmip_exchange_message` or `kmip_send_raw`. `response` is
/// the response structure of `operation` (`KMIP_OPERATION_*`), started from
/// its `_INIT` macro and freed with `kmip_response_free`. An item that is not
/// the payload of that operation in `version` is a
/// `KMIP_STATUS_INVALID_ARGUMENT` that names the field. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_response_from_item(
    operation: u32,
    payload: *const kmip_item,
    version: u32,
    response: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let version = crate::client::version(version)?;
        dispatch(
            operation,
            (Through::ReadResponse(payload, response), version),
        )?
    })
}

/// The fields of a payload of the program: those of a *Request Payload* item,
/// none if it is null.
pub(crate) fn given_payload(payload: *const kmip_item) -> Result<Vec<Ttlv>, Failure> {
    let Some(item) = item::given(payload)? else {
        return Ok(Vec::new());
    };
    match &item.value {
        Value::Structure(fields) if item.tag == Tag::RequestPayload => Ok(fields.clone()),
        _ => Err(Failure::argument(
            "payload is not a structure with the tag KMIP_TAG_REQUEST_PAYLOAD",
        )),
    }
}

/// Reads a payload of the program and what it is sent with.
///
/// # Safety
/// `payload` is null or an item of this library; `call` is null or points
/// to a `kmip_call` the caller initialised.
pub(crate) unsafe fn numbered_request(
    payload: *const kmip_item,
    call: *const kmip_call,
    context: Context,
) -> Result<(Vec<Ttlv>, CallOptions), Failure> {
    let payload = given_payload(payload)?;
    // SAFETY: the caller's promise.
    Ok((payload, unsafe { kmip_call::read(call, context) }?))
}

/// Asks for an operation by its number, with a payload the program writes
/// itself: `operation` is one of a vendor, 0x80000000 to 0x8FFFFFFF, which KMIP
/// does not define, or, from 1.5.0 on, one of KMIP (`KMIP_OPERATION_*`), and
/// `payload` a *Request Payload* item with its fields (`kmip_item_structure`),
/// or null if it has none. `response_payload` receives the payload of the
/// response as the server sent it, a *Response Payload* item for the caller to
/// free with `kmip_item_free`.
///
/// It is a call as any other: the version, the credentials and the header
/// of the connection, with what `call` says (it may be null), its errors,
/// its trace. **The payload is sent as given**, and none of its fields is
/// checked. An operation of KMIP is sent again (`kmip_options.retry`), and its
/// answer compared with the object it named (`identifier_check`), as with its own
/// function. The library cannot know what one of a vendor does, so that request
/// is only sent again if nothing of it had been sent. A number of neither, or an
/// operation the version of the connection does not have, fails with
/// `KMIP_STATUS_INVALID_REQUEST` and nothing is sent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_send_operation(
    client: *mut kmip_client,
    operation: u32,
    payload: *const kmip_item,
    call: *const kmip_call,
    response_payload: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: null or a client of the caller (kmipkit.h).
        let client = unsafe { kmip_client::of(client) }?;
        crate::client::place_for(response_payload)?;
        let context = Context {
            version: client.version(),
        };
        // SAFETY: the caller's promises, passed on.
        let (payload, options) = unsafe { numbered_request(payload, call, context) }?;
        let answer = client.send_operation(operation, payload, &options)?;
        crate::client::hand_over(response_payload, answer)
    })
}

/// Reads a message the program encoded itself and what it is sent with.
///
/// # Safety
/// `message` points to `len` bytes; `call` is null or points to a `kmip_call`
/// the caller initialised.
pub(crate) unsafe fn encoded<'a>(
    message: *const u8,
    len: usize,
    call: *const kmip_call,
    context: Context,
) -> Result<(&'a [u8], CallOptions), Failure> {
    // SAFETY: the caller's promise.
    let message = unsafe { (kmip_bytes { data: message, len }).lent() }?
        .ok_or_else(|| Failure::argument("message is required"))?;
    // SAFETY: the caller's promise.
    let options = unsafe { kmip_call::read(call, context) }?;
    if options.values_as_given {
        return Err(Failure::argument(
            "values_as_given: a message already encoded is sent as it is",
        ));
    }
    Ok((message, options))
}

/// Sends a message the program encoded itself, the `message_len` bytes of
/// `message`, in TTLV, through the connection of the client, and gives the answer
/// in TTLV, whatever it says: `answer`, from `KMIP_BUFFER_INIT`, is for the caller
/// to free with `kmip_buffer_free`. From 1.5.0 on.
///
/// **The message is sent as it is.** The credentials of the client are not added,
/// nor anything of its header; the library does not check it, and it need not be
/// valid KMIP. A refusal of the server is an answer as any other. On a connection
/// in JSON or XML the message and its answer are translated, so there the message
/// has to be TTLV.
///
/// The connection is the client's: its limits of time and size hold, a lost one is
/// opened again, and the trace is told. The message is never sent again once it may
/// have reached the server, since the library does not know what it does. A request
/// hook is shown it, and may only let it go or refuse it: one it would add fields
/// to, or that is not a request it can be shown, is not sent
/// (`KMIP_STATUS_REFUSED`). Of `call`, which may be null, only
/// `exchange_timeout_ms`, the settings of JSON and XML and `keep_unread_answer` are
/// for such a message: anything else that is given is refused, and nothing is sent,
/// but for what is so anyway (`KMIP_IDENTIFIER_CHECK_OFF`,
/// `KMIP_UNREADABLE_ATTRIBUTES_FAIL`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_exchange(
    client: *mut kmip_client,
    message: *const u8,
    message_len: usize,
    call: *const kmip_call,
    answer: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: null or a client of the caller (kmipkit.h).
        let client = unsafe { kmip_client::of(client) }?;
        // Before anything is sent.
        // SAFETY: a buffer of the caller, which starts with its size.
        unsafe { kmip_buffer::check(answer) }?;
        let context = Context {
            version: client.version(),
        };
        // SAFETY: the caller's promises, passed on.
        let (message, options) = unsafe { encoded(message, message_len, call, context) }?;
        let received = client.exchange_message(message, &options)?;
        // SAFETY: checked above.
        unsafe { kmip_buffer::give(answer, received.to_vec()) }
    })
}

/// What to do with a request that is not sent.
#[derive(Clone, Copy)]
pub(crate) enum Asked {
    /// Only check it.
    Validity,
    /// Describe the message it would be.
    Preview(*mut *mut c_char),
}

impl Asked {
    /// The place for the text, checked.
    pub(crate) fn checked(self) -> Result<Asked, Failure> {
        match self {
            Asked::Preview(text) if text.is_null() => Err(Failure::argument("text is required")),
            asked => Ok(asked),
        }
    }

    /// Gives the caller what it asked for.
    pub(crate) fn answer(self, preview: Option<String>) {
        if let (Asked::Preview(text), Some(preview)) = (self, preview) {
            // SAFETY: the caller gave a place for one pointer.
            unsafe { text.write(memory::owned_text(&preview)) };
        }
    }

    pub(crate) fn wants_text(self) -> bool {
        matches!(self, Asked::Preview(_))
    }
}

/// Checks a request with `validate` or describes it with `preview`,
/// whichever is asked.
pub(crate) fn check<E>(
    asked_text: bool,
    validate: impl FnOnce() -> Result<(), E>,
    preview: impl FnOnce() -> Result<String, E>,
) -> Result<Option<String>, E> {
    if asked_text {
        preview().map(Some)
    } else {
        validate().map(|()| None)
    }
}

/// What checks a request as it would send it: a client, or a pool without
/// a connection.
trait Checks {
    fn version(&self) -> Version;
    fn validate<O: Operation>(&self, request: &O, options: &CallOptions) -> Result<(), Error>;
    fn preview<O: Operation>(&self, request: &O, options: &CallOptions) -> Result<String, Error>;
}

impl Checks for Client {
    fn version(&self) -> Version {
        Client::version(self)
    }

    fn validate<O: Operation>(&self, request: &O, options: &CallOptions) -> Result<(), Error> {
        self.validate_request(request, options)
    }

    fn preview<O: Operation>(&self, request: &O, options: &CallOptions) -> Result<String, Error> {
        self.preview_request(request, options)
    }
}

impl Checks for Pool {
    fn version(&self) -> Version {
        self.checked_version()
    }

    fn validate<O: Operation>(&self, request: &O, options: &CallOptions) -> Result<(), Error> {
        self.validate_request(request, options)
    }

    fn preview<O: Operation>(&self, request: &O, options: &CallOptions) -> Result<String, Error> {
        self.preview_request(request, options)
    }
}

struct Checking<'a, C> {
    by: &'a C,
    request: *const c_void,
    call: *const kmip_call,
    asked: Asked,
}

impl<C: Checks> Visitor for Checking<'_, C> {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        let context = Context {
            version: self.by.version(),
        };
        // SAFETY: the structure is the one of the operation (kmipkit.h).
        let (request, options) = unsafe { called::<Rq>(self.request, self.call, context) }?;
        let preview = check(
            self.asked.wants_text(),
            || self.by.validate(&request, &options),
            || self.by.preview(&request, &options),
        )?;
        self.asked.answer(preview);
        Ok(())
    }
}

/// Checks, without sending anything, everything about a request that needs
/// no server: that it can be written in the KMIP version of the connection
/// (every field, attribute and enumeration value exists in it), that it
/// uses nothing of a vendor that the declared product does not have, and
/// that it fits in a message. `operation`, `request` and `call` (which may
/// be null) are as in `kmip_send_with`, which makes the same checks:
/// calling this first is never necessary.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_request_validate(
    client: *mut kmip_client,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: null or a client of the caller (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        let asked = Asked::Validity;
        dispatch(
            operation,
            Checking {
                by: &*client,
                request,
                call,
                asked,
            },
        )?
    })
}

/// The whole message `kmip_send_with` would send for the request, as
/// readable text without the values that may be secret, after the checks
/// of `kmip_request_validate`. Nothing is sent. `text` receives it, for the
/// caller to free with `kmip_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_request_preview(
    client: *mut kmip_client,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    text: *mut *mut c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let asked = Asked::Preview(text).checked()?;
        // SAFETY: null or a client of the caller (kmipkit.h).
        let client = unsafe { kmip_client::of_stream(client) }?;
        dispatch(
            operation,
            Checking {
                by: &*client,
                request,
                call,
                asked,
            },
        )?
    })
}

/// `kmip_request_validate` for a request that would go through a client of
/// the pool. It needs no connection: it neither opens one nor waits for
/// one, sends nothing, and may be called from any thread.
///
/// The request is checked for the version of KMIP the pool speaks: the one
/// its first connection agreed on. Before the pool has opened one, it is the
/// newest of `kmip_options.versions`, or of all of them if it says none.
/// From 1.4.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_request_validate(
    pool_pointer: *const kmip_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let by = crate::client::pool(pool_pointer)?;
        let asked = Asked::Validity;
        dispatch(
            operation,
            Checking {
                by,
                request,
                call,
                asked,
            },
        )?
    })
}

/// `kmip_request_preview` for a request that would go through a client of
/// the pool: like `kmip_pool_request_validate`, it needs no connection.
/// `text` receives the message, for the caller to free with
/// `kmip_string_free`. From 1.4.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_pool_request_preview(
    pool_pointer: *const kmip_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    text: *mut *mut c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let asked = Asked::Preview(text).checked()?;
        let by = crate::client::pool(pool_pointer)?;
        dispatch(
            operation,
            Checking {
                by,
                request,
                call,
                asked,
            },
        )?
    })
}

/// Frees what a response structure points to and clears its `owner`. The
/// other fields are left as they were and must not be used afterwards.
/// `response` is a pointer to any `kmip_*_response`; null, a structure
/// never filled (from its `_INIT` macro, or `{0}`) and one whose `size` is
/// too small for the library to have filled it are accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_response_free(response: *mut c_void) {
    guard_void(|| {
        if response.is_null() {
            return;
        }
        // SAFETY: the first field of every response is its size (kmipkit.h).
        let size = unsafe { response.cast::<usize>().read_unaligned() };
        if size < RESPONSE_MINIMUM {
            // The library fills no response this small: nothing to free.
            return;
        }
        // SAFETY: the second field of every response is its owner.
        let owner = unsafe { response.cast::<usize>().add(1).cast::<*mut kmip_owner>() };
        // SAFETY: as above.
        unsafe {
            if !(*owner).is_null() {
                drop(Box::from_raw(*owner));
                owner.write(std::ptr::null_mut());
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::Identifier;
    use kmipkit::protocol::attributes::{Attribute, Name, RotateName};
    use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
    use kmipkit::protocol::operations::{
        LocateRequest, LocateResponse, Payload, QueryResponse, RegisterRequest, ServerInformation,
    };
    use kmipkit::spec::{
        CryptographicAlgorithm, ObjectType, Operation as OperationName, StorageStatusMask,
    };
    use kmipkit::{Error, Version};

    use kmipkit::protocol::as_received;
    use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
    use kmipkit::protocol::operations::PollResponse;

    use super::*;
    use crate::common;
    use crate::generated::locate::{kmip_locate_request, kmip_locate_response};
    use crate::generated::query::kmip_query_response;
    use crate::generated::register::kmip_register_request;
    use crate::status::{KMIP_STATUS_INTERNAL, KMIP_STATUS_INVALID_ARGUMENT};

    fn nothing_asked() -> LocateRequest {
        LocateRequest::default()
    }

    /// What a payload becomes in C, and back.
    fn there_and_back<S: Structure>(rust: &S::Rust, version: Version) -> S::Rust {
        let context = Context { version };
        let mut owner = kmip_owner::default();
        let mut structure = S::empty();
        structure.write(rust, &mut owner, context).unwrap();
        structure.read(context).unwrap()
    }

    /// A server may answer with what a later version defines: the library
    /// reads it, and so must C.
    #[test]
    fn what_a_later_version_defines_is_given_to_c_as_it_was_received() {
        use crate::attributes::kmip_attributes;
        let later = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::MlKem768.into());
        assert!(later.encode(Version::V2_1).is_err());
        let list = kmip_attributes::of(std::slice::from_ref(&later), Version::V2_1).unwrap();
        assert_eq!(list.items, [later.encode(Version::V3_0).unwrap()]);
        // An object no single version can write: a key of KMIP 3.0 read on 2.1.
        let key = KeyBlock::raw([7u8; 16], CryptographicAlgorithm::MlKem768, 128);
        let object = ManagedObject::PublicKey(key);
        assert!(object.encode(Version::V2_1).is_err());
        assert!(crate::convert::as_received(Version::V2_1, |v| object.encode(v)).is_ok());
        // What only the version of the answer defines, newer or older than
        // the connection's.
        let rotated = Attribute::RotateName(RotateName::new("r"));
        assert!(rotated.encode(Version::V2_0).is_err());
        let other = kmip_attributes::of(std::slice::from_ref(&rotated), Version::V2_0).unwrap();
        assert_eq!(other.items, [rotated.encode(Version::V3_0).unwrap()]);
        // And it is read as it is written, whatever the connection writes.
        assert_eq!(
            other.read(Version::V2_1).unwrap(),
            std::slice::from_ref(&rotated)
        );
        let structure = kmip_attributes::of(std::slice::from_ref(&rotated), Version::V2_1);
        assert_eq!(structure.unwrap().read(Version::V3_0).unwrap(), [rotated]);
        // What no version has is the fault of who answered.
        let none = |version| {
            Err(kmipkit::protocol::Error::NotInVersion {
                what: "it".into(),
                version,
            })
        };
        assert!(matches!(
            crate::convert::as_received(Version::V2_1, none),
            Err(Failure::Library(Error::InvalidResponse(_)))
        ));
        // What the caller gives is still checked against the version.
        assert!(list.read(Version::V2_1).is_ok());
        let context = Context {
            version: Version::V2_1,
        };
        let mut owner = kmip_owner::default();
        let mut structure = kmip_locate_request::empty();
        let asked = nothing_asked().with(|made| made.attributes = vec![later]);
        structure.write(&asked, &mut owner, context).unwrap();
        let read = structure.read(context).unwrap();
        assert!(read.attributes[0].encode(Version::V2_1).is_err());
    }

    /// Reads a payload as the response of an operation twice: as if the
    /// server had answered at once, in `version`, and through a *Poll*. The
    /// same is in C both times: read as each version, it gives the same.
    struct AtOnceAndPolled<'a> {
        fields: &'a [Ttlv],
        version: Version,
    }

    fn each_version<T>(of: impl Fn(Version) -> T) -> [T; Version::ALL.len()] {
        std::array::from_fn(|at| of(Version::ALL[at]))
    }

    impl Visitor for AtOnceAndPolled<'_> {
        type Output = Option<Result<(), String>>;

        fn visit<Rq, Rs>(self) -> Self::Output
        where
            Rq: Structure,
            Rs: Structure,
            Rq::Rust: Operation<Response = Rs::Rust>,
            Rs::Rust: Response,
        {
            let AtOnceAndPolled { fields, version } = self;
            // What the operation itself would refuse is not compared.
            let at_once = Rs::Rust::decode(fields, version).ok()?;
            let context = Context { version };
            let (mut owner, mut owner_of_poll) = (kmip_owner::default(), kmip_owner::default());
            let mut direct = Rs::empty();
            direct.write(&at_once, &mut owner, context).unwrap();
            let mut polled = kmip_poll_response::empty();
            polled.size = size_of::<kmip_poll_response>();
            let answer = PollResponse::decode(fields, version).unwrap();
            polled.write(&answer, &mut owner_of_poll, context).unwrap();
            let mut read = Rs::empty();
            let place = std::ptr::from_mut(&mut read);
            // SAFETY: every response starts with its size.
            unsafe { place.cast::<usize>().write(size_of::<Rs>()) };
            let visitor = FromPoll {
                polled: &raw const polled,
                version,
                response: place.cast(),
            };
            if let Err(why) = visitor.visit::<Rq, Rs>() {
                return Some(Err(format!("not read: {why:?}")));
            }
            let seen = |c: &Rs| {
                each_version(|version| {
                    let read = c.read(Context { version }).ok()?;
                    let written = as_received(|| each_version(|v| read.encode(v).ok()));
                    Some((written, read.extensions().to_vec()))
                })
            };
            let expected = seen(&direct);
            assert!(expected.iter().any(Option::is_some));
            let same = expected == seen(&read);
            // SAFETY: the response just filled.
            unsafe { kmip_response_free(place.cast()) };
            Some(same.then_some(()).ok_or_else(|| "another value".into()))
        }
    }

    /// Nothing is lost, changed or of another type because the answer came in
    /// a *Poll*, whichever version the server wrote it in: every response of
    /// the OASIS test cases, and every attribute there is.
    #[test]
    fn an_answer_polled_is_the_one_the_operation_gives_at_once() {
        let vendors = Ttlv::new(
            kmipkit::ttlv::TagId::new(0x54_0001).unwrap(),
            Value::TextString("of a vendor".into()),
        );
        let mut compared = [0; 3];
        let mut failures = Vec::new();
        let mut compare = |name: &str, operation: u32, fields: &[Ttlv], version: Version| {
            let mut fields = fields.to_vec();
            fields.push(vendors.clone());
            let fields = &fields;
            match dispatch(operation, AtOnceAndPolled { fields, version }).unwrap() {
                Some(Ok(())) => {
                    let place = Version::ALL.iter().position(|v| *v == version);
                    compared[place.unwrap()] += 1;
                }
                Some(Err(why)) => failures.push(format!("{name}, KMIP {version}: {why}")),
                None => {}
            }
        };
        common::for_each_message(|name, message| {
            let Ok(tree) = kmipkit::codec::xml::decode(message) else {
                return;
            };
            let Ok(response) = ResponseMessage::decode(&tree) else {
                return;
            };
            for item in response.batch_items {
                let operation = item.operation.and_then(|operation| operation.known());
                if let (Some(operation), Some(fields)) = (operation, item.payload) {
                    let version = response.header.version;
                    compare(name, operation.value(), &fields, version);
                }
            }
        });
        for (line, attribute) in crate::samples::attributes() {
            for &version in Version::ALL {
                let Ok(item) = attribute.encode(version) else {
                    continue;
                };
                let id = Identifier::from("id").encode(Tag::UniqueIdentifier, version);
                let fields = [id.unwrap(), Ttlv::structure(Tag::Attributes, vec![item])];
                let get = OperationName::GetAttributes.value();
                compare(line, get, &fields, version);
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(compared.iter().all(|count| *count > 100), "{compared:?}");
    }

    /// Takes the payload of a request or of a response to its structure and
    /// back, as a program of C does. What the operation refuses is not
    /// compared, and what it writes in another order is compared as it writes it.
    struct ThroughAStructure<'a> {
        fields: &'a [Ttlv],
        version: Version,
        request: bool,
    }

    impl Visitor for ThroughAStructure<'_> {
        type Output = Option<bool>;

        fn visit<Rq, Rs>(self) -> Self::Output
        where
            Rq: Structure,
            Rs: Structure,
            Rq::Rust: Operation<Response = Rs::Rust>,
            Rs::Rust: Response,
        {
            let ThroughAStructure {
                fields,
                version,
                request,
            } = self;
            let (tag, written) = if request {
                let rust = Rq::Rust::decode(fields, version).ok()?;
                (Tag::RequestPayload, rust.encode(version).ok()?)
            } else {
                let rust = Rs::Rust::decode(fields, version).ok()?;
                (Tag::ResponsePayload, rust.encode(version).ok()?)
            };
            let item = Ttlv::structure(tag, fields.to_vec());
            let mut back: *mut kmip_item = std::ptr::null_mut();
            let visit = |payload| {
                <(Through, Version) as Visitor>::visit::<Rq, Rs>((payload, version)).unwrap();
            };
            if request {
                let (mut structure, mut owner) = (Rq::empty(), std::ptr::null_mut());
                let place = std::ptr::from_mut(&mut structure);
                // SAFETY: every request starts with its size.
                unsafe { place.cast::<usize>().write(size_of::<Rq>()) };
                visit(Through::ReadRequest(&item, place.cast(), &mut owner));
                visit(Through::WriteRequest(place.cast(), &mut back));
                // SAFETY: the owner just given.
                unsafe { kmip_owner_free(owner) };
            } else {
                let mut structure = Rs::empty();
                let place = std::ptr::from_mut(&mut structure);
                // SAFETY: every response starts with its size.
                unsafe { place.cast::<usize>().write(size_of::<Rs>()) };
                visit(Through::ReadResponse(&item, place.cast()));
                visit(Through::WriteResponse(place.cast(), &mut back));
                // SAFETY: the response just filled.
                unsafe { kmip_response_free(place.cast()) };
            }
            // SAFETY: the item just made.
            Some(*unsafe { Box::from_raw(back) } == Ttlv::structure(tag, written))
        }
    }

    /// Every request and every response of the OASIS test cases.
    #[test]
    fn a_payload_is_the_same_through_the_structure_of_its_operation() {
        let mut compared = [0; 2];
        let mut failures = Vec::new();
        common::for_each_message(|name, message| {
            let Ok(tree) = kmipkit::codec::xml::decode(message) else {
                return;
            };
            let mut found = Vec::new();
            if let Ok(asked) = RequestMessage::decode(&tree) {
                let version = asked.header.version;
                for item in asked.batch_items {
                    found.push((Some(item.operation), Some(item.payload), version, true));
                }
            } else if let Ok(answered) = ResponseMessage::decode(&tree) {
                let version = answered.header.version;
                for item in answered.batch_items {
                    found.push((item.operation, item.payload, version, false));
                }
            }
            for (operation, fields, version, request) in found {
                let operation = operation.and_then(|operation| operation.known());
                let (Some(operation), Some(fields)) = (operation, fields) else {
                    continue;
                };
                let through = ThroughAStructure {
                    fields: &fields,
                    version,
                    request,
                };
                match dispatch(operation.value(), through).unwrap() {
                    Some(true) => compared[usize::from(request)] += 1,
                    Some(false) => failures.push(format!("{name}, {operation:?}, {version}")),
                    None => {}
                }
            }
        });
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(compared.iter().all(|count| *count > 500), "{compared:?}");
    }

    #[test]
    fn a_payload_is_the_same_after_crossing_to_c_and_back() {
        for &version in Version::ALL {
            // Numbers, a mask, an enumeration and attributes.
            let locate = nothing_asked().with(|made| {
                made.maximum_items = Some(10);
                made.storage_status_mask = Some(StorageStatusMask::ON_LINE_STORAGE);
                made.attributes = vec![
                    Attribute::Name(Name::new("a key")),
                    Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                    Attribute::CryptographicLength(256),
                ];
            });
            assert_eq!(
                there_and_back::<kmip_locate_request>(&locate, version),
                locate
            );

            // A list of identifiers.
            let located = LocateResponse::default().with(|made| {
                made.located_items = Some(2);
                made.unique_identifiers = vec![Identifier::from("one"), Identifier::from("two")];
            });
            let back = there_and_back::<kmip_locate_response>(&located, version);
            assert_eq!(back.unique_identifiers, located.unique_identifiers);
            assert_eq!(back.located_items, Some(2));

            // Lists of enumerations and of text, and a structure.
            let query = QueryResponse::default().with(|made| {
                made.operations = vec![OperationName::Create.into(), OperationName::Get.into()];
                made.object_types = vec![ObjectType::SymmetricKey.into()];
                made.vendor_identification = Some("a vendor".into());
                made.server_information = Some(
                    ServerInformation::default()
                        .with(|made| made.server_name = Some("a server".into())),
                );
            });
            let back = there_and_back::<kmip_query_response>(&query, version);
            assert_eq!(back.operations, query.operations);
            assert_eq!(back.vendor_identification, query.vendor_identification);
            assert_eq!(back.server_information, query.server_information);

            // An object, in a payload written by hand.
            let key = KeyBlock::raw([7u8; 16], CryptographicAlgorithm::Aes, 128);
            let register =
                RegisterRequest::new(ObjectType::SymmetricKey, ManagedObject::SymmetricKey(key))
                    .with(|made| made.attributes = vec![Attribute::Sensitive(true)]);
            assert_eq!(
                there_and_back::<kmip_register_request>(&register, version),
                register
            );
        }
    }

    #[test]
    fn a_request_from_an_older_header_reads_its_missing_fields_as_absent() {
        let context = Context {
            version: Version::V2_1,
        };
        let mut owner = kmip_owner::default();
        let mut full = kmip_locate_request::empty();
        let request = nothing_asked().with(|made| made.maximum_items = Some(3));
        full.write(&request, &mut owner, context).unwrap();
        let read = |structure: &kmip_locate_request| {
            let pointer: *const kmip_locate_request = structure;
            // SAFETY: a request structure, whose first field is its size.
            unsafe { super::request::<kmip_locate_request>(pointer.cast(), context) }
        };
        // The caller's structure ends after `maximum_items`.
        full.size = std::mem::offset_of!(kmip_locate_request, offset_items);
        assert_eq!(read(&full).unwrap().maximum_items, Some(3));

        // A structure whose size was never set is refused, not read.
        full.size = 0;
        let refused = read(&full);
        assert!(matches!(refused, Err(Failure::Argument(message)) if message.contains("_INIT")));
    }

    #[test]
    fn neither_a_failure_nor_a_panic_leaves_a_function_of_the_abi() {
        let mut error: *mut kmip_error = std::ptr::null_mut();
        let status = guard(&mut error, || Err(Failure::argument("wrong")));
        assert_eq!(status, KMIP_STATUS_INVALID_ARGUMENT);
        assert!(!error.is_null());
        // SAFETY: an error `guard` just made.
        unsafe { crate::status::kmip_error_free(error) };

        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let status = guard(std::ptr::null_mut(), || panic!("a defect"));
        std::panic::set_hook(hook);
        assert_eq!(status, KMIP_STATUS_INTERNAL);

        // SAFETY: nulls, which every function accepts or refuses.
        let status = unsafe {
            kmip_send(
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, KMIP_STATUS_INVALID_ARGUMENT);
    }
}
