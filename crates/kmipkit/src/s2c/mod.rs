//! Server-to-client operations: answering the requests a KMIP server sends.
//!
//! A server may push objects to a client (*Put*), tell it that attributes
//! changed (*Notify*), ask what it supports (*Query*, *Discover Versions*),
//! and ask for the other role on the connection (*Set Endpoint Role*). The
//! application says what to do with the first two by implementing
//! [`Handler`]; the library answers the others, unless the handler does, reads
//! the requests and writes the responses.
//!
//! ```no_run
//! use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
//! use kmipkit::s2c::{Handler, Refusal};
//!
//! struct Keys;
//!
//! impl Handler for Keys {
//!     fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
//!         println!("received {}", put.unique_identifier);
//!         Ok(())
//!     }
//!
//!     fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
//!         println!("{} changed", notification.unique_identifier);
//!         Ok(())
//!     }
//! }
//! ```
//!
//! Server requests arrive in one of two ways:
//!
//! - **On the client's own connection**, after the two ends exchange roles
//!   with *Set Endpoint Role*: [`Client::serve`](crate::Client::serve).
//! - **On a connection the server opens**, to a port the application listens
//!   on: [`transport::listener`] accepts it and
//!   [`serve`] answers on it.
//!
//! Both end in [`respond_with`], which turns one request message into its
//! response without any I/O, within the [`Limits`] of the connection
//! ([`Responder::limits`]): a request larger or deeper than they allow is
//! answered with an *Invalid Message* failure.
//!
//! The server is authenticated by TLS, when the connection is opened;
//! credentials in the header of its requests are not looked at.
//!
//! Specification: *Server-to-Client Operations* (KMIP 2.0, 2.1 and 3.0).

use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::Version;
use crate::codec::quoted_name;
use crate::protocol::message::{
    MessageExtension, RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader,
    ResponseMessage, request_version,
};
use crate::protocol::operations::{
    DiscoverVersionsRequest, DiscoverVersionsResponse, NotifyRequest, NotifyResponse, Payload,
    ProtocolVersion, PutRequest, PutResponse, QueryRequest, QueryResponse, SetEndpointRoleRequest,
    SetEndpointRoleResponse,
};
use crate::protocol::{self, Enumerated};
use crate::spec::{
    BatchErrorContinuationOption, EndpointRole, Enumeration, ObjectType, Operation, QueryFunction,
    ResultReason, ResultStatus, Tag,
};
use crate::transport::{self, Responder};
use crate::ttlv::{self, EncodeError, Limits, TagId, Ttlv};

/// The operations a server may ask of a client.
pub const OPERATIONS: &[Operation] = &[
    Operation::DiscoverVersions,
    Operation::Notify,
    Operation::Put,
    Operation::Query,
    Operation::SetEndpointRole,
];

/// What the application does with what a server sends.
pub trait Handler {
    /// The server sent an object, new or replacing another. Returning `Ok`
    /// tells the server the client has it.
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal>;

    /// The server says attributes of an object changed or were deleted.
    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal>;

    /// The server asks what the client supports. The default answer lists
    /// the operations of this module and every object type of `version`;
    /// override it to say more (*Vendor Identification*, profiles...) or
    /// less.
    ///
    /// An answer with *Application Namespace*, *Defaults Information*,
    /// *Protection Storage Masks* or *Credential Information*, which KMIP has
    /// in that of a server alone (§6.2.4 of KMIP 2.0, 2.1 and 3.0), is not sent: the server gets a failure.
    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, Refusal> {
        Ok(default_query(&query, version))
    }

    /// The server asks which versions of KMIP the client speaks. The default
    /// is [`default_discover_versions`]; override it to say fewer, or in
    /// another order. One that the default does not have is not sent: the
    /// server gets a failure.
    fn on_discover_versions(
        &mut self,
        request: DiscoverVersionsRequest,
        version: Version,
    ) -> Result<DiscoverVersionsResponse, Refusal> {
        let _ = version;
        Ok(default_discover_versions(&request))
    }

    /// The server asks this program to take a role on the connection: the
    /// [`EndpointRole`] of the request, and that of the answer, are of **this**
    /// end, not of the server. While this end is the
    /// [`Server`](EndpointRole::Server), it is the other that sends requests;
    /// once it is the [`Client`](EndpointRole::Client), it is this one.
    ///
    /// So a server that is done asks for `Client`. Answer `Client`, as the
    /// default does ([`default_set_endpoint_role`]), and the next request is
    /// yours to send: [`serve`] returns [`End::RolesRestored`]. Refuse, or
    /// answer `Server`, and the next request is still the server's: [`serve`]
    /// goes on. A role that KMIP does not have is refused without asking.
    ///
    /// A refusal leaves the role as it was, and what counts is the role at the end
    /// of the message: with two of these requests in one, `Client` answered to
    /// the first and a refusal of the second leave this end as the client.
    fn on_set_endpoint_role(
        &mut self,
        request: SetEndpointRoleRequest,
        version: Version,
    ) -> Result<SetEndpointRoleResponse, Refusal> {
        let _ = version;
        Ok(default_set_endpoint_role(&request))
    }

    /// The request for `operation` carries *Message Extensions*: what a
    /// vendor adds to a batch item. Asked only if there is one, about every
    /// request of a message before any is performed. Returns the extensions
    /// to put in the response to this request. A refusal rejects the whole
    /// message, as KMIP says of a critical extension the receiver does not
    /// understand (*Message Extension*, KMIP 2.1 §9.13): no request of it is
    /// performed, and each is answered with the refusal.
    ///
    /// The default understands none: [`default_message_extensions`]. A
    /// handler that knows some gives the others to that function.
    fn on_message_extensions(
        &mut self,
        operation: Enumerated<Operation>,
        extensions: &[MessageExtension],
        version: Version,
    ) -> Result<Vec<MessageExtension>, Refusal> {
        let _ = (operation, version);
        default_message_extensions(extensions)
    }

    /// Told, before the requests of a message are answered, the KMIP
    /// version the message is written in: the one the payloads given to
    /// the other methods were read in. For a handler that converts them
    /// further and needs to know it; nothing, by default.
    fn on_message(&mut self, version: Version) {
        let _ = version;
    }

    /// Whether the connection is of no more use once a message was answered:
    /// [`serve`] ends then, as if the server had closed it. For the store of
    /// `kmipkit-agility`, which the program may let go. Not part of the API.
    #[doc(hidden)]
    fn over(&self) -> bool {
        false
    }
}

/// Why a request of the server is refused: what the response carries as
/// *Result Reason* and *Result Message*.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refusal {
    /// *Result Reason*.
    pub reason: ResultReason,
    /// *Result Message*: text for people.
    pub message: String,
}

impl Refusal {
    /// A refusal with this reason and message.
    pub fn new(reason: ResultReason, message: impl Into<String>) -> Refusal {
        Refusal {
            reason,
            message: message.into(),
        }
    }
}

/// The response to a request message, and the role this end has after it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reply {
    /// The encoded response message.
    pub message: Vec<u8>,
    /// [`EndpointRole::Server`] while the peer may keep sending requests;
    /// [`EndpointRole::Client`] once it asked, with *Set Endpoint Role*, to
    /// have the roles back as they were.
    pub role: EndpointRole,
}

/// Why [`serve`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum End {
    /// The server closed the connection.
    Closed,
    /// The server gave the client its role back (*Set Endpoint Role*): the
    /// connection is the client's to send requests on again.
    RolesRestored,
}

/// Answers the requests that arrive on `connection` until the server closes
/// it or gives the client role back. Each request is read within the
/// limits of the connection ([`Responder::limits`]).
pub fn serve(
    connection: &mut dyn Responder,
    handler: &mut dyn Handler,
) -> Result<End, transport::Error> {
    let limits = connection.limits();
    while let Some(request) = connection.receive()? {
        // Erased when dropped: a Put carries an object.
        let request = Zeroizing::new(request);
        let reply = respond_with(handler, &request, now(), &limits);
        connection.reply(&reply.message)?;
        if reply.role == EndpointRole::Client {
            return Ok(End::RolesRestored);
        }
        if handler.over() {
            break;
        }
    }
    Ok(End::Closed)
}

/// Seconds since the Unix epoch, for the time stamp of a response.
fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// Turns one encoded request message into its encoded response, asking
/// `handler` what to do with each *Put* and *Notify*. `now` is the time
/// stamp of the response, in seconds since the Unix epoch.
///
/// Every request gets a response: one that cannot be read is answered with
/// an *Invalid Message* failure, in the KMIP version its header says, or in
/// the newest one if not even that can be read.
///
/// The requests of a batch are answered in order up to the first that fails,
/// as KMIP says, unless its *Batch Error Continuation Option* is *Continue*;
/// one that says *Undo* is refused whole (*Feature Not Supported*).
///
/// The request is read within the default [`Limits`] (16 MiB, 64 levels);
/// [`respond_with`] takes others.
pub fn respond(handler: &mut dyn Handler, request: &[u8], now: i64) -> Reply {
    respond_with(handler, request, now, &Limits::default())
}

/// Like [`respond`], reading the request within `limits`: those of the
/// connection it arrived on, which [`serve`] gives
/// ([`Responder::limits`]). A request larger or nested deeper than they
/// allow is answered with an *Invalid Message* failure.
///
/// The response has at most as many bytes as the *Maximum Response Size* of the
/// request says and as `limits` let a message have (64 KiB if they are less:
/// they are for what arrives). The first request whose answer does not fit, with
/// the room to refuse the next one, is refused with *Response Too Large*, and those
/// after it are neither performed nor answered: what was performed is always
/// answered.
pub fn respond_with(handler: &mut dyn Handler, request: &[u8], now: i64, limits: &Limits) -> Reply {
    let request = ttlv::decode_with(request, limits)
        .map_err(|error| (Version::LATEST, error.to_string()))
        .and_then(|tree| {
            RequestMessage::decode(&tree).map_err(|error| {
                let version = request_version(&tree).unwrap_or(Version::LATEST);
                (version, error.to_string())
            })
        });
    let mut role = EndpointRole::Server;
    let asked = request.as_ref().ok();
    let asked = asked.and_then(|request| request.header.maximum_response_size);
    // In a negative number of bytes nothing fits, as in none.
    let asked = asked.map(|size| usize::try_from(size).unwrap_or(0));
    let most = asked
        .unwrap_or(usize::MAX)
        .min(limits.size().max(SMALLEST_ROOM));
    let response = match request {
        Ok(request) => {
            let version = request.header.version;
            handler.on_message(version);
            let on_error = request
                .header
                .batch_error_continuation_option
                .and_then(|option| option.known());
            let extended = if on_error == Some(BatchErrorContinuationOption::Undo) {
                // Nothing a handler did can be undone: "the request should
                // be rejected as not supported" (KMIP 3.0 §11.5).
                let why = "a client does not undo the requests of a batch";
                Err(Refusal::new(ResultReason::FeatureNotSupported, why))
            } else {
                request
                    .batch_items
                    .iter()
                    .map(|item| match &item.message_extensions[..] {
                        [] => Ok(Vec::new()),
                        given => handler.on_message_extensions(item.operation, given, version),
                    })
                    .collect::<Result<Vec<_>, _>>()
            };
            // Unless told to go on, a failure stops the batch: the requests
            // after it are neither performed nor answered.
            let go_on = on_error == Some(BatchErrorContinuationOption::Continue);
            let mut room = most.saturating_sub(around(version));
            let items = request.batch_items.iter();
            let mut answers = Vec::new();
            match extended {
                Ok(extended) => {
                    let mut items = items.zip(extended).peekable();
                    while let Some((item, extensions)) = items.next() {
                        // The room that refusing the request after this one takes:
                        // without it, what this one did could not be answered.
                        let next = items.peek().map_or(0, |(next, _)| {
                            size(&refused(next, version, too_large()), version).unwrap_or(0)
                        });
                        let goes_on = |answer: &ResponseBatchItem| answer.is_success() || go_on;
                        let fits = |answer: &ResponseBatchItem, size: usize| {
                            let after = if goes_on(answer) { next } else { 0 };
                            size.saturating_add(after) <= room
                        };
                        let before = role;
                        // What a Put and a Notify are answered with: if it does
                        // not fit, or cannot be written, they are not performed.
                        let plain = ResponseBatchItem {
                            unique_batch_item_id: item.unique_batch_item_id.clone(),
                            message_extensions: extensions,
                            ..ResponseBatchItem::success(echoed(item, version), Vec::new())
                        };
                        let (mut answered, mut bytes) = writable(plain, item, version);
                        if answered.is_success() && fits(&answered, bytes) {
                            let performed = ResponseBatchItem {
                                message_extensions: answered.message_extensions,
                                ..answer(handler, item, version, &mut role)
                            };
                            (answered, bytes) = writable(performed, item, version);
                            if !answered.is_success() {
                                role = before;
                            }
                        }
                        if !fits(&answered, bytes) {
                            role = before;
                            answers.push(refused(item, version, too_large()));
                            break;
                        }
                        room -= bytes;
                        let stops = !goes_on(&answered);
                        answers.push(answered);
                        if stops {
                            break;
                        }
                    }
                }
                Err(refusal) => {
                    for item in items {
                        let answered = refused(item, version, refusal.clone());
                        let size = size(&answered, version).unwrap_or(usize::MAX);
                        answers.push(answered);
                        if size > room {
                            // Said once, of the whole message.
                            answers = vec![failure(None, refusal)];
                            break;
                        }
                        room -= size;
                    }
                }
            }
            ResponseMessage {
                header: ResponseHeader::new(version, now),
                batch_items: answers,
            }
        }
        Err((version, why)) => {
            let refusal = Refusal::new(ResultReason::InvalidMessage, why);
            ResponseMessage {
                header: ResponseHeader::new(version, now),
                batch_items: vec![failure(None, refusal)],
            }
        }
    };
    let version = response.header.version;
    let written = encode(&response)
        .map_err(|why| Refusal::new(ResultReason::GeneralFailure, why))
        .and_then(|message| match message.len() > most {
            true => Err(too_large()),
            false => Ok(message),
        });
    let message = written.unwrap_or_else(|refusal| {
        // Not even the refusal of the first request fits: none was performed.
        // The server still gets an answer, which gives it no role.
        role = EndpointRole::Server;
        let response = ResponseMessage {
            header: ResponseHeader::new(version, now),
            batch_items: vec![failure(None, refusal)],
        };
        encode(&response).expect("a failure without an operation can always be written")
    });
    Reply { message, role }
}

/// The bytes a response may have however small the messages that are read:
/// the answer to a *Query* is longer than its request.
const SMALLEST_ROOM: usize = 64 * 1024;

/// The bytes of a response around its batch items: its header, with the
/// version, the time and, before 3.0, the number of items.
fn around(version: Version) -> usize {
    match Tag::BatchCount.is_defined_in(version) {
        true => 88,
        false => 72,
    }
}

/// The bytes of a batch item in the response, or why it cannot be written.
fn size(item: &ResponseBatchItem, version: Version) -> Result<usize, String> {
    let tree = item.encode(version).map_err(|error| error.to_string())?;
    if tree.find(TagId::REFUSED).is_some() {
        return Err(EncodeError::InvalidTag.to_string());
    }
    // Inside the message, which is the first level.
    ttlv::encoded_length(&tree, 2, Limits::default().depth()).map_err(|error| error.to_string())
}

/// `answered`, or the failure of `item` in its place if it cannot be written, and
/// its bytes.
fn writable(
    answered: ResponseBatchItem,
    item: &RequestBatchItem,
    version: Version,
) -> (ResponseBatchItem, usize) {
    match size(&answered, version) {
        Ok(bytes) => (answered, bytes),
        Err(why) => {
            let refusal = Refusal::new(ResultReason::GeneralFailure, why);
            let answered = refused(item, version, refusal);
            let bytes = size(&answered, version).unwrap_or(usize::MAX);
            (answered, bytes)
        }
    }
}

/// The operation of `item`, for its answer. One that `version` does not have is
/// said by its number, as the server wrote it: by its name it cannot be written.
fn echoed(item: &RequestBatchItem, version: Version) -> Enumerated<Operation> {
    match item.operation {
        Enumerated::Known(known) if !known.is_defined_in(version) => {
            Enumerated::Unknown(known.value())
        }
        operation => operation,
    }
}

/// The answer to `item` that says it was not performed, and why.
fn refused(item: &RequestBatchItem, version: Version, refusal: Refusal) -> ResponseBatchItem {
    ResponseBatchItem {
        unique_batch_item_id: item.unique_batch_item_id.clone(),
        ..failure(Some(echoed(item, version)), refusal)
    }
}

fn too_large() -> Refusal {
    Refusal::new(
        ResultReason::ResponseTooLarge,
        "the response would be larger than the server or this client takes: ask for less in one message",
    )
}

/// Encodes a response message, in TTLV.
fn encode(response: &ResponseMessage) -> Result<Vec<u8>, String> {
    let tree = response.encode().map_err(|error| error.to_string())?;
    ttlv::encode(&tree).map_err(|error| error.to_string())
}

/// The response batch item for one request batch item.
fn answer(
    handler: &mut dyn Handler,
    item: &RequestBatchItem,
    version: Version,
    role: &mut EndpointRole,
) -> ResponseBatchItem {
    let fields = item.payload.as_slice();
    let invalid = |error: crate::protocol::Error| {
        Refusal::new(ResultReason::InvalidMessage, error.to_string())
    };
    let payload = match item.operation.known() {
        Some(Operation::DiscoverVersions) => DiscoverVersionsRequest::decode(fields, version)
            .map_err(invalid)
            .and_then(|request| {
                let speaks = default_discover_versions(&request).protocol_versions;
                let response = handler.on_discover_versions(request, version)?;
                Ok(only_of(&response, &speaks)
                    .and_then(|()| written(&response, &response.extensions, version)))
            }),
        Some(Operation::Query) => QueryRequest::decode(fields, version)
            .map_err(invalid)
            .and_then(|query| handler.on_query(query, version))
            .map(|response| {
                of_a_client(&response)?;
                written(&response, &response.extensions, version)
            }),
        Some(Operation::Put) => PutRequest::decode(fields, version)
            .map_err(invalid)
            .and_then(|put| handler.on_put(put))
            .map(|()| PutResponse::default().encode(version)),
        Some(Operation::Notify) => NotifyRequest::decode(fields, version)
            .map_err(invalid)
            .and_then(|notification| handler.on_notify(notification))
            .map(|()| NotifyResponse::default().encode(version)),
        Some(Operation::SetEndpointRole) => SetEndpointRoleRequest::decode(fields, version)
            .map_err(invalid)
            .and_then(|request| match request.endpoint_role.known() {
                Some(_) => handler.on_set_endpoint_role(request, version),
                None => Err(Refusal::new(
                    ResultReason::InvalidField,
                    "unknown Endpoint Role",
                )),
            })
            .map(|response| {
                // By its number, which is what is sent, however the value was made.
                *role =
                    EndpointRole::from_value(response.endpoint_role.value()).ok_or_else(|| {
                        protocol::Error::Invalid {
                            tag: Tag::EndpointRole.into(),
                            reason: "the handler answered a role that KMIP does not have".into(),
                        }
                    })?;
                written(&response, &response.extensions, version)
            }),
        _ => Err(Refusal::new(
            ResultReason::OperationNotSupported,
            format!("a client does not perform {}", item.operation),
        )),
    };
    match payload {
        Ok(Ok(payload)) => ResponseBatchItem {
            unique_batch_item_id: item.unique_batch_item_id.clone(),
            ..ResponseBatchItem::success(item.operation, payload)
        },
        // What the handler returned cannot be written in this version.
        Ok(Err(error)) => {
            let refusal = Refusal::new(ResultReason::GeneralFailure, error.to_string());
            refused(item, version, refusal)
        }
        Err(refusal) => refused(item, version, refusal),
    }
}

/// The payload that a handler answered. Its extensions are of vendors: with a tag
/// of KMIP there, the answer would say what the library checked that it does not.
fn written(
    answer: &impl Payload,
    extensions: &[Ttlv],
    version: Version,
) -> Result<Vec<Ttlv>, protocol::Error> {
    match extensions.iter().find(|item| !item.tag.is_extension()) {
        None => answer.encode(version),
        Some(item) => Err(protocol::Error::Invalid {
            tag: item.tag,
            reason: "an extension of an answer has a tag of a vendor".into(),
        }),
    }
}

/// Checks that the versions of an answer to *Discover Versions* are of those that
/// the client speaks and the server listed.
fn only_of(
    answer: &DiscoverVersionsResponse,
    speaks: &[ProtocolVersion],
) -> Result<(), protocol::Error> {
    let other = |version: &&ProtocolVersion| !speaks.contains(version);
    match answer.protocol_versions.iter().find(other) {
        None => Ok(()),
        Some(version) => Err(protocol::Error::Invalid {
            tag: Tag::ProtocolVersion.into(),
            reason: format!(
                "KMIP {}.{} is not one that this client speaks and the server listed",
                version.major, version.minor
            ),
        }),
    }
}

/// Checks that the answer of a client to *Query* has only what KMIP says that it
/// has (§6.2.4 of KMIP 2.0, 2.1 and 3.0).
fn of_a_client(answer: &QueryResponse) -> Result<(), protocol::Error> {
    let of_a_server = [
        (
            !answer.application_namespaces.is_empty(),
            Tag::ApplicationNamespace,
        ),
        (
            answer.defaults_information.is_some(),
            Tag::DefaultsInformation,
        ),
        (
            answer.protection_storage_masks.is_some(),
            Tag::ProtectionStorageMasks,
        ),
        (
            answer.credential_information.is_some(),
            Tag::CredentialInformation,
        ),
    ];
    match of_a_server.into_iter().find(|(given, _)| *given) {
        None => Ok(()),
        Some((_, tag)) => Err(protocol::Error::Invalid {
            tag: tag.into(),
            reason: "a client does not say it in its answer to Query".into(),
        }),
    }
}

/// A failed batch item.
fn failure(operation: Option<Enumerated<Operation>>, refusal: Refusal) -> ResponseBatchItem {
    ResponseBatchItem {
        operation,
        unique_batch_item_id: None,
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(refusal.reason.into()),
        result_message: Some(refusal.message),
        asynchronous_correlation_value: None,
        payload: None,
        message_extensions: Vec::new(),
    }
}

/// The versions this library supports, its preferred (newest) first: all of
/// them, or those among the ones the server lists.
pub fn default_discover_versions(request: &DiscoverVersionsRequest) -> DiscoverVersionsResponse {
    let asked = &request.protocol_versions;
    let own = Version::ALL
        .iter()
        .copied()
        .rev()
        .map(ProtocolVersion::from);
    DiscoverVersionsResponse {
        protocol_versions: own
            .filter(|version| asked.is_empty() || asked.contains(version))
            .collect(),
        raw_ttlv: Default::default(),
        raw_json: Default::default(),
        raw_xml: Default::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
        message_extensions: Vec::new(),
    }
}

/// The answer to *Set Endpoint Role* that takes the role the server asks this end to
/// take.
pub fn default_set_endpoint_role(request: &SetEndpointRoleRequest) -> SetEndpointRoleResponse {
    SetEndpointRoleResponse {
        endpoint_role: request.endpoint_role,
        raw_ttlv: Default::default(),
        raw_json: Default::default(),
        raw_xml: Default::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
        message_extensions: Vec::new(),
    }
}

/// The answer to *Query* for a client that performs [`OPERATIONS`] and
/// accepts every object type of `version`.
pub fn default_query(query: &QueryRequest, version: Version) -> QueryResponse {
    let asks = |function: QueryFunction| query.query_functions.contains(&function.into());
    let defined = |versions: crate::VersionSet| versions.contains(version);
    let mut response = QueryResponse::default();
    if asks(QueryFunction::QueryOperations) {
        response.operations = OPERATIONS.iter().copied().map(Into::into).collect();
    }
    if asks(QueryFunction::QueryObjects) {
        response.object_types = ObjectType::ENTRIES
            .iter()
            .filter(|entry| defined(entry.versions))
            .map(|entry| entry.item.into())
            .collect();
    }
    response
}

/// The answer to *Message Extensions* for a handler that understands none
/// of `extensions`: they are ignored, and the response has none; if one is
/// critical, the message is refused (*Unknown Message Extension*), as KMIP
/// says.
pub fn default_message_extensions(
    extensions: &[MessageExtension],
) -> Result<Vec<MessageExtension>, Refusal> {
    match extensions
        .iter()
        .find(|extension| extension.criticality_indicator)
    {
        None => Ok(Vec::new()),
        Some(critical) => Err(Refusal::new(
            ResultReason::UnknownMessageExtension,
            format!(
                "a critical Message Extension of the vendor {} is not understood",
                quoted_name(&critical.vendor_identification)
            ),
        )),
    }
}

#[cfg(test)]
mod tests;
