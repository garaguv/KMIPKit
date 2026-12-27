//! Server-to-client operations: answering the requests a KMIP server sends.
//!
//! A server may push objects to a client (*Put*), tell it that attributes
//! changed (*Notify*), and ask what it supports (*Query*, *Discover
//! Versions*). The application says what to do with the first two by
//! implementing [`Handler`]; the library answers the other two, reads the
//! requests and writes the responses.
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
use crate::protocol::Enumerated;
use crate::protocol::message::{
    MessageExtension, RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader,
    ResponseMessage, request_version,
};
use crate::protocol::operations::{
    DiscoverVersionsRequest, DiscoverVersionsResponse, NotifyRequest, NotifyResponse, Payload,
    ProtocolVersion, PutRequest, PutResponse, QueryRequest, QueryResponse, SetEndpointRoleRequest,
    SetEndpointRoleResponse,
};
use crate::spec::{
    BatchErrorContinuationOption, EndpointRole, Enumeration, ObjectType, Operation, QueryFunction,
    ResultReason, ResultStatus,
};
use crate::transport::{self, Responder};
use crate::ttlv::{self, Limits};

/// The operations a server may ask of a client.
pub const OPERATIONS: [Operation; 5] = [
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
    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, Refusal> {
        Ok(default_query(&query, version))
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
            let mut stopped = false;
            let items = request.batch_items.iter();
            ResponseMessage {
                header: ResponseHeader::new(version, now),
                batch_items: match extended {
                    Ok(extended) => items
                        .zip(extended)
                        .map_while(|(item, extensions)| {
                            if stopped {
                                return None;
                            }
                            let answered = answer(handler, item, version, &mut role);
                            stopped = !answered.is_success() && !go_on;
                            Some(ResponseBatchItem {
                                message_extensions: extensions,
                                ..answered
                            })
                        })
                        .collect(),
                    Err(refusal) => items
                        .map(|item| ResponseBatchItem {
                            unique_batch_item_id: item.unique_batch_item_id.clone(),
                            ..failure(Some(item.operation), refusal.clone())
                        })
                        .collect(),
                },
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
    let message = encode(&response).unwrap_or_else(|why| {
        // A request the version of its message does not have is echoed in
        // its answer, which then cannot be written. The server still gets an
        // answer, which gives it no role.
        role = EndpointRole::Server;
        let refusal = Refusal::new(ResultReason::GeneralFailure, why);
        let response = ResponseMessage {
            header: ResponseHeader::new(version, now),
            batch_items: vec![failure(None, refusal)],
        };
        encode(&response).expect("a failure without an operation can always be written")
    });
    Reply { message, role }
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
            .map(|request| discover_versions(&request).encode(version)),
        Some(Operation::Query) => QueryRequest::decode(fields, version)
            .map_err(invalid)
            .and_then(|query| handler.on_query(query, version))
            .map(|response| response.encode(version)),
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
            .and_then(|request| {
                let asked = request.endpoint_role.known().ok_or_else(|| {
                    Refusal::new(ResultReason::InvalidField, "unknown Endpoint Role")
                })?;
                *role = asked;
                let response = SetEndpointRoleResponse {
                    endpoint_role: request.endpoint_role,
                    raw_ttlv: Default::default(),
                    raw_json: Default::default(),
                    raw_xml: Default::default(),
                    extensions: Vec::new(),
                    unread_attributes: Vec::new(),
                    message_extensions: Vec::new(),
                };
                Ok(response.encode(version))
            }),
        _ => Err(Refusal::new(
            ResultReason::OperationNotSupported,
            format!("a client does not perform {}", item.operation),
        )),
    };
    let mut response = match payload {
        Ok(Ok(payload)) => ResponseBatchItem::success(item.operation, payload),
        // What the handler returned cannot be written in this version.
        Ok(Err(error)) => {
            let refusal = Refusal::new(ResultReason::GeneralFailure, error.to_string());
            failure(Some(item.operation), refusal)
        }
        Err(refusal) => failure(Some(item.operation), refusal),
    };
    response.unique_batch_item_id = item.unique_batch_item_id.clone();
    response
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
fn discover_versions(request: &DiscoverVersionsRequest) -> DiscoverVersionsResponse {
    let asked = &request.protocol_versions;
    let own = Version::ALL.into_iter().rev().map(ProtocolVersion::from);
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

/// The answer to *Query* for a client that performs [`OPERATIONS`] and
/// accepts every object type of `version`.
pub fn default_query(query: &QueryRequest, version: Version) -> QueryResponse {
    let asks = |function: QueryFunction| query.query_functions.contains(&function.into());
    let defined = |versions: crate::VersionSet| versions.contains(version);
    let mut response = QueryResponse::default();
    if asks(QueryFunction::QueryOperations) {
        response.operations = OPERATIONS.map(Into::into).to_vec();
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
