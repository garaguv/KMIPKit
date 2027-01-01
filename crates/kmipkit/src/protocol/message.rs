//! Request and response messages.
//!
//! A message is a header and one or more batch items; each batch item is one
//! operation ([`RequestBatchItem`]) or its result ([`ResponseBatchItem`]).
//!
//! Specification: *Message Data Structures* and *Message Protocol Structures*
//! in KMIP 2.0, 2.1 and 3.0. KMIP 2.0 and 2.1 define identical messages.
//!
//! # Differences in KMIP 3.0
//!
//! All of them are handled in this file:
//!
//! | Field | 2.0, 2.1 | 3.0 |
//! |---|---|---|
//! | *Batch Count* (both headers) | required | removed: the count is the number of batch items |
//! | *Batch Order Option* (request header) | optional | removed: items are always processed in order |
//! | *Unique Batch Item ID* (batch items) | required when there are several items | removed: responses match requests by position |
//! | *Ephemeral* (request batch item) | Boolean | *Ephemeral* enumeration |
//!
//! The first three need no code: the generated tables say those tags do not
//! exist in 3.0, and the field helpers refuse to read or write them. *Batch
//! Count* is never stored: it is written from the number of items and checked
//! when reading.
//!
//! # Payloads
//!
//! The payload of a batch item depends on its operation, so this layer keeps
//! it as the list of its fields. The operation types decode it.
//!
//! ```
//! use kmipkit::Version;
//! use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
//! use kmipkit::spec::{Operation, Tag};
//!
//! let request = RequestMessage::new(
//!     Version::V2_1,
//!     vec![RequestBatchItem::new(Operation::DiscoverVersions, vec![])],
//! );
//! let tree = request.encode()?;
//! assert!(tree.child(Tag::RequestHeader).unwrap().child(Tag::BatchCount).is_some());
//! assert_eq!(RequestMessage::decode(&tree)?, request);
//! # Ok::<(), kmipkit::protocol::Error>(())
//! ```

use std::fmt;

use super::credential::{Credential, Nonce};
use super::fields::{self, Reader, Result, Writer};
use super::operations::ProtocolVersion;
use super::{Enumerated, Error};
use crate::codec::Hidden;
use crate::spec::{
    self, AsynchronousIndicator, AttestationType, BatchErrorContinuationOption, Enumeration,
    Operation, ResultReason, ResultStatus, Tag,
};
use crate::ttlv::{Ttlv, Value};
use crate::{Secret, Version};

/// A request: what a client sends to a server (or, for server-to-client
/// operations, a server to a client).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestMessage {
    /// *Request Header*.
    pub header: RequestHeader,
    /// The operations, in order. At least one.
    pub batch_items: Vec<RequestBatchItem>,
}

made! { RequestMessage }

/// The header of a request.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    /// *Protocol Version*: the version the whole message is written in.
    pub version: Version,
    /// *Maximum Response Size*, in bytes of TTLV.
    pub maximum_response_size: Option<i32>,
    /// *Client Correlation Value*: free text for the logs of both sides.
    pub client_correlation_value: Option<String>,
    /// *Server Correlation Value*.
    pub server_correlation_value: Option<String>,
    /// *Asynchronous Indicator*: whether the server may answer later.
    pub asynchronous_indicator: Option<Enumerated<AsynchronousIndicator>>,
    /// *Attestation Capable Indicator*.
    pub attestation_capable_indicator: Option<bool>,
    /// *Attestation Type*: the attestation types the client supports.
    pub attestation_types: Vec<Enumerated<AttestationType>>,
    /// The credentials of the *Authentication* structure; it is omitted when
    /// there are none.
    pub credentials: Vec<Credential>,
    /// *Batch Error Continuation Option*; *Stop* if absent.
    pub batch_error_continuation_option: Option<Enumerated<BatchErrorContinuationOption>>,
    /// *Batch Order Option*; true if absent. KMIP 2.0 and 2.1 only.
    pub batch_order_option: Option<bool>,
    /// *Time Stamp*, in seconds since the Unix epoch.
    pub time_stamp: Option<i64>,
}

made! { RequestHeader }

/// One operation of a request.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct RequestBatchItem {
    /// *Operation*.
    pub operation: Enumerated<Operation>,
    /// *Ephemeral*.
    pub ephemeral: Option<EphemeralSetting>,
    /// *Unique Batch Item ID*: required when the message has several items.
    /// KMIP 2.0 and 2.1 only.
    pub unique_batch_item_id: Option<Vec<u8>>,
    /// The fields of the *Request Payload*.
    pub payload: Vec<Ttlv>,
    /// *Message Extension*.
    pub message_extensions: Vec<MessageExtension>,
}

made! { RequestBatchItem }

/// The *Ephemeral* field of a request batch item, which changes type between
/// versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EphemeralSetting {
    /// KMIP 2.0 and 2.1: a Boolean; true asks the server not to return the
    /// *Data* output of the operation.
    Flag(bool),
    /// KMIP 3.0: which fields the server omits from the response payload.
    Mode(Enumerated<spec::Ephemeral>),
}

/// A response: the results of the batch items of a request.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseMessage {
    /// *Response Header*.
    pub header: ResponseHeader,
    /// The results, in order. At least one.
    pub batch_items: Vec<ResponseBatchItem>,
}

made! { ResponseMessage { header: ResponseHeader, } [batch_items] [] }

/// The header of a response.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHeader {
    /// *Protocol Version*: the version the whole message is written in.
    pub version: Version,
    /// *Time Stamp*, in seconds since the Unix epoch.
    pub time_stamp: i64,
    /// *Nonce*, for attestation.
    pub nonce: Option<Nonce>,
    /// *Server Hashed Password*: present if the request used a hashed
    /// password credential; the client must verify it.
    pub server_hashed_password: Option<Secret<Vec<u8>>>,
    /// *Attestation Type*: the attestation types the server accepts.
    pub attestation_types: Vec<Enumerated<AttestationType>>,
    /// *Client Correlation Value*.
    pub client_correlation_value: Option<String>,
    /// *Server Correlation Value*.
    pub server_correlation_value: Option<String>,
}

made! { ResponseHeader }

/// The result of one operation.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct ResponseBatchItem {
    /// *Operation*: present if the request batch item had one.
    pub operation: Option<Enumerated<Operation>>,
    /// *Unique Batch Item ID*: the one of the request batch item. KMIP 2.0
    /// and 2.1 only.
    pub unique_batch_item_id: Option<Vec<u8>>,
    /// *Result Status*.
    pub result_status: Enumerated<ResultStatus>,
    /// *Result Reason*: required when the operation failed.
    pub result_reason: Option<Enumerated<ResultReason>>,
    /// *Result Message*: text for people, not for programs.
    pub result_message: Option<String>,
    /// *Asynchronous Correlation Value*: present when the status is pending.
    pub asynchronous_correlation_value: Option<Vec<u8>>,
    /// The fields of the *Response Payload*, absent on failure.
    pub payload: Option<Vec<Ttlv>>,
    /// *Message Extension*.
    pub message_extensions: Vec<MessageExtension>,
}

made! { ResponseBatchItem { result_status: Enumerated<ResultStatus>, } [operation unique_batch_item_id result_reason result_message asynchronous_correlation_value payload message_extensions] [] }

/// A *Message Extension*: vendor-specific data attached to a batch item.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct MessageExtension {
    /// *Vendor Identification*.
    pub vendor_identification: String,
    /// *Criticality Indicator*: if true, a receiver that does not understand
    /// the extension must reject the whole message.
    pub criticality_indicator: bool,
    /// The fields of the *Vendor Extension* structure.
    pub vendor_extension: Vec<Ttlv>,
}

made! { MessageExtension { vendor_identification: String, criticality_indicator: bool, } [vendor_extension] [] }

// The payloads are raw trees, which `{:?}` would show whole: a key of a
// *Register* in the log of a request hook.

impl fmt::Debug for RequestBatchItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestBatchItem")
            .field("operation", &self.operation)
            .field("ephemeral", &self.ephemeral)
            .field("unique_batch_item_id", &self.unique_batch_item_id)
            .field("payload", &Hidden(&self.payload))
            .field("message_extensions", &self.message_extensions)
            .finish()
    }
}

impl fmt::Debug for ResponseBatchItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseBatchItem")
            .field("operation", &self.operation)
            .field("unique_batch_item_id", &self.unique_batch_item_id)
            .field("result_status", &self.result_status)
            .field("result_reason", &self.result_reason)
            .field("result_message", &self.result_message)
            .field(
                "asynchronous_correlation_value",
                &self.asynchronous_correlation_value,
            )
            .field("payload", &self.payload.as_deref().map(Hidden))
            .field("message_extensions", &self.message_extensions)
            .finish()
    }
}

impl fmt::Debug for MessageExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageExtension")
            .field("vendor_identification", &self.vendor_identification)
            .field("criticality_indicator", &self.criticality_indicator)
            .field("vendor_extension", &Hidden(&self.vendor_extension))
            .finish()
    }
}

// --- Requests -------------------------------------------------------------------

impl RequestMessage {
    /// A request with a default header for `version`.
    pub fn new(version: Version, batch_items: Vec<RequestBatchItem>) -> RequestMessage {
        RequestMessage {
            header: RequestHeader::new(version),
            batch_items,
        }
    }

    /// Writes the *Request Message* structure, in the header's version.
    pub fn encode(&self) -> Result<Ttlv> {
        let version = self.header.version;
        check_batch(Tag::RequestMessage, self.batch_items.len())?;
        check_identifiers(&self.batch_items, version)?;
        let mut message = Writer::new(Tag::RequestMessage, version)?;
        message.put_item(self.header.encode(Some(self.batch_items.len()))?);
        for item in &self.batch_items {
            message.put_item(item.encode(version)?);
        }
        Ok(message.finish())
    }

    /// Reads a *Request Message* structure.
    pub fn decode(item: &Ttlv) -> Result<RequestMessage> {
        let version = message_version(item, Tag::RequestMessage, Tag::RequestHeader)?;
        let mut message = Reader::new(item, Tag::RequestMessage, version)?;
        let (header, batch_count) =
            RequestHeader::decode(message.required(Tag::RequestHeader)?, version)?;
        let batch_items = message
            .repeated(Tag::BatchItem)
            .into_iter()
            .map(|item| RequestBatchItem::decode(item, version))
            .collect::<Result<Vec<_>>>()?;
        message.finish()?;
        check_batch(Tag::RequestMessage, batch_items.len())?;
        check_batch_count(batch_count, batch_items.len(), Tag::RequestHeader, version)?;
        check_identifiers(&batch_items, version)?;
        Ok(RequestMessage {
            header,
            batch_items,
        })
    }
}

/// The version the header of a request says, also when the rest of the
/// message cannot be read: a server answers in it a request that
/// [`RequestMessage::decode`] refuses. `None` if the header does not say a
/// version this library has.
///
/// ```
/// use kmipkit::Version;
/// use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, request_version};
/// use kmipkit::spec::Operation;
///
/// let item = RequestBatchItem::new(Operation::Ping, vec![]);
/// let mut tree = RequestMessage::new(Version::V2_1, vec![item]).encode()?;
/// let kmipkit::ttlv::Value::Structure(parts) = &mut tree.value else { unreachable!() };
/// parts.pop(); // without its only batch item
/// assert!(RequestMessage::decode(&tree).is_err());
/// assert_eq!(request_version(&tree), Some(Version::V2_1));
/// # Ok::<(), kmipkit::protocol::Error>(())
/// ```
pub fn request_version(request: &Ttlv) -> Option<Version> {
    message_version(request, Tag::RequestMessage, Tag::RequestHeader).ok()
}

/// The version the header of a message says, a request or a response. `None` for
/// another item, or a version this library does not have.
pub(crate) fn version_of(message: &Ttlv) -> Option<Version> {
    request_version(message)
        .or_else(|| message_version(message, Tag::ResponseMessage, Tag::ResponseHeader).ok())
}

impl RequestHeader {
    /// A header with only the protocol version.
    pub fn new(version: Version) -> RequestHeader {
        RequestHeader {
            version,
            maximum_response_size: None,
            client_correlation_value: None,
            server_correlation_value: None,
            asynchronous_indicator: None,
            attestation_capable_indicator: None,
            attestation_types: Vec::new(),
            credentials: Vec::new(),
            batch_error_continuation_option: None,
            batch_order_option: None,
            time_stamp: None,
        }
    }

    fn encode(&self, batch_count: Option<usize>) -> Result<Ttlv> {
        let version = self.version;
        let mut header = Writer::new(Tag::RequestHeader, version)?;
        header.put_item(protocol_version(version)?);
        header.put_optional(
            Tag::MaximumResponseSize,
            self.maximum_response_size.map(Value::Integer),
        )?;
        put_optional_text(
            &mut header,
            Tag::ClientCorrelationValue,
            &self.client_correlation_value,
        )?;
        put_optional_text(
            &mut header,
            Tag::ServerCorrelationValue,
            &self.server_correlation_value,
        )?;
        header.put_optional_enumeration(Tag::AsynchronousIndicator, self.asynchronous_indicator)?;
        header.put_optional(
            Tag::AttestationCapableIndicator,
            self.attestation_capable_indicator.map(Value::Boolean),
        )?;
        for attestation_type in &self.attestation_types {
            header.put_enumeration(Tag::AttestationType, *attestation_type)?;
        }
        if !self.credentials.is_empty() {
            let mut authentication = Writer::new(Tag::Authentication, version)?;
            for credential in &self.credentials {
                authentication.put_item(credential.encode(version)?);
            }
            header.put_item(authentication.finish());
        }
        header.put_optional_enumeration(
            Tag::BatchErrorContinuationOption,
            self.batch_error_continuation_option,
        )?;
        header.put_optional(
            Tag::BatchOrderOption,
            self.batch_order_option.map(Value::Boolean),
        )?;
        header.put_optional(Tag::TimeStamp, self.time_stamp.map(Value::DateTime))?;
        if let Some(items) = batch_count {
            put_batch_count(&mut header, items)?;
        }
        Ok(header.finish())
    }

    /// Returns the header and its *Batch Count*, if the version has one.
    fn decode(item: &Ttlv, version: Version) -> Result<(RequestHeader, Option<i32>)> {
        let mut header = Reader::new(item, Tag::RequestHeader, version)?;
        header.required(Tag::ProtocolVersion)?; // read by `message_version`
        let credentials = match header.optional(Tag::Authentication) {
            None => Vec::new(),
            Some(item) => {
                let mut authentication = Reader::new(item, Tag::Authentication, version)?;
                let first = authentication.required(Tag::Credential)?;
                let mut credentials = vec![Credential::decode(first, version)?];
                for credential in authentication.repeated(Tag::Credential) {
                    credentials.push(Credential::decode(credential, version)?);
                }
                authentication.finish()?;
                credentials
            }
        };
        let decoded = RequestHeader {
            version,
            maximum_response_size: header
                .optional(Tag::MaximumResponseSize)
                .map(fields::integer)
                .transpose()?,
            client_correlation_value: header
                .optional(Tag::ClientCorrelationValue)
                .map(fields::text)
                .transpose()?,
            server_correlation_value: header
                .optional(Tag::ServerCorrelationValue)
                .map(fields::text)
                .transpose()?,
            asynchronous_indicator: header
                .optional(Tag::AsynchronousIndicator)
                .map(fields::enumeration)
                .transpose()?,
            attestation_capable_indicator: header
                .optional(Tag::AttestationCapableIndicator)
                .map(fields::boolean)
                .transpose()?,
            attestation_types: header
                .repeated(Tag::AttestationType)
                .into_iter()
                .map(fields::enumeration)
                .collect::<Result<_>>()?,
            credentials,
            batch_error_continuation_option: header
                .optional(Tag::BatchErrorContinuationOption)
                .map(fields::enumeration)
                .transpose()?,
            batch_order_option: header
                .optional(Tag::BatchOrderOption)
                .map(fields::boolean)
                .transpose()?,
            time_stamp: header
                .optional(Tag::TimeStamp)
                .map(fields::date_time)
                .transpose()?,
        };
        let batch_count = take_batch_count(&mut header, version)?;
        header.finish()?;
        Ok((decoded, batch_count))
    }
}

impl RequestBatchItem {
    /// A batch item with an operation and its payload fields.
    pub fn new(
        operation: impl Into<Enumerated<Operation>>,
        payload: Vec<Ttlv>,
    ) -> RequestBatchItem {
        RequestBatchItem {
            operation: operation.into(),
            ephemeral: None,
            unique_batch_item_id: None,
            payload,
            message_extensions: Vec::new(),
        }
    }

    fn encode(&self, version: Version) -> Result<Ttlv> {
        let mut item = Writer::new(Tag::BatchItem, version)?;
        item.put_enumeration(Tag::Operation, self.operation)?;
        if let Some(ephemeral) = self.ephemeral {
            ephemeral.encode(&mut item)?;
        }
        put_optional_bytes(
            &mut item,
            Tag::UniqueBatchItemId,
            &self.unique_batch_item_id,
        )?;
        // A vendor says what the payload of its own operation is.
        if self.operation.known().is_some()
            && self
                .payload
                .iter()
                .any(|field| field.tag == Tag::RequestPayload)
        {
            return Err(Error::Invalid {
                tag: Tag::RequestPayload.into(),
                reason: "the payload of a batch item is its fields, without the Request Payload \
                         that has them"
                    .into(),
            });
        }
        item.put(Tag::RequestPayload, Value::Structure(self.payload.clone()))?;
        for extension in &self.message_extensions {
            item.put_item(extension.encode(version)?);
        }
        Ok(item.finish())
    }

    fn decode(item: &Ttlv, version: Version) -> Result<RequestBatchItem> {
        let mut item = Reader::new(item, Tag::BatchItem, version)?;
        let decoded = RequestBatchItem {
            operation: fields::enumeration(item.required(Tag::Operation)?)?,
            ephemeral: item
                .optional(Tag::Ephemeral)
                .map(|item| EphemeralSetting::decode(item, version))
                .transpose()?,
            unique_batch_item_id: item
                .optional(Tag::UniqueBatchItemId)
                .map(fields::bytes)
                .transpose()?,
            payload: fields::structure(item.required(Tag::RequestPayload)?)?.to_vec(),
            message_extensions: item
                .repeated(Tag::MessageExtension)
                .into_iter()
                .map(|item| MessageExtension::decode(item, version))
                .collect::<Result<_>>()?,
        };
        item.finish()?;
        Ok(decoded)
    }
}

impl EphemeralSetting {
    /// *Ephemeral* is a Boolean in KMIP 2.0 and 2.1 (*Request Batch Item*) and
    /// an Enumeration in KMIP 3.0.
    fn encode(self, item: &mut Writer) -> Result<()> {
        let version = item.version();
        match (version, self) {
            (Version::V2_0 | Version::V2_1, EphemeralSetting::Flag(flag)) => {
                item.put(Tag::Ephemeral, Value::Boolean(flag))
            }
            (Version::V3_0, EphemeralSetting::Mode(mode)) => {
                item.put_enumeration(Tag::Ephemeral, mode)
            }
            (Version::V2_0 | Version::V2_1, EphemeralSetting::Mode(_)) => {
                Err(Error::NotInVersion {
                    what: "Ephemeral as an Enumeration".into(),
                    version,
                })
            }
            (Version::V3_0, EphemeralSetting::Flag(_)) => Err(Error::NotInVersion {
                what: "Ephemeral as a Boolean".into(),
                version,
            }),
        }
    }

    fn decode(item: &Ttlv, version: Version) -> Result<EphemeralSetting> {
        match version {
            Version::V2_0 | Version::V2_1 => fields::boolean(item).map(EphemeralSetting::Flag),
            Version::V3_0 => fields::enumeration(item).map(EphemeralSetting::Mode),
        }
    }
}

// --- Responses ------------------------------------------------------------------

impl ResponseMessage {
    /// Writes the *Response Message* structure, in the header's version. A result
    /// that is *Operation Failed* needs its *Result Reason*.
    pub fn encode(&self) -> Result<Ttlv> {
        self.encode_with(ResponseBatchItem::encode)
    }

    /// Writes one that a server sent, as it is read: with no check of what a
    /// server has to say.
    pub(crate) fn encode_received(&self) -> Result<Ttlv> {
        self.encode_with(ResponseBatchItem::encode_received)
    }

    fn encode_with(&self, encode: fn(&ResponseBatchItem, Version) -> Result<Ttlv>) -> Result<Ttlv> {
        let version = self.header.version;
        check_batch(Tag::ResponseMessage, self.batch_items.len())?;
        let mut message = Writer::new(Tag::ResponseMessage, version)?;
        message.put_item(self.header.encode(Some(self.batch_items.len()))?);
        for item in &self.batch_items {
            message.put_item(encode(item, version)?);
        }
        Ok(message.finish())
    }

    /// Reads a *Response Message* structure.
    pub fn decode(item: &Ttlv) -> Result<ResponseMessage> {
        let version = message_version(item, Tag::ResponseMessage, Tag::ResponseHeader)?;
        ResponseMessage::decode_in(item, version)
    }

    /// The answer in `version`, that of its header, which this library does not speak, of a server that refused all it was asked: a server that cannot read
    /// a request, or not its version, may answer so. What says why is written the
    /// same in every version. `None` if anything may have been done: a payload is never
    /// read as if it were of another version, and one beside a refusal, or a value to
    /// ask later with, contradicts it. `None` too if there is no such version of KMIP, and
    /// if it does not answer what was `asked`: it is one refusal of the whole message,
    /// which names no operation, or one of each request, in order.
    pub(crate) fn refusal_in_another_version(
        item: &Ttlv,
        version: ProtocolVersion,
        asked: &[Enumerated<Operation>],
    ) -> Option<ResponseMessage> {
        if version.major < 1 || version.minor < 0 {
            return None;
        }
        // Up to 2.1 a header has a Batch Count.
        let like = if version.major < 3 {
            Version::V2_0
        } else {
            Version::V3_0
        };
        let message = ResponseMessage::decode_in(item, like).ok()?;
        let refused = |item: &ResponseBatchItem| {
            item.result_status == ResultStatus::OperationFailed
                && item.payload.is_none()
                && item.asynchronous_correlation_value.is_none()
        };
        let answers = match message.batch_items.as_slice() {
            [item] if item.operation.is_none() => true,
            items => {
                let same = |(item, asked): (&ResponseBatchItem, &Enumerated<Operation>)| {
                    item.operation.is_none_or(|operation| operation == *asked)
                };
                items.len() == asked.len() && items.iter().zip(asked).all(same)
            }
        };
        (answers && message.batch_items.iter().all(refused)).then_some(message)
    }

    fn decode_in(item: &Ttlv, version: Version) -> Result<ResponseMessage> {
        let mut message = Reader::new(item, Tag::ResponseMessage, version)?;
        let (header, batch_count) =
            ResponseHeader::decode(message.required(Tag::ResponseHeader)?, version)?;
        let batch_items = message
            .repeated(Tag::BatchItem)
            .into_iter()
            .map(|item| ResponseBatchItem::decode(item, version))
            .collect::<Result<Vec<_>>>()?;
        message.finish()?;
        check_batch(Tag::ResponseMessage, batch_items.len())?;
        check_batch_count(batch_count, batch_items.len(), Tag::ResponseHeader, version)?;
        Ok(ResponseMessage {
            header,
            batch_items,
        })
    }
}

impl ResponseHeader {
    /// A header with only the protocol version and the time stamp.
    pub fn new(version: Version, time_stamp: i64) -> ResponseHeader {
        ResponseHeader {
            version,
            time_stamp,
            nonce: None,
            server_hashed_password: None,
            attestation_types: Vec::new(),
            client_correlation_value: None,
            server_correlation_value: None,
        }
    }

    fn encode(&self, batch_count: Option<usize>) -> Result<Ttlv> {
        let version = self.version;
        let mut header = Writer::new(Tag::ResponseHeader, version)?;
        header.put_item(protocol_version(version)?);
        header.put(Tag::TimeStamp, Value::DateTime(self.time_stamp))?;
        if let Some(nonce) = &self.nonce {
            header.put_item(nonce.encode(version)?);
        }
        header.put_optional(
            Tag::ServerHashedPassword,
            self.server_hashed_password
                .as_ref()
                .map(|hash| Value::ByteString(hash.to_vec())),
        )?;
        for attestation_type in &self.attestation_types {
            header.put_enumeration(Tag::AttestationType, *attestation_type)?;
        }
        put_optional_text(
            &mut header,
            Tag::ClientCorrelationValue,
            &self.client_correlation_value,
        )?;
        put_optional_text(
            &mut header,
            Tag::ServerCorrelationValue,
            &self.server_correlation_value,
        )?;
        if let Some(items) = batch_count {
            put_batch_count(&mut header, items)?;
        }
        Ok(header.finish())
    }

    /// Returns the header and its *Batch Count*, if the version has one.
    fn decode(item: &Ttlv, version: Version) -> Result<(ResponseHeader, Option<i32>)> {
        let mut header = Reader::new(item, Tag::ResponseHeader, version)?;
        header.required(Tag::ProtocolVersion)?; // read by `message_version`
        let decoded = ResponseHeader {
            version,
            time_stamp: fields::date_time(header.required(Tag::TimeStamp)?)?,
            nonce: header
                .optional(Tag::Nonce)
                .map(|item| Nonce::decode(item, version))
                .transpose()?,
            server_hashed_password: header
                .optional(Tag::ServerHashedPassword)
                .map(fields::bytes)
                .transpose()?,
            attestation_types: header
                .repeated(Tag::AttestationType)
                .into_iter()
                .map(fields::enumeration)
                .collect::<Result<_>>()?,
            client_correlation_value: header
                .optional(Tag::ClientCorrelationValue)
                .map(fields::text)
                .transpose()?,
            server_correlation_value: header
                .optional(Tag::ServerCorrelationValue)
                .map(fields::text)
                .transpose()?,
        };
        let batch_count = take_batch_count(&mut header, version)?;
        header.finish()?;
        Ok((decoded, batch_count))
    }
}

impl ResponseBatchItem {
    /// A successful result with its payload fields.
    pub fn success(
        operation: impl Into<Enumerated<Operation>>,
        payload: Vec<Ttlv>,
    ) -> ResponseBatchItem {
        ResponseBatchItem {
            operation: Some(operation.into()),
            unique_batch_item_id: None,
            result_status: ResultStatus::Success.into(),
            result_reason: None,
            result_message: None,
            asynchronous_correlation_value: None,
            payload: Some(payload),
            message_extensions: Vec::new(),
        }
    }

    /// Whether the operation succeeded.
    pub fn is_success(&self) -> bool {
        self.result_status == ResultStatus::Success
    }

    pub(crate) fn encode(&self, version: Version) -> Result<Ttlv> {
        // "SHALL be present in responses that return a Result Status of Failure"
        // (*Result Reason*). One that a server sent without it is read.
        if self.result_status == ResultStatus::OperationFailed && self.result_reason.is_none() {
            return Err(Error::Missing {
                parent: Tag::BatchItem.into(),
                tag: Tag::ResultReason,
            });
        }
        self.encode_received(version)
    }

    fn encode_received(&self, version: Version) -> Result<Ttlv> {
        let mut item = Writer::new(Tag::BatchItem, version)?;
        item.put_optional_enumeration(Tag::Operation, self.operation)?;
        put_optional_bytes(
            &mut item,
            Tag::UniqueBatchItemId,
            &self.unique_batch_item_id,
        )?;
        item.put_enumeration(Tag::ResultStatus, self.result_status)?;
        item.put_optional_enumeration(Tag::ResultReason, self.result_reason)?;
        put_optional_text(&mut item, Tag::ResultMessage, &self.result_message)?;
        put_optional_bytes(
            &mut item,
            Tag::AsynchronousCorrelationValue,
            &self.asynchronous_correlation_value,
        )?;
        item.put_optional(
            Tag::ResponsePayload,
            self.payload.clone().map(Value::Structure),
        )?;
        for extension in &self.message_extensions {
            item.put_item(extension.encode(version)?);
        }
        Ok(item.finish())
    }

    fn decode(item: &Ttlv, version: Version) -> Result<ResponseBatchItem> {
        let mut item = Reader::new(item, Tag::BatchItem, version)?;
        let decoded = ResponseBatchItem {
            operation: item
                .optional(Tag::Operation)
                .map(fields::enumeration)
                .transpose()?,
            unique_batch_item_id: item
                .optional(Tag::UniqueBatchItemId)
                .map(fields::bytes)
                .transpose()?,
            result_status: fields::enumeration(item.required(Tag::ResultStatus)?)?,
            result_reason: item
                .optional(Tag::ResultReason)
                .map(fields::enumeration)
                .transpose()?,
            result_message: item
                .optional(Tag::ResultMessage)
                .map(fields::text)
                .transpose()?,
            asynchronous_correlation_value: item
                .optional(Tag::AsynchronousCorrelationValue)
                .map(fields::bytes)
                .transpose()?,
            payload: item
                .optional(Tag::ResponsePayload)
                .map(|payload| fields::structure(payload).map(<[Ttlv]>::to_vec))
                .transpose()?,
            message_extensions: item
                .repeated(Tag::MessageExtension)
                .into_iter()
                .map(|item| MessageExtension::decode(item, version))
                .collect::<Result<_>>()?,
        };
        item.finish()?;
        Ok(decoded)
    }
}

// --- Shared pieces ----------------------------------------------------------------

impl MessageExtension {
    fn encode(&self, version: Version) -> Result<Ttlv> {
        let mut extension = Writer::new(Tag::MessageExtension, version)?;
        extension.put(
            Tag::VendorIdentification,
            Value::TextString(self.vendor_identification.clone()),
        )?;
        extension.put(
            Tag::CriticalityIndicator,
            Value::Boolean(self.criticality_indicator),
        )?;
        extension.put(
            Tag::VendorExtension,
            Value::Structure(self.vendor_extension.clone()),
        )?;
        Ok(extension.finish())
    }

    fn decode(item: &Ttlv, version: Version) -> Result<MessageExtension> {
        let mut extension = Reader::new(item, Tag::MessageExtension, version)?;
        let decoded = MessageExtension {
            vendor_identification: fields::text(extension.required(Tag::VendorIdentification)?)?,
            criticality_indicator: fields::boolean(extension.required(Tag::CriticalityIndicator)?)?,
            vendor_extension: fields::structure(extension.required(Tag::VendorExtension)?)?
                .to_vec(),
        };
        extension.finish()?;
        Ok(decoded)
    }
}

// A message and a header are of the version they say, and not of the one they are
// asked in. *Batch Count* is of the message, which knows it: a header on its own is
// written without it, and read with it or without it.
macro_rules! message_items {
    ($message:ident, $header:ident) => {
        impl fields::Item for $message {
            fn encode(&self, _: Tag, _: Version) -> Result<Ttlv> {
                self.encode()
            }

            fn decode(item: &Ttlv, _: Tag, _: Version) -> Result<Self> {
                Self::decode(item)
            }
        }

        impl fields::Item for $header {
            fn encode(&self, _: Tag, _: Version) -> Result<Ttlv> {
                self.encode(None)
            }

            fn decode(item: &Ttlv, _: Tag, _: Version) -> Result<Self> {
                Self::decode(item, header_version(item)?).map(|(header, _)| header)
            }
        }
    };
}

message_items!(RequestMessage, RequestHeader);
message_items!(ResponseMessage, ResponseHeader);

macro_rules! part {
    ($name:ident) => {
        impl fields::Item for $name {
            fn encode(&self, _: Tag, version: Version) -> Result<Ttlv> {
                self.encode(version)
            }

            fn decode(item: &Ttlv, _: Tag, version: Version) -> Result<Self> {
                Self::decode(item, version)
            }
        }
    };
}

part!(RequestBatchItem);
part!(ResponseBatchItem);
part!(MessageExtension);

/// Checks that each of several requests of a message has a *Unique Batch
/// Item ID* of its own, where the version has them: "REQUIRED if Batch Count
/// > 1", to tell whose each answer is.
fn check_identifiers(items: &[RequestBatchItem], version: Version) -> Result<()> {
    if items.len() < 2 || !Tag::UniqueBatchItemId.is_defined_in(version) {
        return Ok(());
    }
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    for item in items {
        let id = item.unique_batch_item_id.as_ref().ok_or(Error::Missing {
            parent: Tag::BatchItem.into(),
            tag: Tag::UniqueBatchItemId,
        })?;
        if !seen.insert(id) {
            return Err(Error::Invalid {
                tag: Tag::UniqueBatchItemId.into(),
                reason: "two requests of the message have the same".into(),
            });
        }
    }
    Ok(())
}

/// The version a message declares in its header. It must be read before
/// anything else, because it decides how the rest is read.
fn message_version(message: &Ttlv, message_tag: Tag, header_tag: Tag) -> Result<Version> {
    if message.tag != message_tag {
        return Err(Error::WrongTag {
            expected: message_tag,
            found: message.tag,
        });
    }
    header_version(field(message, header_tag)?)
}

fn header_version(header: &Ttlv) -> Result<Version> {
    let protocol_version = field(header, Tag::ProtocolVersion)?;
    let major = fields::integer(field(protocol_version, Tag::ProtocolVersionMajor)?)?;
    let minor = fields::integer(field(protocol_version, Tag::ProtocolVersionMinor)?)?;
    if fields::structure(protocol_version)?.len() != 2 {
        return Err(Error::Invalid {
            tag: protocol_version.tag,
            reason: "must contain exactly a major and a minor version".into(),
        });
    }
    Version::from_parts(major, minor).ok_or(Error::UnsupportedVersion { major, minor })
}

/// The field of `parent` with tag `tag`, which must exist.
fn field(parent: &Ttlv, tag: Tag) -> Result<&Ttlv> {
    fields::structure(parent)?
        .iter()
        .find(|item| item.tag == tag)
        .ok_or(Error::Missing {
            parent: parent.tag,
            tag,
        })
}

fn protocol_version(version: Version) -> Result<Ttlv> {
    let mut protocol_version = Writer::new(Tag::ProtocolVersion, version)?;
    protocol_version.put(Tag::ProtocolVersionMajor, Value::Integer(version.major()))?;
    protocol_version.put(Tag::ProtocolVersionMinor, Value::Integer(version.minor()))?;
    Ok(protocol_version.finish())
}

/// A message has at least one batch item (*Batch Item*: "Yes" in the message
/// tables).
fn check_batch(message: Tag, items: usize) -> Result<()> {
    if items == 0 {
        return Err(Error::Missing {
            parent: message.into(),
            tag: Tag::BatchItem,
        });
    }
    Ok(())
}

/// Writes *Batch Count* in the versions that have it.
fn put_batch_count(header: &mut Writer, items: usize) -> Result<()> {
    if !Tag::BatchCount.is_defined_in(header.version()) {
        return Ok(());
    }
    let count = i32::try_from(items).map_err(|_| Error::Invalid {
        tag: Tag::BatchCount.into(),
        reason: "too many batch items".into(),
    })?;
    header.put(Tag::BatchCount, Value::Integer(count))
}

/// Reads *Batch Count*, if it is there.
fn take_batch_count(header: &mut Reader<'_>, version: Version) -> Result<Option<i32>> {
    if !Tag::BatchCount.is_defined_in(version) {
        return Ok(None);
    }
    let count = header.optional(Tag::BatchCount);
    count.map(fields::integer).transpose()
}

/// A message has its *Batch Count* in the versions that have it, and it is right.
fn check_batch_count(
    batch_count: Option<i32>,
    items: usize,
    header: Tag,
    version: Version,
) -> Result<()> {
    match batch_count {
        None if Tag::BatchCount.is_defined_in(version) => Err(Error::Missing {
            parent: header.into(),
            tag: Tag::BatchCount,
        }),
        Some(count) if usize::try_from(count) != Ok(items) => Err(Error::Invalid {
            tag: Tag::BatchCount.into(),
            reason: format!("is {count} but the message has {items} batch items"),
        }),
        _ => Ok(()),
    }
}

fn put_optional_text(writer: &mut Writer, tag: Tag, text: &Option<String>) -> Result<()> {
    writer.put_optional(tag, text.clone().map(Value::TextString))
}

fn put_optional_bytes(writer: &mut Writer, tag: Tag, bytes: &Option<Vec<u8>>) -> Result<()> {
    writer.put_optional(tag, bytes.clone().map(Value::ByteString))
}
