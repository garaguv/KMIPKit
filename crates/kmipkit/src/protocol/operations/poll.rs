//! *Poll*: asks for the result of an operation the server is performing
//! asynchronously.
//!
//! Specification: *Poll* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same request in the three versions; the response is that of the
//! operation polled, so its payload is kept as it came and read with
//! [`PollResponse::payload`] once the caller says which one it is.

use std::fmt;

use super::{Payload, Raw, RawMessages, Response};
use crate::Version;
use crate::protocol::fields::Result;
use crate::protocol::layout::{ByteString, Required};
use crate::protocol::message::MessageExtension;
use crate::ttlv::Ttlv;

payload! {
    /// The request payload of *Poll*.
    pub struct PollRequest in RequestPayload {
        /// *Asynchronous Correlation Value* of the request polled.
        pub asynchronous_correlation_value: Vec<u8> = Required<ByteString>[AsynchronousCorrelationValue],
    }
}

operation!(PollRequest, Poll, PollResponse);

/// The response payload of *Poll*: the response payload of the operation
/// polled, not yet read.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct PollResponse {
    /// The fields of the payload, except those with a vendor's tag.
    pub fields: Vec<Ttlv>,
    /// The response message as it arrived, if it was TTLV.
    pub raw_ttlv: Raw,
    /// The response message as it arrived, if it was JSON.
    pub raw_json: Raw,
    /// The response message as it arrived, if it was XML.
    pub raw_xml: Raw,
    /// The fields of the payload with a vendor's tag, as they arrived (see
    /// [`vendors`](crate::vendors)).
    pub extensions: Vec<Ttlv>,
    /// The attributes the server sent that could not be read, as they
    /// arrived, if the client was told to keep them instead of failing.
    pub unread_attributes: Vec<Ttlv>,
    /// The *Message Extensions* of the answer that are not critical, what a
    /// vendor says beside the payload. An answer with a critical one is an
    /// error.
    pub message_extensions: Vec<MessageExtension>,
}

impl fmt::Debug for PollResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct("PollResponse");
        shown.field("fields", &crate::codec::Hidden(&self.fields));
        payload! { @debug_extensions ResponsePayload self shown }
        shown.finish()
    }
}

impl PollResponse {
    /// Reads the payload as the response of the operation polled: for
    /// example, `payload::<CreateResponse>(version)` after polling a
    /// *Create*.
    pub fn payload<P: Payload>(&self, version: Version) -> Result<P> {
        P::decode(&self.fields, version)
    }
}

// Written by hand: the fields are those of another operation.
impl Response for PollResponse {
    fn set_raw(&mut self, raw: RawMessages) {
        self.raw_ttlv = raw.ttlv;
        self.raw_json = raw.json;
        self.raw_xml = raw.xml;
    }

    fn extensions(&self) -> &[Ttlv] {
        &self.extensions
    }

    fn unread_attributes(&self) -> &[Ttlv] {
        &self.unread_attributes
    }

    fn set_unread_attributes(&mut self, attributes: Vec<Ttlv>) {
        self.unread_attributes = attributes;
    }

    fn set_message_extensions(&mut self, extensions: Vec<MessageExtension>) {
        self.message_extensions = extensions;
    }
}

impl Payload for PollResponse {
    fn encode(&self, _version: Version) -> Result<Vec<Ttlv>> {
        Ok(self
            .fields
            .iter()
            .chain(&self.extensions)
            .cloned()
            .collect())
    }

    fn decode(fields: &[Ttlv], _version: Version) -> Result<PollResponse> {
        let (extensions, fields) = fields
            .iter()
            .cloned()
            .partition(|field| field.tag.is_extension());
        Ok(PollResponse {
            fields,
            raw_ttlv: Raw::default(),
            raw_json: Raw::default(),
            raw_xml: Raw::default(),
            extensions,
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        })
    }
}
