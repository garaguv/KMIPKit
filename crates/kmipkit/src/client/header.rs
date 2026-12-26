//! The fields of the *Request Header* that KMIP defines and the library has
//! no reason of its own to write: a program says them, for the connection,
//! for a batch or for one call.

use std::time::{SystemTime, UNIX_EPOCH};

use super::Error;
use crate::protocol::Enumerated;
use crate::protocol::message::RequestHeader;
use crate::spec::{AttestationType, Tag};

/// Whether a request carries the *Time Stamp* of its header, and which.
///
/// KMIP makes it optional in the request of a client and required in the
/// request of a server ("It is REQUIRED in a server request and response"):
/// so nothing said is [`Omitted`](TimeStamp::Omitted) for every request but
/// *Put* and *Notify*, which are a server's and carry [`Now`](TimeStamp::Now).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeStamp {
    /// The header has none.
    Omitted,
    /// The time of this machine when the message is made.
    Now,
    /// This time, in seconds since the Unix epoch.
    At(i64),
}

/// Fields of the *Request Header* that only a program can say: what it is
/// able to receive, what it attests and what it correlates the request
/// with. The library writes none of them by itself, but the *Time Stamp* of
/// a *Put* or a *Notify*.
///
/// They are said for the connection
/// ([`ClientBuilder::header_fields`](super::ClientBuilder::header_fields)),
/// for a batch ([`Batch::header_fields`](super::Batch::header_fields)) or
/// for one call ([`Call::header_fields`](super::Call::header_fields),
/// [`CallOptions::header_fields`](super::CallOptions::header_fields)): the
/// nearest that says a field is the one heard, field by field.
///
/// The rest of the header is not a program's to write: the *Protocol
/// Version* is the one agreed with the server, the *Authentication* the
/// credentials of the client, the *Batch Count* the number of requests, and
/// their order the one KMIP gives.
///
/// ```
/// use kmipkit::client::{HeaderFields, TimeStamp};
///
/// let fields = HeaderFields::new()
///     .maximum_response_size(65_536)
///     .time_stamp(TimeStamp::Now);
/// assert_eq!(fields.maximum_response_size, Some(65_536));
/// ```
///
/// It is `#[non_exhaustive]`: start from [`HeaderFields::new`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeaderFields {
    /// *Maximum Response Size*: the most bytes of TTLV the program is able
    /// to receive in the response. A server that would answer with more
    /// answers *Response Too Large* instead
    /// ([`Error::Server`] with that reason). The library never says it from
    /// its own limit ([`Limits`](crate::ttlv::Limits)), which is about what
    /// it reads and not about what the server writes.
    pub maximum_response_size: Option<i32>,
    /// *Server Correlation Value*: the text a server gave for its logs, in
    /// a request that goes with an earlier answer of it.
    pub server_correlation_value: Option<String>,
    /// *Attestation Capable Indicator*: whether the client is able to
    /// produce an attestation, should the server ask for one.
    pub attestation_capable: Option<bool>,
    /// *Attestation Type*: the kinds of attestation the client supports,
    /// one field each. Empty says nothing.
    pub attestation_types: Vec<Enumerated<AttestationType>>,
    /// *Time Stamp*: see [`TimeStamp`].
    pub time_stamp: Option<TimeStamp>,
}

impl HeaderFields {
    /// No field: what a request carries when nothing is said.
    pub fn new() -> HeaderFields {
        HeaderFields::default()
    }

    /// Sets [`maximum_response_size`](HeaderFields::maximum_response_size).
    pub fn maximum_response_size(mut self, bytes: i32) -> HeaderFields {
        self.maximum_response_size = Some(bytes);
        self
    }

    /// Sets [`server_correlation_value`](HeaderFields::server_correlation_value).
    pub fn server_correlation_value(mut self, value: impl Into<String>) -> HeaderFields {
        self.server_correlation_value = Some(value.into());
        self
    }

    /// Sets [`attestation_capable`](HeaderFields::attestation_capable).
    pub fn attestation_capable(mut self, capable: bool) -> HeaderFields {
        self.attestation_capable = Some(capable);
        self
    }

    /// Adds one to [`attestation_types`](HeaderFields::attestation_types).
    pub fn attestation_type(
        mut self,
        attestation_type: impl Into<Enumerated<AttestationType>>,
    ) -> HeaderFields {
        self.attestation_types.push(attestation_type.into());
        self
    }

    /// Sets [`time_stamp`](HeaderFields::time_stamp).
    pub fn time_stamp(mut self, time_stamp: TimeStamp) -> HeaderFields {
        self.time_stamp = Some(time_stamp);
        self
    }

    /// These fields, and those of `fallback` for what these do not say.
    pub fn or(self, fallback: &HeaderFields) -> HeaderFields {
        HeaderFields {
            maximum_response_size: self
                .maximum_response_size
                .or(fallback.maximum_response_size),
            server_correlation_value: self
                .server_correlation_value
                .or_else(|| fallback.server_correlation_value.clone()),
            attestation_capable: self.attestation_capable.or(fallback.attestation_capable),
            attestation_types: if self.attestation_types.is_empty() {
                fallback.attestation_types.clone()
            } else {
                self.attestation_types
            },
            time_stamp: self.time_stamp.or(fallback.time_stamp),
        }
    }

    /// Writes them in `header`. `of_a_server` says whether the message has
    /// a request only a server sends, which carries its time unless told
    /// otherwise.
    pub(crate) fn write(self, header: &mut RequestHeader, of_a_server: bool) -> Result<(), Error> {
        if self.maximum_response_size.is_some_and(|bytes| bytes <= 0) {
            return Err(Error::InvalidRequest(crate::protocol::Error::Invalid {
                tag: Tag::MaximumResponseSize.into(),
                reason: "a number of bytes above 0".into(),
            }));
        }
        header.maximum_response_size = self.maximum_response_size;
        header.server_correlation_value = self.server_correlation_value;
        header.attestation_capable_indicator = self.attestation_capable;
        header.attestation_types = self.attestation_types;
        let default = if of_a_server {
            TimeStamp::Now
        } else {
            TimeStamp::Omitted
        };
        header.time_stamp = match self.time_stamp.unwrap_or(default) {
            TimeStamp::Omitted => None,
            TimeStamp::Now => Some(now()),
            TimeStamp::At(seconds) => Some(seconds),
        };
        Ok(())
    }
}

/// Seconds since the Unix epoch.
fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |elapsed| elapsed.as_secs() as i64)
}
