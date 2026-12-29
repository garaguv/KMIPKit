//! *Revoke*: marks an object as deactivated or compromised.
//!
//! Specification: *Revoke* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used) and must give a *Revocation Reason*; in 3.0 the
//! identifier is required and the reason optional.

use crate::Version;
use crate::protocol::attributes::RevocationReason;
use crate::protocol::description::{Described, Form, V2};
use crate::protocol::fields::{Reader, Result, Writer};
use crate::protocol::layout::{DateTime, Field, Optional, Required, Target, Typed};
use crate::protocol::{Error, Identifier};
use crate::spec::Tag;
use crate::version::VersionSet;

payload! {
    /// The request payload of *Revoke*.
    pub struct RevokeRequest in RequestPayload {
        /// *Unique Identifier* of the object to revoke. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Revocation Reason*. Required in KMIP 2.x.
        pub revocation_reason: Option<RevocationReason> = Reason[RevocationReason],
        /// *Compromise Occurrence Date*: when the key was compromised, if
        /// that is the reason and it is known; in seconds since the Unix
        /// epoch.
        pub compromise_occurrence_date: Option<i64> = Optional<DateTime>[CompromiseOccurrenceDate],
    }
}

operation!(RevokeRequest, Revoke, RevokeResponse);

payload! {
    /// The response payload of *Revoke*.
    pub struct RevokeResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}

/// The *Revocation Reason* of the request: required in 2.x, optional in 3.0.
struct Reason;

impl Field for Reason {
    type Value = Option<RevocationReason>;
    const FORMS: &'static [Form] = RevocationReason::FORMS;
    const REQUIRED: VersionSet = V2;

    fn put(request: &mut Writer, tag: Tag, reason: &Option<RevocationReason>) -> Result<()> {
        match (request.version(), reason) {
            (Version::V2_0 | Version::V2_1, None) => Err(Error::Missing {
                parent: Tag::RequestPayload.into(),
                tag,
            }),
            (Version::V2_0 | Version::V2_1, Some(_)) | (Version::V3_0, _) => {
                <Optional<Typed<RevocationReason>> as Field>::put(request, tag, reason)
            }
        }
    }

    fn take(request: &mut Reader<'_>, tag: Tag) -> Result<Option<RevocationReason>> {
        match request.version() {
            Version::V2_0 | Version::V2_1 => {
                <Required<Typed<RevocationReason>> as Field>::take(request, tag).map(Some)
            }
            Version::V3_0 => <Optional<Typed<RevocationReason>> as Field>::take(request, tag),
        }
    }
}
