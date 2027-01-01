//! *Archive*: tells the server the object may be moved to offline storage.
//!
//! Specification: *Archive* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::layout::{Required, Target, Typed};

payload! {
    /// The request payload of *Archive*.
    #[derive(Default)]
    pub struct ArchiveRequest in RequestPayload {
        /// *Unique Identifier* of the object to archive. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
    }
}

operation!(ArchiveRequest, Archive, ArchiveResponse);

payload! {
    /// The response payload of *Archive*.
    pub struct ArchiveResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
