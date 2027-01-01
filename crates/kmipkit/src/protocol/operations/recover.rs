//! *Recover*: brings an archived object back online.
//!
//! Specification: *Recover* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::layout::{Required, Target, Typed};

payload! {
    /// The request payload of *Recover*.
    #[derive(Default)]
    pub struct RecoverRequest in RequestPayload {
        /// *Unique Identifier* of the object to recover. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
    }
}

operation!(RecoverRequest, Recover, RecoverResponse);

payload! {
    /// The response payload of *Recover*.
    pub struct RecoverResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
