//! *Activate*: makes an object usable for cryptographic operations (state
//! *Active*).
//!
//! Specification: *Activate* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::layout::{Required, Target, Typed};

payload! {
    /// The request payload of *Activate*.
    #[derive(Default)]
    pub struct ActivateRequest in RequestPayload {
        /// *Unique Identifier* of the object to activate. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
    }
}

operation!(ActivateRequest, Activate, ActivateResponse);

payload! {
    /// The response payload of *Activate*.
    pub struct ActivateResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
