//! *Destroy*: asks the server to destroy the key material of an object.
//!
//! Specification: *Destroy* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::layout::{Required, Target, Typed};

payload! {
    /// The request payload of *Destroy*.
    #[derive(Default)]
    pub struct DestroyRequest in RequestPayload {
        /// *Unique Identifier* of the object to destroy. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
    }
}

operation!(DestroyRequest, Destroy, DestroyResponse);

payload! {
    /// The response payload of *Destroy*.
    pub struct DestroyResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
