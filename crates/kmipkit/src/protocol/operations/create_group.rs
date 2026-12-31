//! *Create Group*: creates a group of users on the server.
//!
//! Specification: *Create Group* in *Client-to-Server Operations* (KMIP 3.0
//! only).

use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{Attributes, Required, Typed};

payload! {
    /// The request payload of *Create Group*.
    #[derive(Default)]
    pub struct CreateGroupRequest in RequestPayload {
        /// *Attributes* of the new object.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
    }
}

operation!(CreateGroupRequest, CreateGroup, CreateGroupResponse);

payload! {
    /// The response payload of *Create Group*.
    pub struct CreateGroupResponse in ResponsePayload {
        /// *Unique Identifier* of the new object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
