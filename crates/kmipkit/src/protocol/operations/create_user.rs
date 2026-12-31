//! *Create User*: creates a user on the server.
//!
//! Specification: *Create User* in *Client-to-Server Operations* (KMIP 3.0
//! only).

use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{Attributes, Required, Typed};

payload! {
    /// The request payload of *Create User*.
    #[derive(Default)]
    pub struct CreateUserRequest in RequestPayload {
        /// *Attributes* of the new object.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
    }
}

operation!(CreateUserRequest, CreateUser, CreateUserResponse);

payload! {
    /// The response payload of *Create User*.
    pub struct CreateUserResponse in ResponsePayload {
        /// *Unique Identifier* of the new object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
