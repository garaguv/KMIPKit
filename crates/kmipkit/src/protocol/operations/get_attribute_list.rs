//! *Get Attribute List*: returns which attributes an object has, without their
//! values.
//!
//! Specification: *Get Attribute List* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use super::AttributeReference;
use crate::protocol::Identifier;
use crate::protocol::layout::{Repeated, Required, Target, Typed};

payload! {
    /// The request payload of *Get Attribute List*.
    #[derive(Default)]
    pub struct GetAttributeListRequest in RequestPayload {
        /// *Unique Identifier* of the object whose attributes are listed. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
    }
}

operation!(
    GetAttributeListRequest,
    GetAttributeList,
    GetAttributeListResponse
);

payload! {
    /// The response payload of *Get Attribute List*.
    pub struct GetAttributeListResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Attribute Reference*: the attributes the object has.
        pub attribute_references: Vec<AttributeReference> = Repeated<Typed<AttributeReference>>[AttributeReference],
    }
}
