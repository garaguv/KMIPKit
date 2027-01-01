//! *Get Attributes*: returns attributes of an object.
//!
//! Specification: *Get Attributes* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use super::AttributeReference;
use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{Attributes, Repeated, Required, Target, Typed};

payload! {
    /// The request payload of *Get Attributes*.
    #[derive(Default)]
    pub struct GetAttributesRequest in RequestPayload {
        /// *Unique Identifier* of the object whose attributes are wanted. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Attribute Reference*: the attributes wanted; all of them if
        /// empty.
        pub attribute_references: Vec<AttributeReference> = Repeated<Typed<AttributeReference>>[AttributeReference],
    }
}

operation!(GetAttributesRequest, GetAttributes, GetAttributesResponse);

payload! {
    /// The response payload of *Get Attributes*.
    pub struct GetAttributesResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Attributes*: those of the requested attributes that the object
        /// has.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
    }
}
