//! *Delete Attribute*: removes an attribute, or one of its values, from an
//! object.
//!
//! Specification: *Delete Attribute* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use super::AttributeReference;
use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{OneAttribute, Optional, Required, Target, Typed};

payload! {
    /// The request payload of *Delete Attribute*.
    #[derive(Default)]
    pub struct DeleteAttributeRequest in RequestPayload {
        /// *Unique Identifier* of the object to delete the attribute from. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Current Attribute*: the attribute and value to delete.
        pub current_attribute: Option<Attribute> = Optional<OneAttribute>[CurrentAttribute],
        /// *Attribute Reference*: the attribute to delete, with all its
        /// values.
        pub attribute_reference: Option<AttributeReference> = Optional<Typed<AttributeReference>>[AttributeReference],
    }
}

operation!(
    DeleteAttributeRequest,
    DeleteAttribute,
    DeleteAttributeResponse
);

payload! {
    /// The response payload of *Delete Attribute*.
    pub struct DeleteAttributeResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
