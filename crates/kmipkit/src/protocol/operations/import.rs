//! *Import*: stores an object exported from another server, keeping its
//! identifier and all of its attributes.
//!
//! Specification: *Import* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    AnyObject, Attributes, Boolean, Enumerate, Optional, Required, Typed,
};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{KeyWrapType, ObjectType};

payload! {
    /// The request payload of *Import*.
    pub struct ImportRequest in RequestPayload {
        /// *Unique Identifier* the object must have.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Object Type* of the object.
        pub object_type: Enumerated<ObjectType> = Required<Enumerate<ObjectType>>[ObjectType],
        /// *Replace Existing*: replace an object with the same identifier, if
        /// there is one, instead of failing.
        pub replace_existing: Option<bool> = Optional<Boolean>[ReplaceExisting],
        /// *Key Wrap Type*: if the key is wrapped, whether the server stores it
        /// as it is or unwraps it first.
        pub key_wrap_type: Option<Enumerated<KeyWrapType>> = Optional<Enumerate<KeyWrapType>>[KeyWrapType],
        /// *Attributes* of the object: all of them, as exported.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
        /// The object.
        pub object: ManagedObject = AnyObject,
    }
    check |payload| super::check_object_type(payload.object_type, &payload.object)
}

operation!(ImportRequest, Import, ImportResponse);

payload! {
    /// The response payload of *Import*.
    pub struct ImportResponse in ResponsePayload {
        /// *Unique Identifier* of the object imported.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
