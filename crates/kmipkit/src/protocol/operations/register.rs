//! *Register*: stores on the server an object the client already has.
//!
//! Specification: *Register* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    AnyObject, Attributes, Enumerate, Optional, Required, StorageMasks, Typed,
};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{ObjectType, ProtectionStorageMask};

payload! {
    /// The request payload of *Register*.
    pub struct RegisterRequest in RequestPayload {
        /// *Object Type* of the object.
        pub object_type: Enumerated<ObjectType> = Required<Enumerate<ObjectType>>[ObjectType],
        /// *Attributes* to give the object.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
        /// The object.
        pub object: ManagedObject = AnyObject,
        /// *Protection Storage Masks*: the acceptable ways of protecting the
        /// object in storage, any of which the server may use.
        pub protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[ProtectionStorageMasks],
    }
    check |payload| super::check_object_type(payload.object_type, &payload.object)
}

operation!(RegisterRequest, Register, RegisterResponse);

payload! {
    /// The response payload of *Register*.
    pub struct RegisterResponse in ResponsePayload {
        /// *Unique Identifier* of the object registered.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
