//! *Export*: returns an object with all of its attributes, to move it to
//! another server with *Import*.
//!
//! Specification: *Export* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use super::KeyWrappingSpecification;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    AnyObject, Attributes, Enumerate, Optional, Required, Target, Typed,
};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{KeyCompressionType, KeyFormatType, KeyWrapType, ObjectType};

payload! {
    /// The request payload of *Export*.
    #[derive(Default)]
    pub struct ExportRequest in RequestPayload {
        /// *Unique Identifier* of the object to export. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Key Format Type*: the format to return the key in.
        pub key_format_type: Option<Enumerated<KeyFormatType>> = Optional<Enumerate<KeyFormatType>>[KeyFormatType],
        /// *Key Wrap Type*: whether to return a wrapped key as it was
        /// registered or unwrapped.
        pub key_wrap_type: Option<Enumerated<KeyWrapType>> = Optional<Enumerate<KeyWrapType>>[KeyWrapType],
        /// *Key Compression Type*, for elliptic curve public keys.
        pub key_compression_type: Option<Enumerated<KeyCompressionType>> = Optional<Enumerate<KeyCompressionType>>[KeyCompressionType],
        /// *Key Wrapping Specification*: wrap the key before returning it.
        pub key_wrapping_specification: Option<KeyWrappingSpecification> = Optional<Typed<KeyWrappingSpecification>>[KeyWrappingSpecification],
    }
}

operation!(ExportRequest, Export, ExportResponse);

payload! {
    /// The response payload of *Export*.
    pub struct ExportResponse in ResponsePayload {
        /// *Object Type* of the object.
        pub object_type: Enumerated<ObjectType> = Required<Enumerate<ObjectType>>[ObjectType],
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Attributes*: all those of the object.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
        /// The object.
        pub object: ManagedObject = AnyObject,
    }
    check |payload| super::check_object_type(payload.object_type, &payload.object)
}
