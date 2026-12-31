//! *Locate*: finds the objects whose attributes match.
//!
//! Specification: *Locate* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). KMIP 2.x can restrict the search by *Object Group Member*; KMIP 3.0
//! by *Object Class Mask* instead.

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    Attributes, BitMask, Enumerate, Integer, Optional, Repeated, Required, Typed,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{ObjectClassMask, ObjectGroupMember, StorageStatusMask};

payload! {
    /// The request payload of *Locate*.
    #[derive(Default)]
    pub struct LocateRequest in RequestPayload {
        /// *Maximum Items*: return at most this many identifiers.
        pub maximum_items: Option<i32> = Optional<Integer>[MaximumItems],
        /// *Offset Items*: skip this many matches first.
        pub offset_items: Option<i32> = Optional<Integer>[OffsetItems],
        /// *Storage Status Mask*: search online objects, archived ones,
        /// destroyed ones or any combination (online only, if absent).
        pub storage_status_mask: Option<StorageStatusMask> = Optional<BitMask<StorageStatusMask>>[StorageStatusMask],
        /// *Object Group Member*: which members of an object group to return.
        /// KMIP 2.x.
        pub object_group_member: Option<Enumerated<ObjectGroupMember>> = Optional<Enumerate<ObjectGroupMember>>[ObjectGroupMember],
        /// *Object Class Mask*: which classes of object to search (user
        /// objects only, if absent). KMIP 3.0.
        pub object_class_mask: Option<ObjectClassMask> = Optional<BitMask<ObjectClassMask>>[ObjectClassMask],
        /// *Attributes* an object must have to match; all objects match if
        /// empty.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
    }
}

operation!(LocateRequest, Locate, LocateResponse);

payload! {
    /// The response payload of *Locate*.
    #[derive(Default)]
    pub struct LocateResponse in ResponsePayload {
        /// *Located Items*: how many objects match in total, which may be more
        /// than those returned.
        pub located_items: Option<i32> = Optional<Integer>[LocatedItems],
        /// *Unique Identifier* of each object found.
        pub unique_identifiers: Vec<Identifier> = Repeated<Typed<Identifier>>[UniqueIdentifier],
    }
}
