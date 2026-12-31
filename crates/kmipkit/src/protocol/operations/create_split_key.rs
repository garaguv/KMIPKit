//! *Create Split Key*: creates a key split into parts, or splits an existing
//! key.
//!
//! Specification: *Create Split Key* in *Client-to-Server Operations* (KMIP
//! 2.0, 2.1 and 3.0). The same payloads in the three versions.

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    Attributes, BigInteger, Enumerate, Integer, Optional, Repeated, Required, StorageMasks, Typed,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{ObjectType, ProtectionStorageMask, SplitKeyMethod};

payload! {
    /// The request payload of *Create Split Key*.
    pub struct CreateSplitKeyRequest in RequestPayload {
        /// *Object Type* to create: a split key.
        pub object_type: Enumerated<ObjectType> = Required<Enumerate<ObjectType>>[ObjectType],
        /// *Unique Identifier* of the key to split; a new key is generated if
        /// absent.
        pub unique_identifier: Option<Identifier> = Optional<Typed<Identifier>>[UniqueIdentifier],
        /// *Split Key Parts*: how many parts.
        pub split_key_parts: i32 = Required<Integer>[SplitKeyParts],
        /// *Split Key Threshold*: how many parts rebuild the key.
        pub split_key_threshold: i32 = Required<Integer>[SplitKeyThreshold],
        /// *Split Key Method*.
        pub split_key_method: Enumerated<SplitKeyMethod> = Required<Enumerate<SplitKeyMethod>>[SplitKeyMethod],
        /// *Prime Field Size*, a big integer, for the methods that use one.
        pub prime_field_size: Option<Vec<u8>> = Optional<BigInteger>[PrimeFieldSize],
        /// *Attributes* of the parts.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
        /// *Protection Storage Masks*: the acceptable ways of protecting the
        /// new object in storage, any of which the server may use.
        pub protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[ProtectionStorageMasks],
    }
}

operation!(
    CreateSplitKeyRequest,
    CreateSplitKey,
    CreateSplitKeyResponse
);

payload! {
    /// The response payload of *Create Split Key*.
    #[derive(Default)]
    pub struct CreateSplitKeyResponse in ResponsePayload {
        /// *Unique Identifier* of each part created.
        pub unique_identifiers: Vec<Identifier> = Repeated<Typed<Identifier>>[UniqueIdentifier],
    }
}
