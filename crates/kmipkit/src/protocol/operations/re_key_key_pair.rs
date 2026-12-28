//! *Re-key Key Pair*: replaces a key pair with a new one that has the same
//! attributes.
//!
//! Specification: *Re-key Key Pair* in *Client-to-Server Operations* (KMIP
//! 2.0, 2.1 and 3.0). The request names the private key of the pair: in 2.x
//! with an optional *Private Key Unique Identifier* (the ID Placeholder if
//! absent), in 3.0 with a required *Unique Identifier*.

use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::description::Form;
use crate::protocol::fields::{Reader, Result, Writer};
use crate::protocol::layout::{
    Attributes, Field, Interval, Optional, Required, StorageMasks, Target, Typed,
};
use crate::spec::{ProtectionStorageMask, Tag};
use crate::version::VersionSet;

payload! {
    /// The request payload of *Re-key Key Pair*.
    #[derive(Default)]
    pub struct ReKeyKeyPairRequest in RequestPayload {
        /// The identifier of the private key of the pair to replace. `None`,
        /// only in KMIP 2.x, means the ID Placeholder.
        pub private_key_unique_identifier: Option<Identifier> = PrivateKey[PrivateKeyUniqueIdentifier],
        /// *Offset*: seconds between the *Initial Date* and the *Activation
        /// Date* of the new key pair.
        pub offset: Option<u32> = Optional<Interval>[Offset],
        /// *Common Attributes*: for both keys.
        pub common_attributes: Option<Vec<Attribute>> = Optional<Attributes>[CommonAttributes],
        /// *Private Key Attributes*.
        pub private_key_attributes: Option<Vec<Attribute>> = Optional<Attributes>[PrivateKeyAttributes],
        /// *Public Key Attributes*.
        pub public_key_attributes: Option<Vec<Attribute>> = Optional<Attributes>[PublicKeyAttributes],
        /// *Common Protection Storage Masks*: acceptable storage protections
        /// for both keys.
        pub common_protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[CommonProtectionStorageMasks],
        /// *Private Protection Storage Masks*.
        pub private_protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[PrivateProtectionStorageMasks],
        /// *Public Protection Storage Masks*.
        pub public_protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[PublicProtectionStorageMasks],
    }
}

operation!(ReKeyKeyPairRequest, ReKeyKeyPair, ReKeyKeyPairResponse);

payload! {
    /// The response payload of *Re-key Key Pair*.
    pub struct ReKeyKeyPairResponse in ResponsePayload {
        /// *Private Key Unique Identifier* of the new private key.
        pub private_key_unique_identifier: Identifier = Required<Typed<Identifier>>[PrivateKeyUniqueIdentifier],
        /// *Public Key Unique Identifier* of the new public key.
        pub public_key_unique_identifier: Identifier = Required<Typed<Identifier>>[PublicKeyUniqueIdentifier],
    }
}

/// The private key of the request: *Private Key Unique Identifier* in 2.x,
/// *Unique Identifier* in 3.0, with the rules of [`Target`].
struct PrivateKey;

impl Field for PrivateKey {
    type Value = Option<Identifier>;
    const FORMS: &'static [Form] = Target::FORMS;
    const REQUIRED: VersionSet = Target::REQUIRED;
    const TAG_IN_3_0: Option<Tag> = Some(Tag::UniqueIdentifier);

    fn put(request: &mut Writer, tag: Tag, key: &Option<Identifier>) -> Result<()> {
        let tag = PrivateKey::tag_in(tag, request.version());
        Target::put(request, tag, key)
    }

    fn take(request: &mut Reader<'_>, tag: Tag) -> Result<Option<Identifier>> {
        let tag = PrivateKey::tag_in(tag, request.version());
        Target::take(request, tag)
    }
}
