//! *Register*: stores on the server an object the client already has.
//!
//! Specification: *Register* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use super::Payload;
use crate::Version;
use crate::protocol::attributes::Attribute;
use crate::protocol::fields::{Reader, Result, Writer};
use crate::protocol::layout::{
    Attributes, Enumerate, Field, Optional, Required, StorageMasks, Typed,
};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{ObjectType, ProtectionStorageMask, Tag};
use crate::ttlv::Ttlv;

/// The request payload of *Register*.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterRequest {
    /// *Object Type* of the object.
    pub object_type: Enumerated<ObjectType>,
    /// *Attributes* to give the object.
    pub attributes: Vec<Attribute>,
    /// The object.
    pub object: ManagedObject,
    /// *Protection Storage Masks*: the acceptable ways of protecting the
    /// object in storage, any of which the server may use.
    pub protection_storage_masks: Option<Vec<ProtectionStorageMask>>,
}

made! { RegisterRequest { object_type: Enumerated<ObjectType>, object: ManagedObject, } [attributes protection_storage_masks] [] }

operation!(RegisterRequest, Register, RegisterResponse);

// Written by hand: the object is a field whose tag depends on its type.
impl Payload for RegisterRequest {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        super::check_object_type(self.object_type, &self.object)?;
        let mut request = Writer::new(Tag::RequestPayload, version)?;
        <Required<Enumerate<ObjectType>>>::put(&mut request, Tag::ObjectType, &self.object_type)?;
        <Required<Attributes>>::put(&mut request, Tag::Attributes, &self.attributes)?;
        request.put_item(self.object.encode(version)?);
        <Optional<StorageMasks>>::put(
            &mut request,
            Tag::ProtectionStorageMasks,
            &self.protection_storage_masks,
        )?;
        Ok(request.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<RegisterRequest> {
        let mut request = Reader::of_fields(Tag::RequestPayload, fields, version);
        let decoded = RegisterRequest {
            object_type: <Required<Enumerate<ObjectType>>>::take(&mut request, Tag::ObjectType)?,
            attributes: <Required<Attributes>>::take(&mut request, Tag::Attributes)?,
            object: super::take_object(&mut request)?,
            protection_storage_masks: <Optional<StorageMasks>>::take(
                &mut request,
                Tag::ProtectionStorageMasks,
            )?,
        };
        request.finish()?;
        super::check_object_type(decoded.object_type, &decoded.object)?;
        Ok(decoded)
    }
}

payload! {
    /// The response payload of *Register*.
    pub struct RegisterResponse in ResponsePayload {
        /// *Unique Identifier* of the object registered.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
