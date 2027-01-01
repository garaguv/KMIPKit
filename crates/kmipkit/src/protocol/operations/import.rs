//! *Import*: stores an object exported from another server, keeping its
//! identifier and all of its attributes.
//!
//! Specification: *Import* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use super::Payload;
use crate::Version;
use crate::protocol::attributes::Attribute;
use crate::protocol::fields::{Reader, Result, Writer};
use crate::protocol::layout::{Attributes, Boolean, Enumerate, Field, Optional, Required, Typed};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Error, Identifier};
use crate::spec::{KeyWrapType, ObjectType, Tag};
use crate::ttlv::Ttlv;

/// The request payload of *Import*.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRequest {
    /// *Unique Identifier* the object must have.
    pub unique_identifier: Identifier,
    /// *Object Type* of the object.
    pub object_type: Enumerated<ObjectType>,
    /// *Replace Existing*: replace an object with the same identifier, if
    /// there is one, instead of failing.
    pub replace_existing: Option<bool>,
    /// *Key Wrap Type*: if the key is wrapped, whether the server stores it
    /// as it is or unwraps it first. Required then, and refused with any other
    /// object, before anything is sent.
    pub key_wrap_type: Option<Enumerated<KeyWrapType>>,
    /// *Attributes* of the object: all of them, as exported.
    pub attributes: Vec<Attribute>,
    /// The object.
    pub object: ManagedObject,
}

made! { ImportRequest { unique_identifier: Identifier, object_type: Enumerated<ObjectType>, object: ManagedObject, } [replace_existing key_wrap_type attributes] [] }

operation!(ImportRequest, Import, ImportResponse);

impl ImportRequest {
    /// The *Key Wrap Type* is required "if and only if the key object is wrapped".
    fn check_wrapped(&self) -> Result<()> {
        let key = self.object.key_block();
        let is_wrapped = key.is_some_and(|key| key.key_wrapping_data.is_some());
        let reason = match (is_wrapped, self.key_wrap_type) {
            (true, None) => "is required, since the key is wrapped",
            (false, Some(_)) => "goes only with a wrapped key, and the object is not one",
            _ => return Ok(()),
        };
        Err(Error::Invalid {
            tag: Tag::KeyWrapType.into(),
            reason: reason.into(),
        })
    }
}

// Written by hand: the object is a field whose tag depends on its type.
impl Payload for ImportRequest {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        super::check_object_type(self.object_type, &self.object)?;
        self.check_wrapped()?;
        let mut request = Writer::new(Tag::RequestPayload, version)?;
        <Required<Typed<Identifier>>>::put(
            &mut request,
            Tag::UniqueIdentifier,
            &self.unique_identifier,
        )?;
        <Required<Enumerate<ObjectType>>>::put(&mut request, Tag::ObjectType, &self.object_type)?;
        <Optional<Boolean>>::put(&mut request, Tag::ReplaceExisting, &self.replace_existing)?;
        <Optional<Enumerate<KeyWrapType>>>::put(
            &mut request,
            Tag::KeyWrapType,
            &self.key_wrap_type,
        )?;
        <Required<Attributes>>::put(&mut request, Tag::Attributes, &self.attributes)?;
        request.put_item(self.object.encode(version)?);
        Ok(request.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<ImportRequest> {
        let mut request = Reader::of_fields(Tag::RequestPayload, fields, version);
        let decoded = ImportRequest {
            unique_identifier: <Required<Typed<Identifier>>>::take(
                &mut request,
                Tag::UniqueIdentifier,
            )?,
            object_type: <Required<Enumerate<ObjectType>>>::take(&mut request, Tag::ObjectType)?,
            replace_existing: <Optional<Boolean>>::take(&mut request, Tag::ReplaceExisting)?,
            key_wrap_type: <Optional<Enumerate<KeyWrapType>>>::take(
                &mut request,
                Tag::KeyWrapType,
            )?,
            attributes: <Required<Attributes>>::take(&mut request, Tag::Attributes)?,
            object: super::take_object(&mut request)?,
        };
        request.finish()?;
        super::check_object_type(decoded.object_type, &decoded.object)?;
        Ok(decoded)
    }
}

payload! {
    /// The response payload of *Import*.
    pub struct ImportResponse in ResponsePayload {
        /// *Unique Identifier* of the object imported.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
