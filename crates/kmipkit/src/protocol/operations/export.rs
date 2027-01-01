//! *Export*: returns an object with all of its attributes, to move it to
//! another server with *Import*.
//!
//! Specification: *Export* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use std::fmt;

use super::{KeyWrappingSpecification, Payload, Raw, RawMessages, Response};
use crate::Version;
use crate::protocol::attributes::Attribute;
use crate::protocol::fields::{Reader, Result, Writer};
use crate::protocol::layout::{Attributes, Enumerate, Field, Optional, Required, Target, Typed};
use crate::protocol::message::MessageExtension;
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{KeyCompressionType, KeyFormatType, KeyWrapType, ObjectType, Tag};
use crate::ttlv::Ttlv;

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

/// The response payload of *Export*.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct ExportResponse {
    /// *Object Type* of the object.
    pub object_type: Enumerated<ObjectType>,
    /// *Unique Identifier* of the object.
    pub unique_identifier: Identifier,
    /// *Attributes*: all those of the object.
    pub attributes: Vec<Attribute>,
    /// The object.
    pub object: ManagedObject,
    /// The response message as it arrived, if it was TTLV.
    pub raw_ttlv: Raw,
    /// The response message as it arrived, if it was JSON.
    pub raw_json: Raw,
    /// The response message as it arrived, if it was XML.
    pub raw_xml: Raw,
    /// The fields of the payload with a vendor's tag, as they arrived (see
    /// [`vendors`](crate::vendors)).
    pub extensions: Vec<Ttlv>,
    /// The attributes the server sent that could not be read, as they
    /// arrived, if the client was told to keep them instead of failing.
    pub unread_attributes: Vec<Ttlv>,
    /// The *Message Extensions* of the answer that are not critical, what a
    /// vendor says beside the payload. An answer with a critical one is an
    /// error.
    pub message_extensions: Vec<MessageExtension>,
}

made! { ExportResponse { object_type: Enumerated<ObjectType>, unique_identifier: Identifier, object: ManagedObject, } [attributes raw_ttlv raw_json raw_xml extensions unread_attributes message_extensions] [] }

impl fmt::Debug for ExportResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct("ExportResponse");
        shown.field("object_type", &self.object_type);
        shown.field("unique_identifier", &self.unique_identifier);
        shown.field("attributes", &self.attributes);
        shown.field("object", &self.object);
        payload! { @debug_extensions ResponsePayload self shown }
        shown.finish()
    }
}

// Written by hand: the object is a field whose tag depends on its type.
impl Response for ExportResponse {
    fn set_raw(&mut self, raw: RawMessages) {
        self.raw_ttlv = raw.ttlv;
        self.raw_json = raw.json;
        self.raw_xml = raw.xml;
    }

    fn extensions(&self) -> &[Ttlv] {
        &self.extensions
    }

    fn unread_attributes(&self) -> &[Ttlv] {
        &self.unread_attributes
    }

    fn set_unread_attributes(&mut self, attributes: Vec<Ttlv>) {
        self.unread_attributes = attributes;
    }

    fn set_message_extensions(&mut self, extensions: Vec<MessageExtension>) {
        self.message_extensions = extensions;
    }
}

impl Payload for ExportResponse {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        super::check_object_type(self.object_type, &self.object)?;
        let mut response = Writer::new(Tag::ResponsePayload, version)?;
        <Required<Enumerate<ObjectType>>>::put(&mut response, Tag::ObjectType, &self.object_type)?;
        <Required<Typed<Identifier>>>::put(
            &mut response,
            Tag::UniqueIdentifier,
            &self.unique_identifier,
        )?;
        <Required<Attributes>>::put(&mut response, Tag::Attributes, &self.attributes)?;
        response.put_item(self.object.encode(version)?);
        for extension in &self.extensions {
            response.put_item(extension.clone());
        }
        Ok(response.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<ExportResponse> {
        let mut response = Reader::of_fields(Tag::ResponsePayload, fields, version);
        let decoded = ExportResponse {
            object_type: <Required<Enumerate<ObjectType>>>::take(&mut response, Tag::ObjectType)?,
            unique_identifier: <Required<Typed<Identifier>>>::take(
                &mut response,
                Tag::UniqueIdentifier,
            )?,
            attributes: <Required<Attributes>>::take(&mut response, Tag::Attributes)?,
            object: super::take_object(&mut response)?,
            raw_ttlv: Raw::default(),
            raw_json: Raw::default(),
            raw_xml: Raw::default(),
            extensions: response.extensions(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.finish()?;
        super::check_object_type(decoded.object_type, &decoded.object)?;
        Ok(decoded)
    }
}
