//! *Put*: a server pushes a managed object to a client.
//!
//! Specification: *Put* in *Server-to-Client Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same payloads in the three versions. Only servers send it; this
//! library answers it (see [`s2c`](crate::s2c)).

use super::Payload;
use crate::Version;
use crate::protocol::attributes::Attribute;
use crate::protocol::fields::{Reader, Result, Writer};
use crate::protocol::layout::{Attributes, Enumerate, Field, Optional, Required, Typed};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{Enumeration, PutFunction, Tag};
use crate::ttlv::Ttlv;

/// The request payload of *Put*.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutRequest {
    /// *Unique Identifier* of the object.
    pub unique_identifier: Identifier,
    /// *Put Function*: whether the object is new or replaces another.
    pub put_function: Enumerated<PutFunction>,
    /// *Replaced Unique Identifier* of the object this one replaces. If the
    /// client does not have that object, this one is new to it.
    pub replaced_unique_identifier: Option<Identifier>,
    /// The object.
    pub object: ManagedObject,
    /// *Attributes* the server sends with the object.
    pub attributes: Option<Vec<Attribute>>,
}

made! { PutRequest { unique_identifier: Identifier, put_function: Enumerated<PutFunction>, object: ManagedObject, } [replaced_unique_identifier attributes] [] }

operation!(PutRequest, Put, PutResponse);

/// Checks that a *Put* that replaces says what (§6.2.3 of KMIP 2.0, 2.1 and 3.0:
/// *Replaced Unique Identifier* "SHALL be present if the Put Function is Replace").
fn check_replaced(put: &PutRequest) -> Result<()> {
    // By its number, which is what is sent, however the value was made.
    let replaces = put.put_function.value() == PutFunction::Replace.value();
    if replaces && put.replaced_unique_identifier.is_none() {
        return Err(crate::protocol::Error::Missing {
            parent: Tag::RequestPayload.into(),
            tag: Tag::ReplacedUniqueIdentifier,
        });
    }
    Ok(())
}

// Written by hand: the object is a field whose tag depends on its type.
impl Payload for PutRequest {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        check_replaced(self)?;
        let mut request = Writer::new(Tag::RequestPayload, version)?;
        <Required<Typed<Identifier>>>::put(
            &mut request,
            Tag::UniqueIdentifier,
            &self.unique_identifier,
        )?;
        <Required<Enumerate<PutFunction>>>::put(
            &mut request,
            Tag::PutFunction,
            &self.put_function,
        )?;
        <Optional<Typed<Identifier>>>::put(
            &mut request,
            Tag::ReplacedUniqueIdentifier,
            &self.replaced_unique_identifier,
        )?;
        request.put_item(self.object.encode(version)?);
        <Optional<Attributes>>::put(&mut request, Tag::Attributes, &self.attributes)?;
        Ok(request.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<PutRequest> {
        let mut request = Reader::of_fields(Tag::RequestPayload, fields, version);
        let decoded = PutRequest {
            unique_identifier: <Required<Typed<Identifier>>>::take(
                &mut request,
                Tag::UniqueIdentifier,
            )?,
            put_function: <Required<Enumerate<PutFunction>>>::take(&mut request, Tag::PutFunction)?,
            replaced_unique_identifier: <Optional<Typed<Identifier>>>::take(
                &mut request,
                Tag::ReplacedUniqueIdentifier,
            )?,
            object: super::take_object(&mut request)?,
            attributes: <Optional<Attributes>>::take(&mut request, Tag::Attributes)?,
        };
        request.finish()?;
        check_replaced(&decoded)?;
        Ok(decoded)
    }
}

payload! {
    /// The response payload of *Put*: empty.
    #[derive(Default)]
    pub struct PutResponse in ResponsePayload {}
}
