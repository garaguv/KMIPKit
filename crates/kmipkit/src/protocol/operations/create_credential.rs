//! *Create Credential*: stores on the server a credential a user can
//! authenticate with.
//!
//! Specification: *Create Credential* in *Client-to-Server Operations* (KMIP
//! 3.0 only).

use super::Payload;
use crate::Version;
use crate::protocol::attributes::Attribute;
use crate::protocol::fields::{Reader, Result, Writer};
use crate::protocol::layout::{Attributes, Enumerate, Field, Required, Typed};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{CredentialType, Tag};
use crate::ttlv::Ttlv;

/// The request payload of *Create Credential*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateCredentialRequest {
    /// *Credential Type* of the credential.
    pub credential_type: Enumerated<CredentialType>,
    /// *Attributes* to give the new object.
    pub attributes: Vec<Attribute>,
    /// The credential: a *Password Credential*, *Device Credential*, *Hashed
    /// Password Credential*, *OTP Credential* or *Certificate*.
    pub credential: ManagedObject,
}

operation!(
    CreateCredentialRequest,
    CreateCredential,
    CreateCredentialResponse
);

/// Checks that the object is one of those the operation creates and matches
/// the declared *Credential Type*.
fn check_credential(
    credential_type: Enumerated<CredentialType>,
    object: &ManagedObject,
) -> Result<()> {
    let valid_object = matches!(
        object,
        ManagedObject::PasswordCredential(_)
            | ManagedObject::DeviceCredential(_)
            | ManagedObject::HashedPasswordCredential(_)
            | ManagedObject::OtpCredential(_)
            | ManagedObject::Certificate(_)
    );
    if !valid_object {
        return Err(crate::protocol::Error::Invalid {
            tag: object.tag().into(),
            reason: "it is not a credential".into(),
        });
    }
    let matches_type = match credential_type.known() {
        None => true,
        Some(CredentialType::Password) => matches!(object, ManagedObject::PasswordCredential(_)),
        Some(CredentialType::Device) => matches!(object, ManagedObject::DeviceCredential(_)),
        Some(CredentialType::HashedPassword) => {
            matches!(object, ManagedObject::HashedPasswordCredential(_))
        }
        Some(CredentialType::OneTimePassword) => matches!(object, ManagedObject::OtpCredential(_)),
        Some(CredentialType::Certificate) => matches!(object, ManagedObject::Certificate(_)),
        Some(_) => false,
    };
    if !matches_type {
        return Err(crate::protocol::Error::Invalid {
            tag: object.tag().into(),
            reason: format!(
                "credential object does not match Credential Type {}",
                credential_type
            ),
        });
    }
    Ok(())
}

// Written by hand: the credential is a field whose tag depends on its type.
impl Payload for CreateCredentialRequest {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        check_credential(self.credential_type, &self.credential)?;
        let credential = self.credential.encode(version)?;
        let mut request = Writer::new(Tag::RequestPayload, version)?;
        <Required<Enumerate<CredentialType>>>::put(
            &mut request,
            Tag::CredentialType,
            &self.credential_type,
        )?;
        <Required<Attributes>>::put(&mut request, Tag::Attributes, &self.attributes)?;
        request.put_item(credential);
        Ok(request.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<CreateCredentialRequest> {
        let mut request = Reader::of_fields(Tag::RequestPayload, fields, version);
        let decoded = CreateCredentialRequest {
            credential_type: <Required<Enumerate<CredentialType>>>::take(
                &mut request,
                Tag::CredentialType,
            )?,
            attributes: <Required<Attributes>>::take(&mut request, Tag::Attributes)?,
            credential: super::take_object(&mut request)?,
        };
        request.finish()?;
        check_credential(decoded.credential_type, &decoded.credential)?;
        Ok(decoded)
    }
}

payload! {
    /// The response payload of *Create Credential*.
    pub struct CreateCredentialResponse in ResponsePayload {
        /// *Unique Identifier* of the new object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
