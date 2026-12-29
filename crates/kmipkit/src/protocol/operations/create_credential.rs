//! *Create Credential*: stores on the server a credential a user can
//! authenticate with.
//!
//! Specification: *Create Credential* in *Client-to-Server Operations* (KMIP
//! 3.0 only).

use crate::protocol::attributes::Attribute;
use crate::protocol::description::Form;
use crate::protocol::fields::{Reader, Result, Writer};
use crate::protocol::layout::{AnyObject, Attributes, Enumerate, Required, Typed, Untagged};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{CredentialType, Tag};
use crate::version::VersionSet;

payload! {
    /// The request payload of *Create Credential*.
    pub struct CreateCredentialRequest in RequestPayload {
        /// *Credential Type* of the credential.
        pub credential_type: Enumerated<CredentialType> = Required<Enumerate<CredentialType>>[CredentialType],
        /// *Attributes* to give the new object.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
        /// The credential: a *Password Credential*, *Device Credential*, *Hashed
        /// Password Credential*, *OTP Credential* or *Certificate*.
        pub credential: ManagedObject = Credential,
    }
    check |request| check_credential(&request.credential)
}

operation!(
    CreateCredentialRequest,
    CreateCredential,
    CreateCredentialResponse
);

/// The tags of the objects the operation creates.
const CREDENTIALS: [Tag; 5] = [
    Tag::PasswordCredential,
    Tag::DeviceCredential,
    Tag::HashedPasswordCredential,
    Tag::OtpCredential,
    Tag::Certificate,
];

/// Checks that the object is one of those the operation creates.
fn check_credential(object: &ManagedObject) -> Result<()> {
    if CREDENTIALS.contains(&object.tag()) {
        return Ok(());
    }
    Err(crate::protocol::Error::Invalid {
        tag: object.tag().into(),
        reason: "it is not a credential".into(),
    })
}

/// The object of the request: any the library reads, of which
/// [`check_credential`] takes only these.
struct Credential;

impl Untagged for Credential {
    type Value = ManagedObject;
    const FORMS: &'static [Form] = &[
        ManagedObject::form(CREDENTIALS[0]),
        ManagedObject::form(CREDENTIALS[1]),
        ManagedObject::form(CREDENTIALS[2]),
        ManagedObject::form(CREDENTIALS[3]),
        ManagedObject::form(CREDENTIALS[4]),
    ];
    const REQUIRED: VersionSet = AnyObject::REQUIRED;
    const REPEATED: bool = AnyObject::REPEATED;

    fn put(request: &mut Writer, credential: &ManagedObject) -> Result<()> {
        AnyObject::put(request, credential)
    }

    fn take(request: &mut Reader<'_>) -> Result<ManagedObject> {
        AnyObject::take(request)
    }
}

payload! {
    /// The response payload of *Create Credential*.
    pub struct CreateCredentialResponse in ResponsePayload {
        /// *Unique Identifier* of the new object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
