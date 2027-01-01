//! The operations of KMIP: one request and one response type each.
//!
//! Every operation is a file of this module, named after it, with an
//! `XxxRequest` and an `XxxResponse` that have the fields of the
//! specification's *Request Payload* and *Response Payload* tables. Both are a
//! [`Payload`]; the request is also an [`Operation`], which ties it to its
//! number in the protocol and to its response:
//!
//! ```
//! use kmipkit::Version;
//! use kmipkit::protocol::operations::{DestroyRequest, Operation, Payload};
//!
//! let request = DestroyRequest::default().with(|made| made.unique_identifier = Some("key-1".into()));
//! let fields = request.encode(Version::V2_1)?;
//! assert_eq!(DestroyRequest::decode(&fields, Version::V2_1)?, request);
//! assert_eq!(DestroyRequest::OPERATION, kmipkit::spec::Operation::Destroy);
//! # Ok::<(), kmipkit::protocol::Error>(())
//! ```
//!
//! A payload is encoded to, and decoded from, the list of its fields: the
//! *Request Payload* or *Response Payload* structure around them belongs to
//! the batch item ([`message`](super::message)). Requests and responses can
//! both be written and read, so the same types serve a client and the server
//! side of the server-to-client operations.
//!
//! See [`docs/adding-an-operation.md`] for how to add one.
//!
//! [`docs/adding-an-operation.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/adding-an-operation.md

mod activate;
mod add_attribute;
mod adjust_attribute;
mod archive;
mod cancel;
mod certify;
mod check;
mod create;
mod create_credential;
mod create_group;
mod create_key_pair;
mod create_split_key;
mod create_user;
mod data;
mod deactivate;
mod decapsulate;
mod decrypt;
mod delegated_login;
mod delete_attribute;
mod derive_key;
mod destroy;
mod discover_versions;
mod encapsulate;
mod encrypt;
mod export;
mod get;
mod get_attribute_list;
mod get_attributes;
mod get_constraints;
mod get_usage_allocation;
mod hash;
mod import;
mod interop;
mod join_split_key;
mod keys;
mod locate;
mod log;
mod login;
mod logout;
mod mac;
mod mac_verify;
mod modify_attribute;
mod notify;
mod obliterate;
mod obtain_lease;
mod ping;
mod pkcs11;
mod poll;
mod process;
mod put;
mod query;
mod query_asynchronous_requests;
mod raw;
mod re_certify;
mod re_key;
mod re_key_key_pair;
mod re_provision;
mod recover;
mod register;
mod revoke;
mod rng_retrieve;
mod rng_seed;
mod seeds;
mod set_attribute;
mod set_constraints;
mod set_defaults;
mod set_endpoint_role;
mod sign;
mod signature_verify;
mod validate;

pub use activate::{ActivateRequest, ActivateResponse};
pub use add_attribute::{AddAttributeRequest, AddAttributeResponse};
pub use adjust_attribute::{AdjustAttributeRequest, AdjustAttributeResponse};
pub use archive::{ArchiveRequest, ArchiveResponse};
pub use cancel::{CancelRequest, CancelResponse};
pub use certify::{CertifyRequest, CertifyResponse};
pub use check::{CheckRequest, CheckResponse};
pub use create::{CreateRequest, CreateResponse};
pub use create_credential::{CreateCredentialRequest, CreateCredentialResponse};
pub use create_group::{CreateGroupRequest, CreateGroupResponse};
pub use create_key_pair::{CreateKeyPairRequest, CreateKeyPairResponse};
pub use create_split_key::{CreateSplitKeyRequest, CreateSplitKeyResponse};
pub use create_user::{CreateUserRequest, CreateUserResponse};
pub use data::{
    AdjustmentValue, AttributeReference, Constraint, Constraints, Data, DefaultsInformation,
    DerivationParameters, KeyWrappingSpecification, LeaseTime, ObjectDefaults, ObjectGroups,
    ObjectTypes, Operations,
};
pub use deactivate::{DeactivateRequest, DeactivateResponse};
pub use decapsulate::{DecapsulateRequest, DecapsulateResponse};
pub use decrypt::{DecryptRequest, DecryptResponse};
pub use delegated_login::{DelegatedLoginRequest, DelegatedLoginResponse, Objects, Right, Rights};
pub use delete_attribute::{DeleteAttributeRequest, DeleteAttributeResponse};
pub use derive_key::{DeriveKeyRequest, DeriveKeyResponse};
pub use destroy::{DestroyRequest, DestroyResponse};
pub use discover_versions::{DiscoverVersionsRequest, DiscoverVersionsResponse, ProtocolVersion};
pub use encapsulate::{EncapsulateRequest, EncapsulateResponse};
pub use encrypt::{EncryptRequest, EncryptResponse};
pub use export::{ExportRequest, ExportResponse};
pub use get::{GetRequest, GetResponse};
pub use get_attribute_list::{GetAttributeListRequest, GetAttributeListResponse};
pub use get_attributes::{GetAttributesRequest, GetAttributesResponse};
pub use get_constraints::{GetConstraintsRequest, GetConstraintsResponse};
pub use get_usage_allocation::{GetUsageAllocationRequest, GetUsageAllocationResponse};
pub use hash::{HashRequest, HashResponse};
pub use import::{ImportRequest, ImportResponse};
pub use interop::{InteropRequest, InteropResponse};
pub use join_split_key::{JoinSplitKeyRequest, JoinSplitKeyResponse};
pub use keys::{KeyPurpose, PBKDF2_ITERATIONS, WrapMode};
pub use locate::{LocateRequest, LocateResponse};
pub use log::{LogRequest, LogResponse};
pub use login::{LoginRequest, LoginResponse};
pub use logout::{LogoutRequest, LogoutResponse};
pub use mac::{MacRequest, MacResponse};
pub use mac_verify::{MacVerifyRequest, MacVerifyResponse};
pub use modify_attribute::{ModifyAttributeRequest, ModifyAttributeResponse};
pub use notify::{NotifyRequest, NotifyResponse};
pub use obliterate::{ObliterateRequest, ObliterateResponse};
pub use obtain_lease::{ObtainLeaseRequest, ObtainLeaseResponse};
pub use ping::{PingRequest, PingResponse};
pub use pkcs11::{Pkcs11Request, Pkcs11Response};
pub use poll::{PollRequest, PollResponse};
pub use process::{ProcessRequest, ProcessResponse};
pub use put::{PutRequest, PutResponse};
pub use query::{
    CapabilityInformation, CredentialInformation, ExtensionInformation, ProfileInformation,
    ProfileVersion, QueryRequest, QueryResponse, ServerInformation, ValidationInformation,
};
pub use query_asynchronous_requests::{
    AsynchronousCorrelationValues, AsynchronousRequest, QueryAsynchronousRequestsRequest,
    QueryAsynchronousRequestsResponse,
};
pub use re_certify::{ReCertifyRequest, ReCertifyResponse};
pub use re_key::{ReKeyRequest, ReKeyResponse};
pub use re_key_key_pair::{ReKeyKeyPairRequest, ReKeyKeyPairResponse};
pub use re_provision::{ReProvisionRequest, ReProvisionResponse};
pub use recover::{RecoverRequest, RecoverResponse};
pub use register::{RegisterRequest, RegisterResponse};
pub use revoke::{RevokeRequest, RevokeResponse};
pub use rng_retrieve::{RngRetrieveRequest, RngRetrieveResponse};
pub use rng_seed::{RngSeedRequest, RngSeedResponse};
pub(crate) use seeds::check_sent as check_seed;
pub use set_attribute::{SetAttributeRequest, SetAttributeResponse};
pub use set_constraints::{SetConstraintsRequest, SetConstraintsResponse};
pub use set_defaults::{SetDefaultsRequest, SetDefaultsResponse};
pub use set_endpoint_role::{SetEndpointRoleRequest, SetEndpointRoleResponse};
pub use sign::{SignRequest, SignResponse};
pub use signature_verify::{SignatureVerifyRequest, SignatureVerifyResponse};
pub use validate::{ValidateRequest, ValidateResponse};

pub use raw::{Raw, RawMessages};

use super::fields::{Reader, Result};
use super::message::MessageExtension;
use super::objects::ManagedObject;
use super::{Enumerated, Error};
use crate::Version;
use crate::spec::{self, ObjectType, Tag};
use crate::ttlv::Ttlv;

/// The payload of a request or of a response.
pub trait Payload: Sized {
    /// Writes the fields of the payload, in the order of the specification.
    /// Fails if a field, or a value in one, does not exist in `version`.
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>>;

    /// Reads the payload from its fields, in any order. Fails if one is
    /// missing, unexpected or not valid in `version`.
    fn decode(fields: &[Ttlv], version: Version) -> Result<Self>;
}

/// A response payload: besides its fields, it keeps the message it was read
/// from, as it arrived, in the `raw_ttlv`, `raw_json` and `raw_xml` fields
/// (see [`Raw`]).
pub trait Response: Payload {
    /// Sets the three raw fields. The client does, when the response
    /// arrives.
    fn set_raw(&mut self, raw: RawMessages);

    /// The fields of the payload whose tag is in the range KMIP reserves
    /// for vendors, as they arrived: the `extensions` field. The traits of
    /// [`vendors`](crate::vendors) read them.
    fn extensions(&self) -> &[Ttlv];

    /// The attributes the server sent that could not be read, as they
    /// arrived: the `unread_attributes` field. Empty unless the client was
    /// told to keep them instead of failing
    /// ([`UnreadableAttributes::Keep`](crate::client::UnreadableAttributes)).
    fn unread_attributes(&self) -> &[Ttlv];

    /// Sets the `unread_attributes` field. The client does, when the
    /// response arrives.
    fn set_unread_attributes(&mut self, attributes: Vec<Ttlv>);

    /// Sets the `message_extensions` field: the *Message Extensions* of the
    /// batch item. The client does, when the response arrives.
    fn set_message_extensions(&mut self, extensions: Vec<MessageExtension>);
}

/// A request payload: it knows which operation it asks for and what the
/// answer looks like.
pub trait Operation: Payload {
    /// The operation's value in the *Operation* enumeration.
    const OPERATION: spec::Operation;
    /// The payload of a successful response.
    type Response: Response;
}

/// Checks that the *Object Type* a payload declares is that of the
/// object it carries. A type of a vendor is not known here.
fn check_object_type(declared: Enumerated<ObjectType>, object: &ManagedObject) -> Result<()> {
    let carried = object.object_type();
    if declared.known().is_some_and(|declared| declared != carried) {
        return Err(Error::Invalid {
            tag: Tag::ObjectType.into(),
            reason: format!(
                "it is {declared}, and the object is a {}",
                Enumerated::Known(carried)
            ),
        });
    }
    Ok(())
}

/// Reads the managed object of a payload ("Any Object" in the
/// specification's tables): the field whose tag is that of an object.
fn take_object(payload: &mut Reader<'_>) -> Result<ManagedObject> {
    let version = payload.version();
    let object = payload
        .optional_where(ManagedObject::is_object_tag)
        .ok_or(Error::Invalid {
            tag: payload.parent(),
            reason: "has no managed object".into(),
        })?;
    ManagedObject::decode(object, version)
}
