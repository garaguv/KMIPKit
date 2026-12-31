//! The payload of every operation, request and response, in every version
//! of KMIP: the fields of any structure are read as each of them and, when
//! they could be read, written again. This is where attributes, managed
//! objects and key blocks are read.
//!
//! A new operation is added to the list at the end
//! (`docs/adding-an-operation.md`).
#![no_main]

use kmipkit::protocol::operations::*;
use kmipkit::{Version, ttlv};
use libfuzzer_sys::fuzz_target;

fn read<P: Payload>(fields: &[ttlv::Ttlv]) {
    for &version in Version::ALL {
        if let Ok(payload) = P::decode(fields, version) {
            let _ = payload.encode(version);
        }
    }
}

macro_rules! read_as {
    ($fields:expr; $($payload:ty,)*) => {
        $(read::<$payload>($fields);)*
    };
}

fuzz_target!(|data: &[u8]| {
    let Ok(tree) = ttlv::decode(data) else {
        return;
    };
    let fields = tree.children();
    read_as!(fields;
    ActivateRequest,
    ActivateResponse,
    AddAttributeRequest,
    AddAttributeResponse,
    AdjustAttributeRequest,
    AdjustAttributeResponse,
    ArchiveRequest,
    ArchiveResponse,
    CancelRequest,
    CancelResponse,
    CertifyRequest,
    CertifyResponse,
    CheckRequest,
    CheckResponse,
    CreateRequest,
    CreateResponse,
    CreateCredentialRequest,
    CreateCredentialResponse,
    CreateGroupRequest,
    CreateGroupResponse,
    CreateKeyPairRequest,
    CreateKeyPairResponse,
    CreateSplitKeyRequest,
    CreateSplitKeyResponse,
    CreateUserRequest,
    CreateUserResponse,
    DeactivateRequest,
    DeactivateResponse,
    DecapsulateRequest,
    DecapsulateResponse,
    DecryptRequest,
    DecryptResponse,
    DelegatedLoginRequest,
    DelegatedLoginResponse,
    DeleteAttributeRequest,
    DeleteAttributeResponse,
    DeriveKeyRequest,
    DeriveKeyResponse,
    DestroyRequest,
    DestroyResponse,
    DiscoverVersionsRequest,
    DiscoverVersionsResponse,
    EncapsulateRequest,
    EncapsulateResponse,
    EncryptRequest,
    EncryptResponse,
    ExportRequest,
    ExportResponse,
    GetRequest,
    GetResponse,
    GetAttributeListRequest,
    GetAttributeListResponse,
    GetAttributesRequest,
    GetAttributesResponse,
    GetConstraintsRequest,
    GetConstraintsResponse,
    GetUsageAllocationRequest,
    GetUsageAllocationResponse,
    HashRequest,
    HashResponse,
    ImportRequest,
    ImportResponse,
    InteropRequest,
    InteropResponse,
    JoinSplitKeyRequest,
    JoinSplitKeyResponse,
    LocateRequest,
    LocateResponse,
    LogRequest,
    LogResponse,
    LoginRequest,
    LoginResponse,
    LogoutRequest,
    LogoutResponse,
    MacRequest,
    MacResponse,
    MacVerifyRequest,
    MacVerifyResponse,
    ModifyAttributeRequest,
    ModifyAttributeResponse,
    NotifyRequest,
    NotifyResponse,
    ObliterateRequest,
    ObliterateResponse,
    ObtainLeaseRequest,
    ObtainLeaseResponse,
    PingRequest,
    PingResponse,
    Pkcs11Request,
    Pkcs11Response,
    PollRequest,
    PollResponse,
    ProcessRequest,
    ProcessResponse,
    PutRequest,
    PutResponse,
    QueryRequest,
    QueryResponse,
    QueryAsynchronousRequestsRequest,
    QueryAsynchronousRequestsResponse,
    ReCertifyRequest,
    ReCertifyResponse,
    ReKeyRequest,
    ReKeyResponse,
    ReKeyKeyPairRequest,
    ReKeyKeyPairResponse,
    ReProvisionRequest,
    ReProvisionResponse,
    RecoverRequest,
    RecoverResponse,
    RegisterRequest,
    RegisterResponse,
    RevokeRequest,
    RevokeResponse,
    RngRetrieveRequest,
    RngRetrieveResponse,
    RngSeedRequest,
    RngSeedResponse,
    SetAttributeRequest,
    SetAttributeResponse,
    SetConstraintsRequest,
    SetConstraintsResponse,
    SetDefaultsRequest,
    SetDefaultsResponse,
    SetEndpointRoleRequest,
    SetEndpointRoleResponse,
    SignRequest,
    SignResponse,
    SignatureVerifyRequest,
    SignatureVerifyResponse,
    ValidateRequest,
    ValidateResponse,
    );
});
