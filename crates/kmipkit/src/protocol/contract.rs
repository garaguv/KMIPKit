//! Authoritative KMIP protocol contract for all 66 operations across KMIP 2.0
//! OS, 2.1 OS, and 3.0 CSD02, plus shared cryptographic and post-quantum
//! validation rules.
//!
//! Both Level 1 Zero-KMIP shortcuts and Level 2 fluent builders consult this
//! module so that protocol invariants, version boundaries, minimum-privilege
//! policies, and NIST FIPS 203/204/205 parameter checks live in a single
//! Rust source of truth.

use crate::Version;
use crate::protocol::Error;
use crate::spec::{CryptographicAlgorithm, CryptographicUsageMask, Enumeration, Operation, Tag};

/// Who initiates a KMIP operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Initiated only by the client (C-to-S).
    ClientToServer,
    /// Initiated only by the server (S-to-C).
    ServerToClient,
    /// Valid in both directions (`DiscoverVersions`, `Query`, `SetEndpointRole`).
    Both,
}

/// How an operation carries top-level attribute containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeContainerKind {
    /// The operation has no top-level `Attributes` container.
    None,
    /// Required `Attributes` container in the request.
    Required,
    /// Optional `Attributes` container in the request.
    Optional,
    /// Three optional scopes (`Common`, `Private`, `Public`) for key pairs.
    KeyPairThreeScopes,
    /// Server-to-client `Notify`: optional `Attributes` plus repeated deleted
    /// `AttributeReference`s.
    NotifyChangesAndDeletes,
}

/// Contract metadata for one KMIP operation across 2.0, 2.1, and 3.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationContract {
    /// The KMIP operation enum value.
    pub operation: Operation,
    /// Allowed direction(s).
    pub direction: Direction,
    /// Top-level attribute container shape.
    pub attributes: AttributeContainerKind,
    /// Whether the operation supports multi-part streaming (`InitIndicator`,
    /// `FinalIndicator`, `CorrelationValue`).
    pub streaming: bool,
    /// Whether `UniqueIdentifier` transitions from optional in 2.x to required
    /// in 3.0 (the 25 operations listed in roadmap section 2.3).
    pub id_required_in_3_0: bool,
    /// Whether the request payload is always empty (`GetConstraints`, `Ping`).
    pub empty_request: bool,
}

impl OperationContract {
    /// Looks up the contract for `operation`.
    pub fn of(operation: Operation) -> Option<&'static OperationContract> {
        Self::ALL.iter().find(|entry| entry.operation == operation)
    }

    /// Whether this operation is defined in `version`.
    pub fn is_defined_in(&self, version: Version) -> bool {
        self.operation.is_defined_in(version)
    }

    /// Total (edition, direction, operation) combinations covered across
    /// KMIP 2.0 (56), KMIP 2.1 (62), and KMIP 3.0 (69) = 187.
    pub fn combination_count() -> usize {
        let mut total = 0;
        for version in Version::ALL {
            for contract in Self::ALL {
                if !contract.is_defined_in(version) {
                    continue;
                }
                total += match contract.direction {
                    Direction::Both => 2,
                    Direction::ClientToServer | Direction::ServerToClient => 1,
                };
            }
        }
        total
    }

    /// All 66 standard KMIP operations (2.0 OS, 2.1 OS, 3.0 CSD02).
    pub const ALL: &'static [OperationContract] = &[
        op(Operation::Create, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::CreateKeyPair, Direction::ClientToServer, AttributeContainerKind::KeyPairThreeScopes, false, false, false),
        op(Operation::Register, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::ReKey, Direction::ClientToServer, AttributeContainerKind::Optional, false, true, false),
        op(Operation::DeriveKey, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::Certify, Direction::ClientToServer, AttributeContainerKind::Optional, false, false, false),
        op(Operation::ReCertify, Direction::ClientToServer, AttributeContainerKind::Optional, false, true, false),
        op(Operation::Locate, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::Check, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::Get, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::GetAttributes, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::GetAttributeList, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::AddAttribute, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::ModifyAttribute, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::DeleteAttribute, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::ObtainLease, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::GetUsageAllocation, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::Activate, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::Revoke, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::Destroy, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::Archive, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::Recover, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::Validate, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Query, Direction::Both, AttributeContainerKind::None, false, false, false),
        op(Operation::Cancel, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Poll, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Notify, Direction::ServerToClient, AttributeContainerKind::NotifyChangesAndDeletes, false, false, false),
        op(Operation::Put, Direction::ServerToClient, AttributeContainerKind::Optional, false, false, false),
        op(Operation::ReKeyKeyPair, Direction::ClientToServer, AttributeContainerKind::KeyPairThreeScopes, false, false, false),
        op(Operation::DiscoverVersions, Direction::Both, AttributeContainerKind::None, false, false, false),
        op(Operation::Encrypt, Direction::ClientToServer, AttributeContainerKind::None, true, true, false),
        op(Operation::Decrypt, Direction::ClientToServer, AttributeContainerKind::None, true, true, false),
        op(Operation::Sign, Direction::ClientToServer, AttributeContainerKind::None, true, true, false),
        op(Operation::SignatureVerify, Direction::ClientToServer, AttributeContainerKind::None, true, true, false),
        op(Operation::Mac, Direction::ClientToServer, AttributeContainerKind::None, true, true, false),
        op(Operation::MacVerify, Direction::ClientToServer, AttributeContainerKind::None, true, true, false),
        op(Operation::RngRetrieve, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::RngSeed, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Hash, Direction::ClientToServer, AttributeContainerKind::None, true, false, false),
        op(Operation::CreateSplitKey, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::JoinSplitKey, Direction::ClientToServer, AttributeContainerKind::Optional, false, false, false),
        op(Operation::Import, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::Export, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::Log, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Login, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Logout, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::DelegatedLogin, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::AdjustAttribute, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::SetAttribute, Direction::ClientToServer, AttributeContainerKind::None, false, true, false),
        op(Operation::SetEndpointRole, Direction::Both, AttributeContainerKind::None, false, false, false),
        op(Operation::Pkcs11, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Interop, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::ReProvision, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::SetDefaults, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::SetConstraints, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::GetConstraints, Direction::ClientToServer, AttributeContainerKind::None, false, false, true),
        op(Operation::QueryAsynchronousRequests, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Process, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Ping, Direction::ClientToServer, AttributeContainerKind::None, false, false, true),
        op(Operation::CreateGroup, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::Obliterate, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::CreateUser, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::CreateCredential, Direction::ClientToServer, AttributeContainerKind::Required, false, false, false),
        op(Operation::Deactivate, Direction::ClientToServer, AttributeContainerKind::None, false, false, false),
        op(Operation::Encapsulate, Direction::ClientToServer, AttributeContainerKind::Optional, false, false, false),
        op(Operation::Decapsulate, Direction::ClientToServer, AttributeContainerKind::Optional, false, false, false),
    ];
}

const fn op(
    operation: Operation,
    direction: Direction,
    attributes: AttributeContainerKind,
    streaming: bool,
    id_required_in_3_0: bool,
    empty_request: bool,
) -> OperationContract {
    OperationContract {
        operation,
        direction,
        attributes,
        streaming,
        id_required_in_3_0,
        empty_request,
    }
}

/// Validates key bit length for common symmetric and asymmetric algorithms.
pub fn validate_algorithm_length(
    algorithm: CryptographicAlgorithm,
    length_bits: i32,
) -> Result<(), Error> {
    let valid = match algorithm {
        CryptographicAlgorithm::Aes => matches!(length_bits, 128 | 192 | 256),
        CryptographicAlgorithm::ChaCha20 | CryptographicAlgorithm::ChaCha20Poly1305 => {
            length_bits == 256
        }
        CryptographicAlgorithm::Rsa => length_bits >= 1024 && length_bits % 8 == 0,
        CryptographicAlgorithm::TripleDes => matches!(length_bits, 112 | 168 | 192),
        _ => length_bits > 0,
    };
    if !valid {
        return Err(Error::Invalid {
            tag: Tag::CryptographicLength.into(),
            reason: format!(
                "invalid key length {} bits for algorithm {:?}",
                length_bits, algorithm
            ),
        });
    }
    Ok(())
}

/// Validates FIPS 203 / FIPS 204 generation seed byte length for PQC key pairs.
///
/// - ML-KEM-512 / 768 / 1024: 64 bytes (`d || z`, FIPS 203 section 7.1).
/// - ML-DSA-44 / 65 / 87: 32 bytes (`xi`, FIPS 204 section 5.1).
pub fn validate_pqc_seed_length(
    algorithm: CryptographicAlgorithm,
    seed_len: usize,
) -> Result<(), Error> {
    let expected = match algorithm {
        CryptographicAlgorithm::MlKem512
        | CryptographicAlgorithm::MlKem768
        | CryptographicAlgorithm::MlKem1024 => Some(64),
        CryptographicAlgorithm::MlDsa44
        | CryptographicAlgorithm::MlDsa65
        | CryptographicAlgorithm::MlDsa87 => Some(32),
        _ => None,
    };
    if let Some(expected) = expected
        && seed_len != expected
    {
        return Err(Error::Invalid {
            tag: Tag::Seed.into(),
            reason: format!(
                "algorithm {:?} requires a {}-byte generation seed, got {} bytes",
                algorithm, expected, seed_len
            ),
        });
    }
    Ok(())
}

/// Maps NIST security category (1, 3, 5) to the corresponding ML-KEM parameter set
/// (FIPS 203 Table 2).
pub fn ml_kem_for_nist_category(category: u8) -> Result<CryptographicAlgorithm, Error> {
    match category {
        1 => Ok(CryptographicAlgorithm::MlKem512),
        3 => Ok(CryptographicAlgorithm::MlKem768),
        5 => Ok(CryptographicAlgorithm::MlKem1024),
        _ => Err(Error::Invalid {
            tag: Tag::NistSecurityCategory.into(),
            reason: format!(
                "ML-KEM supports NIST security categories 1, 3, or 5 (got {})",
                category
            ),
        }),
    }
}

/// Maps NIST security category (2, 3, 5) to the corresponding ML-DSA parameter set
/// (FIPS 204 Table 1).
pub fn ml_dsa_for_nist_category(category: u8) -> Result<CryptographicAlgorithm, Error> {
    match category {
        2 => Ok(CryptographicAlgorithm::MlDsa44),
        3 => Ok(CryptographicAlgorithm::MlDsa65),
        5 => Ok(CryptographicAlgorithm::MlDsa87),
        _ => Err(Error::Invalid {
            tag: Tag::NistSecurityCategory.into(),
            reason: format!(
                "ML-DSA supports NIST security categories 2, 3, or 5 (got {})",
                category
            ),
        }),
    }
}

/// Validates AES-CCM nonce bit length (7..=13 bytes = 56..=104 bits, multiple of 8)
/// and authentication tag byte length (even value in 4..=16 bytes, NIST SP 800-38C).
pub fn validate_ccm_parameters(iv_bits: i32, tag_bytes: i32) -> Result<(), Error> {
    if !(56..=104).contains(&iv_bits) || iv_bits % 8 != 0 {
        return Err(Error::Invalid {
            tag: Tag::IvLength.into(),
            reason: format!(
                "AES-CCM nonce length must be a multiple of 8 between 56 and 104 bits (got {})",
                iv_bits
            ),
        });
    }
    if !(4..=16).contains(&tag_bytes) || tag_bytes % 2 != 0 {
        return Err(Error::Invalid {
            tag: Tag::TagLength.into(),
            reason: format!(
                "AES-CCM tag length must be an even byte length in 4..=16 (got {})",
                tag_bytes
            ),
        });
    }
    Ok(())
}

/// Ensures an explicit KEM usage policy was configured (KMIP 3.0 CSD02 has no
/// dedicated Encapsulate/Decapsulate bits in section 12.1; callers must supply
/// a server-compatible policy rather than silently substituting Encrypt/Decrypt
/// or Unrestricted).
pub fn require_kem_usage_policy(
    usage: Option<CryptographicUsageMask>,
) -> Result<CryptographicUsageMask, Error> {
    usage.ok_or_else(|| Error::Invalid {
        tag: Tag::CryptographicUsageMask.into(),
        reason: "KEM key creation requires an explicit server-compatible CryptographicUsageMask; KMIP 3.0 CSD02 defines no dedicated Encapsulate/Decapsulate usage bits".into(),
    })
}
