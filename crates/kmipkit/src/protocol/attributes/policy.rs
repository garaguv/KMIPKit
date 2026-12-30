//! Authoritative per-edition policy catalog for all 122 standard KMIP
//! attributes (OASIS KMIP 2.0 OS, 2.1 OS, and 3.0 CSD02 chapter 4).
//!
//! Each entry captures the five OASIS attribute table rules per edition
//! (initializer, client modifiable, client deletable, multi-instance, always
//! present) together with the applicable object scope. Both Level 1 shortcuts
//! and Level 2 builders share this single source of truth for validation.

use std::collections::BTreeMap;

use super::Attribute;
use crate::Version;
use crate::protocol::Error;
use crate::protocol::operations::{AdjustmentValue, AttributeReference};
use crate::spec::{AdjustmentType, Enumeration, ObjectType, Tag};

/// Who may initialize an attribute when an object is created or registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeInitializer {
    /// Only the client initializes the attribute.
    Client,
    /// Only the server initializes the attribute.
    Server,
    /// Either the client or the server may initialize the attribute.
    Both,
    /// Initialization depends on the operation or object state.
    Conditional,
}

/// Three-valued OASIS attribute rule (plus N/A where the spec table says so).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeRule {
    /// Permitted or always holds.
    Yes,
    /// Prohibited or never holds.
    No,
    /// Depends on object state, profile, or operation rules.
    Conditional,
    /// Marked N/A in the OASIS specification table.
    NotApplicable,
}

/// Object classes to which an attribute applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeScope {
    /// All managed objects.
    All,
    /// Certificate objects.
    Certificate,
    /// Certificate and PGP Key objects.
    CertificateAndPgp,
    /// Public Key and Private Key objects.
    PublicAndPrivateKey,
    /// Cryptographic objects (keys, split keys, secret data, certificates, PGP).
    Cryptographic,
    /// Split Key objects.
    SplitKey,
    /// Opaque objects.
    Opaque,
    /// Credential objects (KMIP 3.0).
    Credential,
    /// Group objects (KMIP 3.0).
    Group,
    /// Certificate Request and Public Key objects (KMIP 3.0).
    CsrAndPublicKey,
    /// X.509 Certificate objects.
    X509Certificate,
}

impl AttributeScope {
    /// Whether an attribute with this scope applies to `object_type`.
    pub const fn applies_to(self, object_type: ObjectType) -> bool {
        match self {
            AttributeScope::All => true,
            AttributeScope::Certificate | AttributeScope::X509Certificate => {
                matches!(object_type, ObjectType::Certificate)
            }
            AttributeScope::CertificateAndPgp => {
                matches!(object_type, ObjectType::Certificate | ObjectType::PgpKey)
            }
            AttributeScope::PublicAndPrivateKey => {
                matches!(object_type, ObjectType::PublicKey | ObjectType::PrivateKey)
            }
            AttributeScope::Cryptographic => matches!(
                object_type,
                ObjectType::Certificate
                    | ObjectType::SymmetricKey
                    | ObjectType::PublicKey
                    | ObjectType::PrivateKey
                    | ObjectType::SplitKey
                    | ObjectType::SecretData
                    | ObjectType::PgpKey
                    | ObjectType::CertificateRequest
            ),
            AttributeScope::SplitKey => matches!(object_type, ObjectType::SplitKey),
            AttributeScope::Opaque => matches!(object_type, ObjectType::OpaqueObject),
            AttributeScope::Credential => matches!(
                object_type,
                ObjectType::PasswordCredential
                    | ObjectType::DeviceCredential
                    | ObjectType::OneTimePasswordCredential
                    | ObjectType::HashedPasswordCredential
                    | ObjectType::Certificate
            ),
            AttributeScope::Group => matches!(object_type, ObjectType::Group),
            AttributeScope::CsrAndPublicKey => matches!(
                object_type,
                ObjectType::CertificateRequest | ObjectType::PublicKey
            ),
        }
    }
}

/// The five OASIS table rules for one attribute in one KMIP edition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditionPolicy {
    /// Who initializes the attribute.
    pub initializer: AttributeInitializer,
    /// Whether the client may modify the attribute.
    pub modifiable: AttributeRule,
    /// Whether the client may delete the attribute.
    pub deletable: AttributeRule,
    /// Whether multiple instances may exist on one object.
    pub multi_instance: AttributeRule,
    /// Whether the attribute is always present on applicable objects.
    pub always_present: AttributeRule,
}

impl EditionPolicy {
    /// Whether a client is allowed to supply this attribute at creation/registration.
    pub const fn client_can_initialize(self) -> bool {
        !matches!(self.initializer, AttributeInitializer::Server)
    }

    /// Whether a client may modify this attribute after creation.
    pub const fn client_can_modify(self) -> bool {
        matches!(self.modifiable, AttributeRule::Yes | AttributeRule::Conditional)
    }

    /// Whether a client may delete this attribute.
    pub const fn client_can_delete(self) -> bool {
        matches!(self.deletable, AttributeRule::Yes | AttributeRule::Conditional)
    }

    /// Whether multiple instances of this attribute may coexist on one object.
    pub const fn allows_multiple(self) -> bool {
        matches!(
            self.multi_instance,
            AttributeRule::Yes | AttributeRule::Conditional
        )
    }
}

/// Policy entry for one standard KMIP attribute across KMIP 2.0, 2.1, and 3.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributePolicy {
    /// The KMIP tag of this attribute.
    pub tag: Tag,
    /// Object classes to which this attribute applies.
    pub scope: AttributeScope,
    /// Rules in KMIP 2.0 OS, if present.
    pub v2_0: Option<EditionPolicy>,
    /// Rules in KMIP 2.1 OS, if present.
    pub v2_1: Option<EditionPolicy>,
    /// Rules in KMIP 3.0 CSD02, if present.
    pub v3_0: Option<EditionPolicy>,
}

impl AttributePolicy {
    /// The rules of this attribute in `version`, or `None` if absent.
    pub const fn in_version(&self, version: Version) -> Option<EditionPolicy> {
        match version {
            Version::V2_0 => self.v2_0,
            Version::V2_1 => self.v2_1,
            Version::V3_0 => self.v3_0,
        }
    }

    /// Whether a client may pass this attribute in `Create`, `CreateKeyPair`,
    /// `DeriveKey`, `CreateSplitKey`, or `Register` requests.
    pub const fn can_supply_on_create(&self, version: Version) -> bool {
        let Some(rule) = self.in_version(version) else {
            return false;
        };
        if rule.client_can_initialize() {
            return true;
        }
        matches!(
            self.tag,
            Tag::CryptographicAlgorithm
                | Tag::CryptographicLength
                | Tag::CertificateLength
                | Tag::DigitalSignatureAlgorithm
                | Tag::CertificateType
                | Tag::KeyFormatType
                | Tag::OpaqueDataType
        )
    }

    /// Looks up the policy for a standard KMIP attribute tag.
    pub fn of(tag: Tag) -> Option<&'static AttributePolicy> {
        Self::ALL.iter().find(|entry| entry.tag == tag)
    }

    /// All 122 standard KMIP attributes across 2.0 OS, 2.1 OS, and 3.0 CSD02.
    pub const ALL: &'static [AttributePolicy] = &[
    AttributePolicy {
        tag: Tag::ActivationDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::AlternativeName,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::AlwaysSensitive,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::ApplicationSpecificInformation,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ArchiveDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerC,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerCn,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerDc,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerDn,
        scope: AttributeScope::Certificate,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerDnQualifier,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerEmail,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerL,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerO,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerOu,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerSerialNumber,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerSt,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerTitle,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateIssuerUid,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateLength,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::CertificateLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::CertificateRequestLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectC,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectCn,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectDc,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectDn,
        scope: AttributeScope::Certificate,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectDnQualifier,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectEmail,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectL,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectO,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectOu,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectSerialNumber,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectSt,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectTitle,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateSubjectUid,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CertificateType,
        scope: AttributeScope::Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::CertifyCounter,
        scope: AttributeScope::CsrAndPublicKey,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::ChildLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::Comment,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CompromiseDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CompromiseOccurrenceDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ContactInformation,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CredentialLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CredentialType,
        scope: AttributeScope::Credential,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::CryptographicAlgorithm,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
    },
    AttributePolicy {
        tag: Tag::CryptographicDomainParameters,
        scope: AttributeScope::PublicAndPrivateKey,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CryptographicLength,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
    },
    AttributePolicy {
        tag: Tag::CryptographicParameters,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::CryptographicUsageMask,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Conditional }),
    },
    AttributePolicy {
        tag: Tag::DeactivationDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::DeactivationReason,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::DecryptCounter,
        scope: AttributeScope::Cryptographic,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::DerivationObjectLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::DerivedObjectLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::Description,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::DestroyDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::Digest,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::Conditional }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::Conditional }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::Conditional }),
    },
    AttributePolicy {
        tag: Tag::DigitalSignatureAlgorithm,
        scope: AttributeScope::CertificateAndPgp,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Conditional, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Conditional, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Conditional, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::EncryptCounter,
        scope: AttributeScope::Cryptographic,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::Extractable,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::Fresh,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::GroupLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::InitialDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::JoinedSplitKeyPartsLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::KeyFormatType,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::KeyPartIdentifier,
        scope: AttributeScope::SplitKey,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::KeyValueLocation,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::KeyValuePresent,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::LastChangeDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::LeaseTime,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::Link,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: None,
    },
    AttributePolicy {
        tag: Tag::Name,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::NeverExtractable,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::NextLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::NistKeyType,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::NistSecurityCategory,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ObjectClass,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::ObjectGroup,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
        v3_0: None,
    },
    AttributePolicy {
        tag: Tag::ObjectType,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::OpaqueDataType,
        scope: AttributeScope::Opaque,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::OriginalCreationDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::OtpCounter,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::NotApplicable, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ParentLink,
        scope: AttributeScope::Group,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::PasswordLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::Pkcs12CertificateLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::Pkcs12FriendlyName,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::Pkcs12PasswordLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::PreviousLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::PrivateKeyLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ProcessStartDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ProtectStopDate,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ProtectionLevel,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ProtectionPeriod,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ProtectionStorageMask,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::PublicKeyLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::QuantumSafe,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RandomNumberGenerator,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ReplacedObjectLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::ReplacementObjectLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RevocationReason,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RotateAutomatic,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RotateDate,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RotateGeneration,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RotateInterval,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RotateLatest,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RotateName,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::RotateOffset,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::Sensitive,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Conditional, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::ShortUniqueIdentifier,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::SignCounter,
        scope: AttributeScope::Cryptographic,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::SignatureVerifyCounter,
        scope: AttributeScope::Cryptographic,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::SplitKeyBaseLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::Yes, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::SplitKeyMethod,
        scope: AttributeScope::SplitKey,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::SplitKeyParts,
        scope: AttributeScope::SplitKey,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::SplitKeyPolynomial,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::SplitKeyThreshold,
        scope: AttributeScope::SplitKey,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Client, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::State,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::UniqueIdentifier,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::UsageLimits,
        scope: AttributeScope::All,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::Conditional, deletable: AttributeRule::Conditional, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::Conditional, deletable: AttributeRule::Conditional, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Conditional, modifiable: AttributeRule::Conditional, deletable: AttributeRule::Conditional, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::WrappingKeyLink,
        scope: AttributeScope::All,
        v2_0: None,
        v2_1: None,
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Both, modifiable: AttributeRule::Yes, deletable: AttributeRule::Yes, multi_instance: AttributeRule::No, always_present: AttributeRule::No }),
    },
    AttributePolicy {
        tag: Tag::X509CertificateIdentifier,
        scope: AttributeScope::X509Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::X509CertificateIssuer,
        scope: AttributeScope::X509Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    AttributePolicy {
        tag: Tag::X509CertificateSubject,
        scope: AttributeScope::X509Certificate,
        v2_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v2_1: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
        v3_0: Some(EditionPolicy { initializer: AttributeInitializer::Server, modifiable: AttributeRule::No, deletable: AttributeRule::No, multi_instance: AttributeRule::No, always_present: AttributeRule::Yes }),
    },
    ];
}

impl Attribute {
    /// Returns the OASIS policy metadata for this attribute if it is a
    /// standard KMIP attribute (`None` for vendor or unknown attributes).
    pub fn policy(&self) -> Option<&'static AttributePolicy> {
        self.tag().known().and_then(AttributePolicy::of)
    }
}

/// Validates a list of attributes supplied by a client when creating or
/// registering an object of `object_type` in `version`.
pub fn validate_create_attributes(
    attributes: &[Attribute],
    object_type: Option<ObjectType>,
    version: Version,
) -> Result<(), Error> {
    let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
    for attr in attributes {
        let Some(policy) = attr.policy() else {
            continue;
        };
        let Some(rule) = policy.in_version(version) else {
            return Err(Error::NotInVersion {
                what: format!("attribute {:?}", policy.tag),
                version,
            });
        };
        if !policy.can_supply_on_create(version) {
            return Err(Error::Invalid {
                tag: policy.tag.into(),
                reason: format!(
                    "attribute {:?} is server-only and cannot be set by the client on creation",
                    policy.tag
                ),
            });
        }
        if let Some(obj_type) = object_type
            && !policy.scope.applies_to(obj_type)
        {
            return Err(Error::Invalid {
                tag: policy.tag.into(),
                reason: format!(
                    "attribute {:?} does not apply to object type {:?}",
                    policy.tag, obj_type
                ),
            });
        }
        let count = counts.entry(policy.tag.value()).or_insert(0);
        *count += 1;
        if *count > 1 && !rule.allows_multiple() {
            return Err(Error::Invalid {
                tag: policy.tag.into(),
                reason: format!(
                    "attribute {:?} allows only a single instance in {}",
                    policy.tag, version
                ),
            });
        }
    }
    Ok(())
}

/// Validates an attribute passed to `AddAttribute`, `ModifyAttribute`, or
/// `SetAttribute` in `version`.
pub fn validate_write_attribute(
    attribute: &Attribute,
    version: Version,
    is_add: bool,
) -> Result<(), Error> {
    let Some(policy) = attribute.policy() else {
        return Ok(());
    };
    let Some(rule) = policy.in_version(version) else {
        return Err(Error::NotInVersion {
            what: format!("attribute {:?}", policy.tag),
            version,
        });
    };
    let allowed = if is_add {
        rule.client_can_initialize() || rule.client_can_modify()
    } else {
        rule.client_can_modify()
    };
    if !allowed {
        return Err(Error::Invalid {
            tag: policy.tag.into(),
            reason: format!(
                "attribute {:?} is read-only for clients in {}",
                policy.tag, version
            ),
        });
    }
    Ok(())
}

/// Validates an `AttributeReference` passed to `DeleteAttribute` in `version`.
pub fn validate_delete_attribute(
    reference: &AttributeReference,
    version: Version,
) -> Result<(), Error> {
    let AttributeReference::Standard(tag_id) = reference else {
        return Ok(());
    };
    let Some(tag) = tag_id.known() else {
        return Ok(());
    };
    let Some(policy) = AttributePolicy::of(tag) else {
        return Ok(());
    };
    let Some(rule) = policy.in_version(version) else {
        return Err(Error::NotInVersion {
            what: format!("attribute {:?}", policy.tag),
            version,
        });
    };
    if !rule.client_can_delete() {
        return Err(Error::Invalid {
            tag: policy.tag.into(),
            reason: format!(
                "attribute {:?} cannot be deleted by a client in {}",
                policy.tag, version
            ),
        });
    }
    Ok(())
}

/// Validates an `AdjustAttribute` request according to OASIS section 6.1.3.
pub fn validate_adjust_attribute(
    reference: &AttributeReference,
    adjustment_type: AdjustmentType,
    value: Option<&AdjustmentValue>,
    version: Version,
) -> Result<(), Error> {
    if let AttributeReference::Standard(tag_id) = reference
        && let Some(tag) = tag_id.known()
        && let Some(policy) = AttributePolicy::of(tag)
    {
        let Some(rule) = policy.in_version(version) else {
            return Err(Error::NotInVersion {
                what: format!("attribute {:?}", policy.tag),
                version,
            });
        };
        if !rule.client_can_modify() {
            return Err(Error::Invalid {
                tag: policy.tag.into(),
                reason: format!(
                    "attribute {:?} is read-only and cannot be adjusted in {}",
                    policy.tag, version
                ),
            });
        }
        if rule.allows_multiple() {
            return Err(Error::Invalid {
                tag: policy.tag.into(),
                reason: format!(
                    "attribute {:?} may have multiple instances and cannot be adjusted",
                    policy.tag
                ),
            });
        }
    }
    if adjustment_type == AdjustmentType::Negate && value.is_some() {
        return Err(Error::Invalid {
            tag: Tag::AdjustmentValue.into(),
            reason: "Adjustment Value must be omitted when Adjustment Type is Negate".into(),
        });
    }
    Ok(())
}
