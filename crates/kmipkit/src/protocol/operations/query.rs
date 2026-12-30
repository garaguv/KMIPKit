//! *Query*: asks what the server supports and who it is.
//!
//! Specification: *Query* in *Client-to-Server Operations* and the structures
//! of its response in *Operations Data Structures* (KMIP 2.0, 2.1 and 3.0);
//! the same operation in the server-to-client direction. KMIP 2.1 lets the
//! request restrict the answer to some *Object Groups*; KMIP 3.0 adds
//! *Credential Information*.

use super::{DefaultsInformation, ObjectGroups};
use crate::Version;
use crate::protocol::attributes::RngParameters;
use crate::protocol::fields::{Item, Reader, Result, Writer};
use crate::protocol::layout::{
    Boolean, Enumerate, Field, Integer, Optional, Repeated, Required, StorageMasks, TextString,
    Typed,
};
use crate::protocol::{Enumerated, Error};
use crate::spec::{
    AttestationType, ClientRegistrationMethod, CredentialType, DestroyAction, ItemType, ObjectType,
    Operation, ProfileName, ProtectionStorageMask, QueryFunction, RngMode, ShreddingAlgorithm, Tag,
    UnwrapMode, ValidationAuthorityType, ValidationType,
};
use crate::ttlv::Ttlv;

/// *Server Information*: what a server says about itself. All of it is for
/// people to read; none of it has a format.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ServerInformation {
    /// *Server Name*.
    pub server_name: Option<String>,
    /// *Server Serial Number*.
    pub server_serial_number: Option<String>,
    /// *Server Version*.
    pub server_version: Option<String>,
    /// *Server Load*.
    pub server_load: Option<String>,
    /// *Product Name*.
    pub product_name: Option<String>,
    /// *Build Level*.
    pub build_level: Option<String>,
    /// *Build Date*.
    pub build_date: Option<String>,
    /// *Cluster Info*.
    pub cluster_info: Option<String>,
    /// *Alternate Failover Endpoints*.
    pub alternate_failover_endpoints: Vec<String>,
    /// Any other items, which each vendor defines.
    pub vendor_specific: Vec<Ttlv>,
}

// The vendor's items are raw: of their bytes, only how many.
impl std::fmt::Debug for ServerInformation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerInformation")
            .field("server_name", &self.server_name)
            .field("server_serial_number", &self.server_serial_number)
            .field("server_version", &self.server_version)
            .field("server_load", &self.server_load)
            .field("product_name", &self.product_name)
            .field("build_level", &self.build_level)
            .field("build_date", &self.build_date)
            .field("cluster_info", &self.cluster_info)
            .field(
                "alternate_failover_endpoints",
                &self.alternate_failover_endpoints,
            )
            .field(
                "vendor_specific",
                &crate::codec::Hidden(&self.vendor_specific),
            )
            .finish()
    }
}

// Written by hand: the structure ends with items of any tag.
impl Item for ServerInformation {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut information = Writer::new(tag, version)?;
        for (tag, text) in self.texts() {
            <Optional<TextString>>::put(&mut information, tag, text)?;
        }
        <Repeated<TextString>>::put(
            &mut information,
            Tag::AlternateFailoverEndpoints,
            &self.alternate_failover_endpoints,
        )?;
        for item in &self.vendor_specific {
            information.put_item(item.clone());
        }
        Ok(information.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<ServerInformation> {
        let mut information = Reader::new(item, tag, version)?;
        let mut text = |tag| <Optional<TextString>>::take(&mut information, tag);
        let decoded = ServerInformation {
            server_name: text(Tag::ServerName)?,
            server_serial_number: text(Tag::ServerSerialNumber)?,
            server_version: text(Tag::ServerVersion)?,
            server_load: text(Tag::ServerLoad)?,
            product_name: text(Tag::ProductName)?,
            build_level: text(Tag::BuildLevel)?,
            build_date: text(Tag::BuildDate)?,
            cluster_info: text(Tag::ClusterInfo)?,
            alternate_failover_endpoints: <Repeated<TextString>>::take(
                &mut information,
                Tag::AlternateFailoverEndpoints,
            )?,
            vendor_specific: information.rest().into_iter().cloned().collect(),
        };
        information.finish()?;
        Ok(decoded)
    }
}

impl ServerInformation {
    /// The optional Text String fields, in the order of the specification.
    fn texts(&self) -> [(Tag, &Option<String>); 8] {
        [
            (Tag::ServerName, &self.server_name),
            (Tag::ServerSerialNumber, &self.server_serial_number),
            (Tag::ServerVersion, &self.server_version),
            (Tag::ServerLoad, &self.server_load),
            (Tag::ProductName, &self.product_name),
            (Tag::BuildLevel, &self.build_level),
            (Tag::BuildDate, &self.build_date),
            (Tag::ClusterInfo, &self.cluster_info),
        ]
    }
}

structure! {
    /// *Extension Information*: an item a vendor added to the protocol.
    pub struct ExtensionInformation {
        /// *Extension Name*.
        pub extension_name: String = Required<TextString>[ExtensionName],
        /// *Extension Tag*: the tag of the item.
        pub extension_tag: Option<i32> = Optional<Integer>[ExtensionTag],
        /// *Extension Type*: the item type of the item.
        pub extension_type: Option<Enumerated<ItemType>> = Optional<Enumerate<ItemType>>[ExtensionType],
        /// *Extension Enumeration*: the value of the item, if it is a value
        /// added to an enumeration.
        pub extension_enumeration: Option<i32> = Optional<Integer>[ExtensionEnumeration],
        /// *Extension Attribute*: whether the item is an attribute.
        pub extension_attribute: Option<bool> = Optional<Boolean>[ExtensionAttribute],
        /// *Extension Parent Structure Tag*: the tag of the structure the item
        /// goes in.
        pub extension_parent_structure_tag: Option<i32> = Optional<Integer>[ExtensionParentStructureTag],
        /// *Extension Description*.
        pub extension_description: Option<String> = Optional<TextString>[ExtensionDescription],
    }
}

structure! {
    /// *Profile Version*.
    #[derive(Copy)]
    pub struct ProfileVersion {
        /// *Profile Version Major*.
        pub major: i32 = Required<Integer>[ProfileVersionMajor],
        /// *Profile Version Minor*.
        pub minor: i32 = Required<Integer>[ProfileVersionMinor],
    }
}

structure! {
    /// *Profile Information*: a profile the server conforms to.
    pub struct ProfileInformation {
        /// *Profile Name*.
        pub profile_name: Enumerated<ProfileName> = Required<Enumerate<ProfileName>>[ProfileName],
        /// *Profile Version*.
        pub profile_version: Option<ProfileVersion> = Optional<Typed<ProfileVersion>>[ProfileVersion],
        /// *Server URI* where the profile is served.
        pub server_uri: Option<String> = Optional<TextString>[ServerUri],
        /// *Server Port* where the profile is served.
        pub server_port: Option<i32> = Optional<Integer>[ServerPort],
    }
}

structure! {
    /// *Validation Information*: a formal validation of the server, such as
    /// one of FIPS 140 or Common Criteria.
    pub struct ValidationInformation {
        /// *Validation Authority Type*.
        pub validation_authority_type: Enumerated<ValidationAuthorityType> = Required<Enumerate<ValidationAuthorityType>>[ValidationAuthorityType],
        /// *Validation Authority Country*.
        pub validation_authority_country: Option<String> = Optional<TextString>[ValidationAuthorityCountry],
        /// *Validation Authority URI*.
        pub validation_authority_uri: Option<String> = Optional<TextString>[ValidationAuthorityUri],
        /// *Validation Version Major*.
        pub validation_version_major: i32 = Required<Integer>[ValidationVersionMajor],
        /// *Validation Version Minor*.
        pub validation_version_minor: Option<i32> = Optional<Integer>[ValidationVersionMinor],
        /// *Validation Type*.
        pub validation_type: Enumerated<ValidationType> = Required<Enumerate<ValidationType>>[ValidationType],
        /// *Validation Level*.
        pub validation_level: i32 = Required<Integer>[ValidationLevel],
        /// *Validation Certificate Identifier*.
        pub validation_certificate_identifier: Option<String> = Optional<TextString>[ValidationCertificateIdentifier],
        /// *Validation Certificate URI*.
        pub validation_certificate_uri: Option<String> = Optional<TextString>[ValidationCertificateUri],
        /// *Validation Vendor URI*.
        pub validation_vendor_uri: Option<String> = Optional<TextString>[ValidationVendorUri],
        /// *Validation Profile*, once for each.
        pub validation_profiles: Vec<String> = Repeated<TextString>[ValidationProfile],
    }
}

structure! {
    /// *Capability Information*: optional behaviour the server has.
    #[derive(Default)]
    pub struct CapabilityInformation {
        /// *Streaming Capability*: multi-part cryptographic operations.
        pub streaming_capability: Option<bool> = Optional<Boolean>[StreamingCapability],
        /// *Asynchronous Capability*: asynchronous operations.
        pub asynchronous_capability: Option<bool> = Optional<Boolean>[AsynchronousCapability],
        /// *Attestation Capability*.
        pub attestation_capability: Option<bool> = Optional<Boolean>[AttestationCapability],
        /// *Batch Undo Capability*: undoing a batch that fails.
        pub batch_undo_capability: Option<bool> = Optional<Boolean>[BatchUndoCapability],
        /// *Batch Continue Capability*: continuing a batch after a failure.
        pub batch_continue_capability: Option<bool> = Optional<Boolean>[BatchContinueCapability],
        /// *Unwrap Mode*: when the server unwraps the keys it is given.
        pub unwrap_mode: Option<Enumerated<UnwrapMode>> = Optional<Enumerate<UnwrapMode>>[UnwrapMode],
        /// *Destroy Action*: what destroying key material does.
        pub destroy_action: Option<Enumerated<DestroyAction>> = Optional<Enumerate<DestroyAction>>[DestroyAction],
        /// *Shredding Algorithm*.
        pub shredding_algorithm: Option<Enumerated<ShreddingAlgorithm>> = Optional<Enumerate<ShreddingAlgorithm>>[ShreddingAlgorithm],
        /// *RNG Mode*.
        pub rng_mode: Option<Enumerated<RngMode>> = Optional<Enumerate<RngMode>>[RngMode],
        /// *Quantum Safe Capability*.
        pub quantum_safe_capability: Option<bool> = Optional<Boolean>[QuantumSafeCapability],
        /// *Performs CRL Checks*. KMIP 3.0.
        pub performs_crl_checks: Option<bool> = Optional<Boolean>[PerformsCrlChecks],
    }
}

structure! {
    /// *Credential Information*: the credentials the server accepts.
    /// KMIP 3.0.
    #[derive(Default)]
    pub struct CredentialInformation {
        /// *Credential Type*, once for each.
        pub credential_types: Vec<Enumerated<CredentialType>> = Repeated<Enumerate<CredentialType>>[CredentialType],
    }
}

payload! {
    /// The request payload of *Query*.
    #[derive(Default)]
    pub struct QueryRequest in RequestPayload {
        /// *Query Function*, once for each thing asked.
        pub query_functions: Vec<Enumerated<QueryFunction>> = Repeated<Enumerate<QueryFunction>>[QueryFunction],
        /// *Object Groups*: answer for the members of these groups only.
        /// KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391).
        pub object_groups: Option<ObjectGroups> = QueryObjectGroups[ObjectGroups],
    }
}

/// *Object Groups* in *Query*: valid in KMIP 2.1 C-to-S only.
struct QueryObjectGroups;

impl Field for QueryObjectGroups {
    type Value = Option<ObjectGroups>;

    fn put(request: &mut Writer, tag: Tag, groups: &Option<ObjectGroups>) -> Result<()> {
        if groups.is_some() && request.version() != Version::V2_1 {
            return Err(Error::NotInVersion {
                what: "Object Groups in Query".into(),
                version: request.version(),
            });
        }
        <Optional<Typed<ObjectGroups>> as Field>::put(request, tag, groups)
    }

    fn take(request: &mut Reader<'_>, tag: Tag) -> Result<Option<ObjectGroups>> {
        let groups = <Optional<Typed<ObjectGroups>> as Field>::take(request, tag)?;
        if groups.is_some() && request.version() != Version::V2_1 {
            return Err(Error::NotInVersion {
                what: "Object Groups in Query".into(),
                version: request.version(),
            });
        }
        Ok(groups)
    }
}

operation!(QueryRequest, Query, QueryResponse);

payload! {
    /// The response payload of *Query*: each field answers one *Query
    /// Function* and is absent or empty if it was not asked.
    #[derive(Default)]
    pub struct QueryResponse in ResponsePayload {
        /// *Operation*, once for each one supported.
        pub operations: Vec<Enumerated<Operation>> = Repeated<Enumerate<Operation>>[Operation],
        /// *Object Type*, once for each one supported.
        pub object_types: Vec<Enumerated<ObjectType>> = Repeated<Enumerate<ObjectType>>[ObjectType],
        /// *Vendor Identification*: who made the server.
        pub vendor_identification: Option<String> = Optional<TextString>[VendorIdentification],
        /// *Server Information*.
        pub server_information: Option<ServerInformation> = Optional<Typed<ServerInformation>>[ServerInformation],
        /// *Application Namespace*, once for each one supported.
        pub application_namespaces: Vec<String> = Repeated<TextString>[ApplicationNamespace],
        /// *Extension Information*, once for each extension.
        pub extension_information: Vec<ExtensionInformation> = Repeated<Typed<ExtensionInformation>>[ExtensionInformation],
        /// *Attestation Type*, once for each one supported.
        pub attestation_types: Vec<Enumerated<AttestationType>> = Repeated<Enumerate<AttestationType>>[AttestationType],
        /// *RNG Parameters*, once for each random number generator.
        pub rng_parameters: Vec<RngParameters> = Repeated<Typed<RngParameters>>[RngParameters],
        /// *Profile Information*, once for each profile.
        pub profile_information: Vec<ProfileInformation> = Repeated<Typed<ProfileInformation>>[ProfileInformation],
        /// *Validation Information*, once for each validation.
        pub validation_information: Vec<ValidationInformation> = Repeated<Typed<ValidationInformation>>[ValidationInformation],
        /// *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only
        /// one from a server.
        pub capability_information: Vec<CapabilityInformation> = Repeated<Typed<CapabilityInformation>>[CapabilityInformation],
        /// *Client Registration Method*, once for each one supported.
        pub client_registration_methods: Vec<Enumerated<ClientRegistrationMethod>> = Repeated<Enumerate<ClientRegistrationMethod>>[ClientRegistrationMethod],
        /// *Defaults Information*.
        pub defaults_information: Option<DefaultsInformation> = Optional<Typed<DefaultsInformation>>[DefaultsInformation],
        /// *Protection Storage Masks* the server supports.
        pub protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[ProtectionStorageMasks],
        /// *Credential Information*. KMIP 3.0.
        pub credential_information: Option<CredentialInformation> = Optional<Typed<CredentialInformation>>[CredentialInformation],
    }
}

impl QueryResponse {
    /// Checks that this response contains only the 11 fields allowed in a
    /// client's answer to a server-initiated *Query* (OASIS 2.0 Table 315,
    /// 2.1 Table 347, 3.0 Table 456). Rejects the four server-only fields:
    /// *Application Namespace*, *Defaults Information*, *Protection Storage
    /// Masks* and *Credential Information*.
    pub fn validate_client_response(&self) -> Result<()> {
        if !self.application_namespaces.is_empty() {
            return Err(Error::Invalid {
                tag: Tag::ApplicationNamespace.into(),
                reason: "Application Namespace is only valid in a server Query response".into(),
            });
        }
        if self.defaults_information.is_some() {
            return Err(Error::Invalid {
                tag: Tag::DefaultsInformation.into(),
                reason: "Defaults Information is only valid in a server Query response".into(),
            });
        }
        if self.protection_storage_masks.is_some() {
            return Err(Error::Invalid {
                tag: Tag::ProtectionStorageMasks.into(),
                reason: "Protection Storage Masks is only valid in a server Query response".into(),
            });
        }
        if self.credential_information.is_some() {
            return Err(Error::Invalid {
                tag: Tag::CredentialInformation.into(),
                reason: "Credential Information is only valid in a server Query response".into(),
            });
        }
        Ok(())
    }
}
