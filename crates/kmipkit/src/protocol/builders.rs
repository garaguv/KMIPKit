//! Fluent constructors and chainable builders for all KMIP compound
//! structures and auxiliary groups (Phase 3).
//!
//! Every structure in `protocol::attributes`, `protocol::objects`,
//! `protocol::credential`, `protocol::message`, and `protocol::operations`
//! can be constructed and refined cleanly without struct-literal boilerplate
//! or raw `Ttlv` items.

use crate::Secret;
use crate::protocol::attributes::{
    AlternativeName, ApplicationSpecificInformation, Attribute, CryptographicDomainParameters,
    CryptographicParameters, DeactivationReason, Digest, KeyValueLocation, Name, RngParameters,
    RotateName, UsageLimits, X509CertificateIdentifier, X509CertificateIssuer,
    X509CertificateSubject,
};
use crate::protocol::credential::{Credential, Nonce, Ticket};
use crate::protocol::message::MessageExtension;
use crate::protocol::objects::{
    Certificate, CertificateRequest, DeviceCredential, HashedPasswordCredential, KeyBlock,
    KeyInformation, KeyMaterial, KeyValue, KeyWrappingData, ManagedObject, OpaqueObject,
    OtpCredential, PasswordCredential, PgpKey, SecretData, SplitKey,
};
use crate::protocol::operations::{
    AsynchronousCorrelationValues, AsynchronousRequest, AttributeReference, Constraint,
    Constraints, CredentialInformation, DefaultsInformation, DerivationParameters,
    ExtensionInformation, KeyWrappingSpecification, ObjectDefaults, ObjectGroups, ObjectTypes,
    Objects, Operations, ProfileInformation, ProfileVersion, ProtocolVersion, Right, Rights,
    ServerInformation, ValidationInformation,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{
    self, AlternativeNameType, AttestationType, CertificateRequestType, CryptographicAlgorithm,
    DeactivationReasonCode, DrbgAlgorithm, EncodingOption, Fips186Variation, HashingAlgorithm,
    ItemType, KeyCompressionType, KeyFormatType, KeyValueLocationType, NameType, ObjectType,
    Operation, OtpAlgorithm, ProcessingStage, ProfileName, RecommendedCurve, RngAlgorithm,
    RotateNameType, SplitKeyMethod, Tag, TicketType, UnwrapMode, UsageLimitsUnit,
    ValidationAuthorityType, ValidationType, WrappingMethod,
};
use crate::ttlv::Ttlv;

// --- Auxiliary groups: Identifier / AttributeReference / ManagedObject -----

impl Identifier {
    /// Refers to an object by its *Name* (*Name Reference*, KMIP 3.0).
    pub fn by_name(name: impl Into<String>) -> Identifier {
        Identifier::Name(name.into())
    }

    /// Refers to an object by a KMIP 3.0 *Reference* item.
    pub fn reference(id: impl Into<String>) -> Identifier {
        Identifier::Reference(id.into())
    }

    /// Refers to an object produced earlier in the same batch by a
    /// *Unique Identifier* enumeration selector.
    pub fn batch_ref(placeholder: impl Into<Enumerated<spec::UniqueIdentifier>>) -> Identifier {
        Identifier::Placeholder(placeholder.into())
    }

    /// Refers to an object produced in the same batch by zero-based or
    /// negative relative index.
    pub fn batch_index(index: i32) -> Identifier {
        Identifier::Index(index)
    }
}

impl AttributeReference {
    /// A reference to a standard KMIP attribute tag.
    pub fn standard(tag: Tag) -> AttributeReference {
        AttributeReference::Standard(tag.into())
    }

    /// A reference to a vendor-specific attribute by vendor ID and name.
    pub fn vendor(
        vendor_identification: impl Into<String>,
        attribute_name: impl Into<String>,
    ) -> AttributeReference {
        AttributeReference::Vendor {
            vendor_identification: vendor_identification.into(),
            attribute_name: attribute_name.into(),
        }
    }
}

impl ManagedObject {
    /// Wraps a [`KeyBlock`] as a *Symmetric Key*.
    pub fn symmetric_key(key_block: KeyBlock) -> ManagedObject {
        ManagedObject::SymmetricKey(key_block)
    }

    /// Wraps a [`KeyBlock`] as a *Private Key*.
    pub fn private_key(key_block: KeyBlock) -> ManagedObject {
        ManagedObject::PrivateKey(key_block)
    }

    /// Wraps a [`KeyBlock`] as a *Public Key*.
    pub fn public_key(key_block: KeyBlock) -> ManagedObject {
        ManagedObject::PublicKey(key_block)
    }

    /// Wraps a [`Certificate`].
    pub fn certificate(certificate: Certificate) -> ManagedObject {
        ManagedObject::Certificate(certificate)
    }

    /// Wraps a [`CertificateRequest`].
    pub fn certificate_request(request: CertificateRequest) -> ManagedObject {
        ManagedObject::CertificateRequest(request)
    }

    /// Wraps a [`SecretData`].
    pub fn secret_data(secret_data: SecretData) -> ManagedObject {
        ManagedObject::SecretData(secret_data)
    }

    /// Wraps an [`OpaqueObject`].
    pub fn opaque_object(opaque: OpaqueObject) -> ManagedObject {
        ManagedObject::OpaqueObject(opaque)
    }

    /// Wraps a [`SplitKey`].
    pub fn split_key(split_key: SplitKey) -> ManagedObject {
        ManagedObject::SplitKey(split_key)
    }

    /// Wraps a [`PgpKey`].
    pub fn pgp_key(pgp_key: PgpKey) -> ManagedObject {
        ManagedObject::PgpKey(pgp_key)
    }
}

// --- 3.1 Structured attributes ---------------------------------------------

impl Name {
    /// Sets the *Name Type* (KMIP 2.x; KMIP 3.0 only permits Uninterpreted Text String).
    pub fn with_type(mut self, name_type: impl Into<Enumerated<NameType>>) -> Self {
        self.name_type = name_type.into();
        self
    }
}

impl RotateName {
    /// Sets the *Rotate Name Type* (KMIP 2.1; KMIP 3.0 only permits Uninterpreted Text String).
    pub fn with_type(mut self, name_type: impl Into<Enumerated<RotateNameType>>) -> Self {
        self.name_type = name_type.into();
        self
    }
}

impl AlternativeName {
    /// An *Alternative Name* with its value and type.
    pub fn new(
        value: impl Into<String>,
        name_type: impl Into<Enumerated<AlternativeNameType>>,
    ) -> Self {
        Self {
            value: value.into(),
            name_type: name_type.into(),
        }
    }
}

impl ApplicationSpecificInformation {
    /// *Application Specific Information* for `namespace` with no data yet.
    pub fn new(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            data: None,
        }
    }

    /// Sets *Application Data*.
    pub fn data(mut self, data: impl Into<String>) -> Self {
        self.data = Some(data.into());
        self
    }
}

impl CryptographicDomainParameters {
    /// Sets *Qlength* in bits.
    pub fn with_qlength(mut self, bits: i32) -> Self {
        self.qlength = Some(bits);
        self
    }

    /// Sets *Recommended Curve*.
    pub fn with_curve(mut self, curve: impl Into<Enumerated<RecommendedCurve>>) -> Self {
        self.recommended_curve = Some(curve.into());
        self
    }
}

impl Digest {
    /// A *Digest* with its hashing algorithm.
    pub fn new(hashing_algorithm: impl Into<Enumerated<HashingAlgorithm>>) -> Self {
        Self {
            hashing_algorithm: hashing_algorithm.into(),
            digest_value: None,
            key_format_type: None,
        }
    }

    /// Sets *Digest Value*.
    pub fn digest_value(mut self, value: impl Into<Vec<u8>>) -> Self {
        self.digest_value = Some(value.into());
        self
    }

    /// Sets *Key Format Type*.
    pub fn key_format_type(mut self, format: impl Into<Enumerated<KeyFormatType>>) -> Self {
        self.key_format_type = Some(format.into());
        self
    }
}

impl KeyValueLocation {
    /// A *Key Value Location* with its value and type.
    pub fn new(
        value: impl Into<String>,
        location_type: impl Into<Enumerated<KeyValueLocationType>>,
    ) -> Self {
        Self {
            value: value.into(),
            location_type: location_type.into(),
        }
    }
}

impl RngParameters {
    /// *RNG Parameters* starting from *RNG Algorithm*.
    pub fn new(rng_algorithm: impl Into<Enumerated<RngAlgorithm>>) -> Self {
        Self {
            rng_algorithm: rng_algorithm.into(),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            hashing_algorithm: None,
            drbg_algorithm: None,
            recommended_curve: None,
            fips186_variation: None,
            prediction_resistance: None,
        }
    }

    /// Sets *Cryptographic Algorithm*.
    pub fn cryptographic_algorithm(
        mut self,
        algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
    ) -> Self {
        self.cryptographic_algorithm = Some(algorithm.into());
        self
    }

    /// Sets *Cryptographic Length* in bits.
    pub fn cryptographic_length(mut self, length: i32) -> Self {
        self.cryptographic_length = Some(length);
        self
    }

    /// Sets *Hashing Algorithm*.
    pub fn hashing_algorithm(
        mut self,
        algorithm: impl Into<Enumerated<HashingAlgorithm>>,
    ) -> Self {
        self.hashing_algorithm = Some(algorithm.into());
        self
    }

    /// Sets *DRBG Algorithm*.
    pub fn drbg_algorithm(mut self, algorithm: impl Into<Enumerated<DrbgAlgorithm>>) -> Self {
        self.drbg_algorithm = Some(algorithm.into());
        self
    }

    /// Sets *Recommended Curve*.
    pub fn recommended_curve(mut self, curve: impl Into<Enumerated<RecommendedCurve>>) -> Self {
        self.recommended_curve = Some(curve.into());
        self
    }

    /// Sets *FIPS186 Variation*.
    pub fn fips186_variation(
        mut self,
        variation: impl Into<Enumerated<Fips186Variation>>,
    ) -> Self {
        self.fips186_variation = Some(variation.into());
        self
    }

    /// Sets *Prediction Resistance*.
    pub fn prediction_resistance(mut self, enabled: bool) -> Self {
        self.prediction_resistance = Some(enabled);
        self
    }
}

impl DeactivationReason {
    /// A *Deactivation Reason* with its code and no message (KMIP 3.0).
    pub fn new(code: impl Into<Enumerated<DeactivationReasonCode>>) -> Self {
        Self {
            code: code.into(),
            message: None,
        }
    }

    /// Sets *Deactivation Message*.
    pub fn message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }
}

impl UsageLimits {
    /// Creates a *Usage Limits* input for object creation or modification:
    /// sets `total` and `unit` while leaving `count` unset so the server
    /// initializes the remaining balance to `total` (OASIS chapter 4).
    pub fn new(total: i64, unit: impl Into<Enumerated<UsageLimitsUnit>>) -> Self {
        Self {
            total,
            count: None,
            unit: unit.into(),
        }
    }

    /// Sets *Usage Limits Count* explicitly (used when modeling server state
    /// or decoding test vectors).
    pub fn with_count(mut self, count: i64) -> Self {
        self.count = Some(count);
        self
    }
}

impl X509CertificateIdentifier {
    /// An *X.509 Certificate Identifier* from DER issuer DN and serial number.
    pub fn new(
        issuer_distinguished_name: impl Into<Vec<u8>>,
        certificate_serial_number: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            issuer_distinguished_name: issuer_distinguished_name.into(),
            certificate_serial_number: certificate_serial_number.into(),
        }
    }
}

impl X509CertificateIssuer {
    /// An *X.509 Certificate Issuer* from DER issuer DN.
    pub fn new(issuer_distinguished_name: impl Into<Vec<u8>>) -> Self {
        Self {
            issuer_distinguished_name: issuer_distinguished_name.into(),
            issuer_alternative_names: Vec::new(),
        }
    }

    /// Appends an *Issuer Alternative Name*.
    pub fn alternative_name(mut self, name: impl Into<Vec<u8>>) -> Self {
        self.issuer_alternative_names.push(name.into());
        self
    }
}

impl X509CertificateSubject {
    /// An *X.509 Certificate Subject* from DER subject DN.
    pub fn new(subject_distinguished_name: impl Into<Vec<u8>>) -> Self {
        Self {
            subject_distinguished_name: subject_distinguished_name.into(),
            subject_alternative_names: Vec::new(),
        }
    }

    /// Appends a *Subject Alternative Name*.
    pub fn alternative_name(mut self, name: impl Into<Vec<u8>>) -> Self {
        self.subject_alternative_names.push(name.into());
        self
    }
}

// --- 3.2 Keys, transparent formats & wrapping ------------------------------

impl KeyInformation {
    /// *Encryption Key Information* or *MAC/Signature Key Information* for a key ID.
    pub fn new(unique_identifier: impl Into<Identifier>) -> Self {
        Self {
            unique_identifier: unique_identifier.into(),
            cryptographic_parameters: None,
        }
    }

    /// Sets *Cryptographic Parameters*.
    pub fn cryptographic_parameters(mut self, parameters: CryptographicParameters) -> Self {
        self.cryptographic_parameters = Some(parameters);
        self
    }
}

impl KeyWrappingData {
    /// *Key Wrapping Data* with its wrapping method.
    pub fn new(wrapping_method: impl Into<Enumerated<WrappingMethod>>) -> Self {
        Self {
            wrapping_method: wrapping_method.into(),
            encryption_key_information: None,
            mac_signature_key_information: None,
            mac_signature: None,
            iv_counter_nonce: None,
            encoding_option: None,
        }
    }

    /// Sets *Encryption Key Information*.
    pub fn encryption_key_information(mut self, info: KeyInformation) -> Self {
        self.encryption_key_information = Some(info);
        self
    }

    /// Sets *MAC/Signature Key Information*.
    pub fn mac_signature_key_information(mut self, info: KeyInformation) -> Self {
        self.mac_signature_key_information = Some(info);
        self
    }

    /// Sets *MAC/Signature*.
    pub fn mac_signature(mut self, mac_signature: impl Into<Vec<u8>>) -> Self {
        self.mac_signature = Some(mac_signature.into());
        self
    }

    /// Sets *IV/Counter/Nonce*.
    pub fn iv_counter_nonce(mut self, iv: impl Into<Vec<u8>>) -> Self {
        self.iv_counter_nonce = Some(iv.into());
        self
    }

    /// Sets *Encoding Option*.
    pub fn encoding_option(mut self, option: impl Into<Enumerated<EncodingOption>>) -> Self {
        self.encoding_option = Some(option.into());
        self
    }
}

impl KeyWrappingSpecification {
    /// *Key Wrapping Specification* with its wrapping method.
    pub fn new(wrapping_method: impl Into<Enumerated<WrappingMethod>>) -> Self {
        Self {
            wrapping_method: wrapping_method.into(),
            encryption_key_information: None,
            mac_signature_key_information: None,
            attribute_names: Vec::new(),
            encoding_option: None,
        }
    }

    /// Sets *Encryption Key Information*.
    pub fn encryption_key_information(mut self, info: KeyInformation) -> Self {
        self.encryption_key_information = Some(info);
        self
    }

    /// Sets *MAC/Signature Key Information*.
    pub fn mac_signature_key_information(mut self, info: KeyInformation) -> Self {
        self.mac_signature_key_information = Some(info);
        self
    }

    /// Appends one attribute name to wrap with the key.
    pub fn attribute_name(mut self, name: impl Into<String>) -> Self {
        self.attribute_names.push(name.into());
        self
    }

    /// Appends multiple attribute names to wrap with the key.
    pub fn attribute_names<S: Into<String>>(
        mut self,
        names: impl IntoIterator<Item = S>,
    ) -> Self {
        self.attribute_names
            .extend(names.into_iter().map(Into::into));
        self
    }

    /// Sets *Encoding Option*.
    pub fn encoding_option(mut self, option: impl Into<Enumerated<EncodingOption>>) -> Self {
        self.encoding_option = Some(option.into());
        self
    }
}

impl KeyBlock {
    /// A key block without *Key Value* (metadata-only key block).
    pub fn without_value(key_format_type: impl Into<Enumerated<KeyFormatType>>) -> Self {
        Self {
            key_format_type: key_format_type.into(),
            key_compression_type: None,
            key_value: None,
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        }
    }

    /// A wrapped key block holding ciphertext bytes and wrapping metadata.
    pub fn wrapped(
        key_format_type: impl Into<Enumerated<KeyFormatType>>,
        wrapped_bytes: impl Into<Secret<Vec<u8>>>,
        wrapping_data: KeyWrappingData,
    ) -> Self {
        Self {
            key_format_type: key_format_type.into(),
            key_compression_type: None,
            key_value: Some(KeyValue::Wrapped(wrapped_bytes.into())),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: Some(wrapping_data),
        }
    }

    /// A plaintext key block with structured [`KeyMaterial`].
    pub fn from_material(
        key_format_type: impl Into<Enumerated<KeyFormatType>>,
        key_material: KeyMaterial,
    ) -> Self {
        Self {
            key_format_type: key_format_type.into(),
            key_compression_type: None,
            key_value: Some(KeyValue::Plain {
                key_material,
                attributes: Vec::new(),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        }
    }

    /// A key block in PKCS#1 DER format.
    pub fn pkcs1(bytes: impl Into<Secret<Vec<u8>>>) -> Self {
        Self::new(KeyFormatType::Pkcs1, bytes)
    }

    /// A key block in PKCS#8 DER format.
    pub fn pkcs8(bytes: impl Into<Secret<Vec<u8>>>) -> Self {
        Self::new(KeyFormatType::Pkcs8, bytes)
    }

    /// A key block in X.509 SPKI DER format.
    pub fn x509(bytes: impl Into<Secret<Vec<u8>>>) -> Self {
        Self::new(KeyFormatType::X509, bytes)
    }

    /// A key block in SEC1 ECPrivateKey DER format.
    pub fn ec_private_key(bytes: impl Into<Secret<Vec<u8>>>) -> Self {
        Self::new(KeyFormatType::ECPrivateKey, bytes)
    }

    /// A key block in PKCS#12 format.
    pub fn pkcs12(bytes: impl Into<Secret<Vec<u8>>>) -> Self {
        Self::new(KeyFormatType::Pkcs12, bytes)
    }

    /// A KMIP 3.0 *Seed Private Key* key block (at least one of `seed` or `key`
    /// must be `Some`).
    pub fn seed_private_key(
        seed: Option<Secret<Vec<u8>>>,
        key: Option<Secret<Vec<u8>>>,
    ) -> Self {
        Self::from_material(
            KeyFormatType::SeedPrivateKey,
            KeyMaterial::SeedPrivateKey { seed, key },
        )
    }

    /// A *Transparent Symmetric Key* key block.
    pub fn transparent_symmetric(key: impl Into<Secret<Vec<u8>>>) -> Self {
        Self::from_material(
            KeyFormatType::TransparentSymmetricKey,
            KeyMaterial::TransparentSymmetricKey { key: key.into() },
        )
    }

    /// A *Transparent RSA Public Key* key block.
    pub fn transparent_rsa_public(
        modulus: impl Into<Vec<u8>>,
        public_exponent: impl Into<Vec<u8>>,
    ) -> Self {
        Self::from_material(
            KeyFormatType::TransparentRsaPublicKey,
            KeyMaterial::TransparentRsaPublicKey {
                modulus: modulus.into(),
                public_exponent: public_exponent.into(),
            },
        )
    }

    /// A *Transparent EC Public Key* key block.
    pub fn transparent_ec_public(
        recommended_curve: impl Into<Enumerated<RecommendedCurve>>,
        q_string: impl Into<Vec<u8>>,
    ) -> Self {
        Self::from_material(
            KeyFormatType::TransparentEcPublicKey,
            KeyMaterial::TransparentEcPublicKey {
                recommended_curve: recommended_curve.into(),
                q_string: q_string.into(),
            },
        )
    }

    /// A *Transparent EC Private Key* key block.
    pub fn transparent_ec_private(
        recommended_curve: impl Into<Enumerated<RecommendedCurve>>,
        d: impl Into<Secret<Vec<u8>>>,
    ) -> Self {
        Self::from_material(
            KeyFormatType::TransparentEcPrivateKey,
            KeyMaterial::TransparentEcPrivateKey {
                recommended_curve: recommended_curve.into(),
                d: d.into(),
            },
        )
    }

    /// Sets *Key Compression Type*.
    pub fn key_compression_type(
        mut self,
        compression: impl Into<Enumerated<KeyCompressionType>>,
    ) -> Self {
        self.key_compression_type = Some(compression.into());
        self
    }

    /// Sets *Key Wrapping Data*.
    pub fn key_wrapping_data(mut self, wrapping_data: KeyWrappingData) -> Self {
        self.key_wrapping_data = Some(wrapping_data);
        self
    }

    /// Adds an attribute inside a plaintext *Key Value*.
    pub fn key_value_attribute(mut self, attribute: impl Into<Attribute>) -> Self {
        if let Some(KeyValue::Plain { attributes, .. }) = &mut self.key_value {
            attributes.push(attribute.into());
        }
        self
    }
}

// --- 3.3 Object bodies & system credentials --------------------------------

impl CertificateRequest {
    /// A *Certificate Request* of type `request_type` (typically PKCS#10).
    pub fn new(
        certificate_request_type: impl Into<Enumerated<CertificateRequestType>>,
        certificate_request_value: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            certificate_request_type: certificate_request_type.into(),
            certificate_request_value: certificate_request_value.into(),
        }
    }
}

impl OpaqueObject {
    /// An *Opaque Object* with its vendor-defined *Opaque Data Type* and bytes.
    pub fn new(opaque_data_type: u32, opaque_data_value: impl Into<Secret<Vec<u8>>>) -> Self {
        Self {
            opaque_data_type,
            opaque_data_value: opaque_data_value.into(),
        }
    }
}

impl PgpKey {
    /// A *PGP Key* with its PGP key version and key block.
    pub fn new(pgp_key_version: i32, key_block: KeyBlock) -> Self {
        Self {
            pgp_key_version,
            key_block,
        }
    }
}

impl SplitKey {
    /// A *Split Key* part.
    pub fn new(
        split_key_parts: i32,
        key_part_identifier: i32,
        split_key_threshold: i32,
        split_key_method: impl Into<Enumerated<SplitKeyMethod>>,
        key_block: KeyBlock,
    ) -> Self {
        Self {
            split_key_parts,
            key_part_identifier,
            split_key_threshold,
            split_key_method: split_key_method.into(),
            prime_field_size: None,
            key_block,
        }
    }

    /// Sets *Prime Field Size* (required for Polynomial Sharing Prime Field).
    pub fn prime_field_size(mut self, prime_field_size: impl Into<Vec<u8>>) -> Self {
        self.prime_field_size = Some(prime_field_size.into());
        self
    }
}

impl PasswordCredential {
    /// A *Password Credential* holding a plaintext password (KMIP 3.0).
    pub fn from_password(password: impl Into<Secret<String>>) -> Self {
        Self {
            password: Some(password.into()),
            password_salt: None,
            password_salt_algorithm: None,
            salted_password: None,
            iteration_count: None,
        }
    }

    /// A *Password Credential* holding a salted password digest (KMIP 3.0).
    pub fn from_salted_password(
        salted_password: impl Into<Secret<Vec<u8>>>,
        password_salt: impl Into<Vec<u8>>,
        password_salt_algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
        iteration_count: Option<i32>,
    ) -> Self {
        Self {
            password: None,
            password_salt: Some(password_salt.into()),
            password_salt_algorithm: Some(password_salt_algorithm.into()),
            salted_password: Some(salted_password.into()),
            iteration_count,
        }
    }
}

impl DeviceCredential {
    /// An empty *Device Credential* (KMIP 3.0).
    pub fn new() -> Self {
        Self {
            device_serial_number: None,
            device_identifier: None,
            network_identifier: None,
            machine_identifier: None,
            media_identifier: None,
        }
    }

    /// Sets *Device Serial Number*.
    pub fn device_serial_number(mut self, value: impl Into<String>) -> Self {
        self.device_serial_number = Some(value.into());
        self
    }

    /// Sets *Device Identifier*.
    pub fn device_identifier(mut self, value: impl Into<String>) -> Self {
        self.device_identifier = Some(value.into());
        self
    }

    /// Sets *Network Identifier*.
    pub fn network_identifier(mut self, value: impl Into<String>) -> Self {
        self.network_identifier = Some(value.into());
        self
    }

    /// Sets *Machine Identifier*.
    pub fn machine_identifier(mut self, value: impl Into<String>) -> Self {
        self.machine_identifier = Some(value.into());
        self
    }

    /// Sets *Media Identifier*.
    pub fn media_identifier(mut self, value: impl Into<String>) -> Self {
        self.media_identifier = Some(value.into());
        self
    }
}

impl OtpCredential {
    /// An *OTP Credential* starting from *OTP Algorithm* (KMIP 3.0).
    pub fn new(otp_algorithm: impl Into<Enumerated<OtpAlgorithm>>) -> Self {
        Self {
            otp_algorithm: otp_algorithm.into(),
            otp_digest: None,
            otp_serial: None,
            otp_seed: None,
            otp_interval: None,
            otp_digits: None,
        }
    }

    /// Sets *OTP Digest* cryptographic algorithm.
    pub fn otp_digest(mut self, digest: impl Into<Enumerated<CryptographicAlgorithm>>) -> Self {
        self.otp_digest = Some(digest.into());
        self
    }

    /// Sets *OTP Serial*.
    pub fn otp_serial(mut self, serial: impl Into<String>) -> Self {
        self.otp_serial = Some(serial.into());
        self
    }

    /// Sets *OTP Seed*.
    pub fn otp_seed(mut self, seed: impl Into<Secret<Vec<u8>>>) -> Self {
        self.otp_seed = Some(seed.into());
        self
    }

    /// Sets *OTP Interval* in seconds.
    pub fn otp_interval(mut self, seconds: u32) -> Self {
        self.otp_interval = Some(seconds);
        self
    }

    /// Sets *OTP Digits*.
    pub fn otp_digits(mut self, digits: i32) -> Self {
        self.otp_digits = Some(digits);
        self
    }
}

impl HashedPasswordCredential {
    /// A *Hashed Password Credential* (KMIP 3.0).
    pub fn new(
        hashed_username_password: impl Into<Secret<Vec<u8>>>,
        hashed_password_username: impl Into<Secret<Vec<u8>>>,
    ) -> Self {
        Self {
            hashing_algorithm: None,
            hashed_username_password: hashed_username_password.into(),
            hashed_password_username: hashed_password_username.into(),
        }
    }

    /// Sets *Hashing Algorithm*.
    pub fn hashing_algorithm(
        mut self,
        algorithm: impl Into<Enumerated<HashingAlgorithm>>,
    ) -> Self {
        self.hashing_algorithm = Some(algorithm.into());
        self
    }
}

// --- 3.4 Authentication, nonce & tickets -----------------------------------

impl Ticket {
    /// A *Ticket* with its type and secret value.
    pub fn new(
        ticket_type: impl Into<Enumerated<TicketType>>,
        ticket_value: impl Into<Secret<Vec<u8>>>,
    ) -> Self {
        Self {
            ticket_type: ticket_type.into(),
            ticket_value: ticket_value.into(),
        }
    }
}

impl Nonce {
    /// A *Nonce* from its ID and value bytes.
    pub fn new(id: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            id: id.into(),
            value: value.into(),
        }
    }
}

impl Credential {
    /// Builds a *Username and Password* credential.
    pub fn username_and_password(
        username: impl Into<String>,
        password: Option<Secret<String>>,
    ) -> Self {
        Credential::UsernameAndPassword {
            username: username.into(),
            password,
        }
    }

    /// Builds a *Device* credential from serial number and optional password.
    pub fn device(
        device_serial_number: Option<String>,
        password: Option<Secret<String>>,
    ) -> Self {
        Credential::Device {
            device_serial_number,
            password,
            device_identifier: None,
            network_identifier: None,
            machine_identifier: None,
            media_identifier: None,
        }
    }

    /// Builds an *Attestation* credential.
    pub fn attestation(
        nonce: Nonce,
        attestation_type: impl Into<Enumerated<AttestationType>>,
        attestation_measurement: Option<Vec<u8>>,
        attestation_assertion: Option<Vec<u8>>,
    ) -> Self {
        Credential::Attestation {
            nonce,
            attestation_type: attestation_type.into(),
            attestation_measurement,
            attestation_assertion,
        }
    }

    /// Builds a *One Time Password* credential.
    pub fn one_time_password(
        username: impl Into<String>,
        password: Option<Secret<String>>,
        one_time_password: impl Into<Secret<String>>,
    ) -> Self {
        Credential::OneTimePassword {
            username: username.into(),
            password,
            one_time_password: one_time_password.into(),
        }
    }

    /// Builds a *Hashed Password* credential.
    pub fn hashed_password(
        username: impl Into<String>,
        timestamp: i64,
        hashing_algorithm: Option<Enumerated<HashingAlgorithm>>,
        hashed_password: impl Into<Secret<Vec<u8>>>,
    ) -> Self {
        Credential::HashedPassword {
            username: username.into(),
            timestamp,
            hashing_algorithm,
            hashed_password: hashed_password.into(),
        }
    }

    /// Builds a *Ticket* credential.
    pub fn ticket(ticket: Ticket) -> Self {
        Credential::Ticket(ticket)
    }
}

// --- 3.5 Derivation, rights, constraints & defaults ------------------------

impl DerivationParameters {
    /// Empty *Derivation Parameters*.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets *Cryptographic Parameters*.
    pub fn cryptographic_parameters(mut self, parameters: CryptographicParameters) -> Self {
        self.cryptographic_parameters = Some(parameters);
        self
    }

    /// Sets *Initialization Vector*.
    pub fn initialization_vector(mut self, iv: impl Into<Vec<u8>>) -> Self {
        self.initialization_vector = Some(iv.into());
        self
    }

    /// Appends one *Derivation Data* item (repeatable for SP 800-108 / HKDF).
    pub fn derivation_data(mut self, data: impl Into<Secret<Vec<u8>>>) -> Self {
        self.derivation_data.push(data.into());
        self
    }

    /// Sets *Salt*.
    pub fn salt(mut self, salt: impl Into<Vec<u8>>) -> Self {
        self.salt = Some(salt.into());
        self
    }

    /// Sets *Iteration Count*.
    pub fn iteration_count(mut self, count: i32) -> Self {
        self.iteration_count = Some(count);
        self
    }
}

impl Operations {
    /// Builds an *Operations* list from an iterator of operations.
    pub fn new<O: Into<Enumerated<Operation>>>(ops: impl IntoIterator<Item = O>) -> Self {
        Self {
            operations: ops.into_iter().map(Into::into).collect(),
        }
    }
}

impl ObjectTypes {
    /// Builds an *Object Types* list from an iterator of object types.
    pub fn new<T: Into<Enumerated<ObjectType>>>(types: impl IntoIterator<Item = T>) -> Self {
        Self {
            object_types: types.into_iter().map(Into::into).collect(),
        }
    }
}

impl ObjectGroups {
    /// Builds an *Object Groups* list from an iterator of group names/links.
    pub fn new<I: Into<Identifier>>(groups: impl IntoIterator<Item = I>) -> Self {
        Self {
            groups: groups.into_iter().map(Into::into).collect(),
        }
    }
}

impl ObjectDefaults {
    /// *Object Defaults* for a single *Object Type*.
    pub fn for_type(
        object_type: impl Into<Enumerated<ObjectType>>,
        attributes: Vec<Attribute>,
    ) -> Self {
        Self {
            object_type: Some(object_type.into()),
            object_types: None,
            attributes,
            object_groups: None,
        }
    }

    /// *Object Defaults* for multiple *Object Types* (KMIP 2.1 and 3.0).
    pub fn for_types(object_types: ObjectTypes, attributes: Vec<Attribute>) -> Self {
        Self {
            object_type: None,
            object_types: Some(object_types),
            attributes,
            object_groups: None,
        }
    }

    /// Restricts these defaults to specific *Object Groups* (KMIP 2.1 and 3.0).
    pub fn object_groups(mut self, groups: ObjectGroups) -> Self {
        self.object_groups = Some(groups);
        self
    }
}

impl DefaultsInformation {
    /// Builds *Defaults Information* from a list of [`ObjectDefaults`].
    pub fn new(object_defaults: impl IntoIterator<Item = ObjectDefaults>) -> Self {
        Self {
            object_defaults: object_defaults.into_iter().collect(),
        }
    }
}

impl Constraint {
    /// Builds a *Constraint* with required attribute values.
    pub fn new(attributes: Vec<Attribute>) -> Self {
        Self {
            object_types: None,
            object_groups: None,
            attributes: Some(attributes),
        }
    }

    /// Restricts this constraint to specific *Object Types*.
    pub fn object_types(mut self, object_types: ObjectTypes) -> Self {
        self.object_types = Some(object_types);
        self
    }

    /// Restricts this constraint to specific *Object Groups*.
    pub fn object_groups(mut self, object_groups: ObjectGroups) -> Self {
        self.object_groups = Some(object_groups);
        self
    }
}

impl Constraints {
    /// Builds *Constraints* from a list of [`Constraint`].
    pub fn new(constraints: impl IntoIterator<Item = Constraint>) -> Self {
        Self {
            constraints: constraints.into_iter().collect(),
        }
    }
}

impl Objects {
    /// Builds an *Objects* list from object identifiers.
    pub fn new<I: Into<Identifier>>(ids: impl IntoIterator<Item = I>) -> Self {
        Self {
            unique_identifiers: ids.into_iter().map(Into::into).collect(),
        }
    }
}

impl Right {
    /// Empty *Right*.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets *Usage Limits*.
    pub fn usage_limits(mut self, limits: UsageLimits) -> Self {
        self.usage_limits = Some(limits);
        self
    }

    /// Sets allowed *Operations*.
    pub fn operations(mut self, operations: Operations) -> Self {
        self.operations = Some(operations);
        self
    }

    /// Sets allowed *Objects*.
    pub fn objects(mut self, objects: Objects) -> Self {
        self.objects = Some(objects);
        self
    }

    /// Sets allowed *Object Groups* (KMIP 2.1 and 3.0).
    pub fn object_groups(mut self, groups: ObjectGroups) -> Self {
        self.object_groups = Some(groups);
        self
    }
}

impl Rights {
    /// Builds *Rights* from an iterator of [`Right`].
    pub fn new(rights: impl IntoIterator<Item = Right>) -> Self {
        Self {
            rights: rights.into_iter().collect(),
        }
    }
}

// --- 3.6 Versions, capabilities, extensions & async requests ---------------

impl ProtocolVersion {
    /// Builds a *Protocol Version* from major and minor numbers.
    pub const fn new(major: i32, minor: i32) -> Self {
        Self { major, minor }
    }
}

impl ServerInformation {
    /// Empty *Server Information*.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets *Server Name*.
    pub fn server_name(mut self, value: impl Into<String>) -> Self {
        self.server_name = Some(value.into());
        self
    }

    /// Sets *Server Serial Number*.
    pub fn server_serial_number(mut self, value: impl Into<String>) -> Self {
        self.server_serial_number = Some(value.into());
        self
    }

    /// Sets *Server Version*.
    pub fn server_version(mut self, value: impl Into<String>) -> Self {
        self.server_version = Some(value.into());
        self
    }

    /// Sets *Server Load*.
    pub fn server_load(mut self, value: impl Into<String>) -> Self {
        self.server_load = Some(value.into());
        self
    }

    /// Sets *Product Name*.
    pub fn product_name(mut self, value: impl Into<String>) -> Self {
        self.product_name = Some(value.into());
        self
    }

    /// Sets *Build Level*.
    pub fn build_level(mut self, value: impl Into<String>) -> Self {
        self.build_level = Some(value.into());
        self
    }

    /// Sets *Build Date*.
    pub fn build_date(mut self, value: impl Into<String>) -> Self {
        self.build_date = Some(value.into());
        self
    }

    /// Sets *Cluster Info*.
    pub fn cluster_info(mut self, value: impl Into<String>) -> Self {
        self.cluster_info = Some(value.into());
        self
    }

    /// Appends an *Alternate Failover Endpoint*.
    pub fn alternate_failover_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.alternate_failover_endpoints.push(endpoint.into());
        self
    }
}

impl ExtensionInformation {
    /// *Extension Information* starting from *Extension Name*.
    pub fn new(extension_name: impl Into<String>) -> Self {
        Self {
            extension_name: extension_name.into(),
            extension_tag: None,
            extension_type: None,
            extension_enumeration: None,
            extension_attribute: None,
            extension_parent_structure_tag: None,
            extension_description: None,
        }
    }

    /// Sets *Extension Tag*.
    pub fn extension_tag(mut self, tag: i32) -> Self {
        self.extension_tag = Some(tag);
        self
    }

    /// Sets *Extension Type*.
    pub fn extension_type(mut self, item_type: impl Into<Enumerated<ItemType>>) -> Self {
        self.extension_type = Some(item_type.into());
        self
    }

    /// Sets *Extension Enumeration*.
    pub fn extension_enumeration(mut self, value: i32) -> Self {
        self.extension_enumeration = Some(value);
        self
    }

    /// Sets *Extension Attribute*.
    pub fn extension_attribute(mut self, is_attribute: bool) -> Self {
        self.extension_attribute = Some(is_attribute);
        self
    }

    /// Sets *Extension Parent Structure Tag*.
    pub fn extension_parent_structure_tag(mut self, parent_tag: i32) -> Self {
        self.extension_parent_structure_tag = Some(parent_tag);
        self
    }

    /// Sets *Extension Description*.
    pub fn extension_description(mut self, description: impl Into<String>) -> Self {
        self.extension_description = Some(description.into());
        self
    }
}

impl ProfileVersion {
    /// Builds a *Profile Version* from major and minor numbers.
    pub const fn new(major: i32, minor: i32) -> Self {
        Self { major, minor }
    }
}

impl ProfileInformation {
    /// *Profile Information* for `profile_name`.
    pub fn new(profile_name: impl Into<Enumerated<ProfileName>>) -> Self {
        Self {
            profile_name: profile_name.into(),
            profile_version: None,
            server_uri: None,
            server_port: None,
        }
    }

    /// Sets *Profile Version*.
    pub fn profile_version(mut self, version: ProfileVersion) -> Self {
        self.profile_version = Some(version);
        self
    }

    /// Sets *Server URI*.
    pub fn server_uri(mut self, uri: impl Into<String>) -> Self {
        self.server_uri = Some(uri.into());
        self
    }

    /// Sets *Server Port*.
    pub fn server_port(mut self, port: i32) -> Self {
        self.server_port = Some(port);
        self
    }
}

impl ValidationInformation {
    /// *Validation Information* with its four required fields.
    pub fn new(
        validation_authority_type: impl Into<Enumerated<ValidationAuthorityType>>,
        validation_version_major: i32,
        validation_type: impl Into<Enumerated<ValidationType>>,
        validation_level: i32,
    ) -> Self {
        Self {
            validation_authority_type: validation_authority_type.into(),
            validation_authority_country: None,
            validation_authority_uri: None,
            validation_version_major,
            validation_version_minor: None,
            validation_type: validation_type.into(),
            validation_level,
            validation_certificate_identifier: None,
            validation_certificate_uri: None,
            validation_vendor_uri: None,
            validation_profiles: Vec::new(),
        }
    }

    /// Sets *Validation Authority Country*.
    pub fn authority_country(mut self, country: impl Into<String>) -> Self {
        self.validation_authority_country = Some(country.into());
        self
    }

    /// Sets *Validation Authority URI*.
    pub fn authority_uri(mut self, uri: impl Into<String>) -> Self {
        self.validation_authority_uri = Some(uri.into());
        self
    }

    /// Sets *Validation Version Minor*.
    pub fn version_minor(mut self, minor: i32) -> Self {
        self.validation_version_minor = Some(minor);
        self
    }

    /// Sets *Validation Certificate Identifier*.
    pub fn certificate_identifier(mut self, id: impl Into<String>) -> Self {
        self.validation_certificate_identifier = Some(id.into());
        self
    }

    /// Sets *Validation Certificate URI*.
    pub fn certificate_uri(mut self, uri: impl Into<String>) -> Self {
        self.validation_certificate_uri = Some(uri.into());
        self
    }

    /// Sets *Validation Vendor URI*.
    pub fn vendor_uri(mut self, uri: impl Into<String>) -> Self {
        self.validation_vendor_uri = Some(uri.into());
        self
    }

    /// Appends a *Validation Profile*.
    pub fn validation_profile(mut self, profile: impl Into<String>) -> Self {
        self.validation_profiles.push(profile.into());
        self
    }
}

impl crate::protocol::operations::CapabilityInformation {
    /// Empty *Capability Information*.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets *Streaming Capability*.
    pub fn streaming(mut self, value: bool) -> Self {
        self.streaming_capability = Some(value);
        self
    }

    /// Sets *Asynchronous Capability*.
    pub fn asynchronous(mut self, value: bool) -> Self {
        self.asynchronous_capability = Some(value);
        self
    }

    /// Sets *Attestation Capability*.
    pub fn attestation(mut self, value: bool) -> Self {
        self.attestation_capability = Some(value);
        self
    }

    /// Sets *Batch Undo Capability*.
    pub fn batch_undo(mut self, value: bool) -> Self {
        self.batch_undo_capability = Some(value);
        self
    }

    /// Sets *Batch Continue Capability*.
    pub fn batch_continue(mut self, value: bool) -> Self {
        self.batch_continue_capability = Some(value);
        self
    }

    /// Sets *Unwrap Mode*.
    pub fn unwrap_mode(mut self, mode: impl Into<Enumerated<UnwrapMode>>) -> Self {
        self.unwrap_mode = Some(mode.into());
        self
    }

    /// Sets *Quantum Safe Capability*.
    pub fn quantum_safe(mut self, value: bool) -> Self {
        self.quantum_safe_capability = Some(value);
        self
    }

    /// Sets *Performs CRL Checks* (KMIP 3.0).
    pub fn performs_crl_checks(mut self, value: bool) -> Self {
        self.performs_crl_checks = Some(value);
        self
    }
}

impl CredentialInformation {
    /// Builds *Credential Information* from accepted credential types (KMIP 3.0).
    pub fn new<C: Into<Enumerated<spec::CredentialType>>>(
        credential_types: impl IntoIterator<Item = C>,
    ) -> Self {
        Self {
            credential_types: credential_types.into_iter().map(Into::into).collect(),
        }
    }
}

impl AsynchronousCorrelationValues {
    /// Builds *Asynchronous Correlation Values* from an iterator of byte vectors.
    pub fn new<B: Into<Vec<u8>>>(values: impl IntoIterator<Item = B>) -> Self {
        Self {
            values: values.into_iter().map(Into::into).collect(),
        }
    }
}

impl AsynchronousRequest {
    /// Builds an *Asynchronous Request* record.
    pub fn new(
        asynchronous_correlation_value: impl Into<Vec<u8>>,
        operation: impl Into<Enumerated<Operation>>,
        submission_date: i64,
        processing_stage: impl Into<Enumerated<ProcessingStage>>,
    ) -> Self {
        Self {
            asynchronous_correlation_value: asynchronous_correlation_value.into(),
            operation: operation.into(),
            submission_date,
            processing_stage: processing_stage.into(),
        }
    }
}

impl MessageExtension {
    /// Builds a *Message Extension* for a vendor.
    pub fn new(
        vendor_identification: impl Into<String>,
        criticality_indicator: bool,
        vendor_extension: Vec<Ttlv>,
    ) -> Self {
        Self {
            vendor_identification: vendor_identification.into(),
            criticality_indicator,
            vendor_extension,
        }
    }
}
