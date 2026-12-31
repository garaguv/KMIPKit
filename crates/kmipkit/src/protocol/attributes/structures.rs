//! The attributes whose value is a structure.
//!
//! Each type cites its section of *Object Attributes* (KMIP 2.0, 2.1 and 3.0);
//! unless a version is named, the three versions define the same structure.

use crate::codec::Hidden;
use crate::protocol::fields::{self, Item, Reader, Result, Writer};
use crate::protocol::layout::Encoding;
use crate::protocol::operations::AttributeReference;
use crate::protocol::{Enumerated, Error, Identifier};
use crate::{Secret, Version};

use super::Attribute;
use crate::spec::{
    AlternativeNameType, BlockCipherMode, CryptographicAlgorithm, DeactivationReasonCode,
    DigitalSignatureAlgorithm, DrbgAlgorithm, Enumeration as _, Fips186Variation, HashingAlgorithm,
    KemAlgorithm, KeyFormatType, KeyRoleType, KeyValueLocationType, LinkType, MaskGenerator,
    NameType, PaddingMethod, RecommendedCurve, RevocationReasonCode, RngAlgorithm, RotateNameType,
    Tag, UsageLimitsUnit,
};
use crate::ttlv::{Ttlv, Value};

/// Reads an optional field: `optional!(reader, Tag, fields::integer)`.
macro_rules! optional {
    ($reader:expr, $tag:ident, $read:path) => {
        $reader.optional(Tag::$tag).map($read).transpose()?
    };
}

fn text(text: &str) -> Value {
    Value::TextString(text.to_string())
}

fn optional_text(text: &Option<String>) -> Option<Value> {
    text.clone().map(Value::TextString)
}

fn bytes(bytes: &[u8]) -> Value {
    Value::ByteString(bytes.to_vec())
}

fn optional_bytes(bytes: Option<&Vec<u8>>) -> Option<Value> {
    bytes.cloned().map(Value::ByteString)
}

/// *Name*: a name people use for an object.
///
/// KMIP 2.0 and 2.1 write it as a structure of *Name Value* and *Name Type*;
/// KMIP 3.0 writes it as a Text String, without a type. In 3.0 the type is
/// therefore always *Uninterpreted Text String*, and any other is rejected.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// *Name Value*.
    pub value: String,
    /// *Name Type*.
    pub name_type: Enumerated<NameType>,
}

made! { Name }

impl Name {
    /// A name of type *Uninterpreted Text String*.
    pub fn new(value: impl Into<String>) -> Name {
        Name {
            value: value.into(),
            name_type: NameType::UninterpretedTextString.into(),
        }
    }
}

impl From<&str> for Name {
    fn from(value: &str) -> Name {
        Name::new(value)
    }
}

impl From<String> for Name {
    fn from(value: String) -> Name {
        Name::new(value)
    }
}

impl Item for Name {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        match version {
            Version::V2_0 | Version::V2_1 => {
                let mut name = Writer::new(tag, version)?;
                name.put(Tag::NameValue, text(&self.value))?;
                name.put_enumeration(Tag::NameType, self.name_type)?;
                Ok(name.finish())
            }
            Version::V3_0 => {
                if self.name_type != NameType::UninterpretedTextString {
                    return Err(Error::NotInVersion {
                        what: format!("Name Type {}", self.name_type),
                        version,
                    });
                }
                fields::item(tag, text(&self.value), version)
            }
        }
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Name> {
        match version {
            Version::V2_0 | Version::V2_1 => {
                let mut name = Reader::new(item, tag, version)?;
                let decoded = Name {
                    value: fields::text(name.required(Tag::NameValue)?)?,
                    name_type: fields::enumeration(name.required(Tag::NameType)?)?,
                };
                name.finish()?;
                Ok(decoded)
            }
            Version::V3_0 => fields::text::<String>(item).map(Name::new),
        }
    }
}

/// *Rotate Name*: the name shared by the successive keys of a rotation
/// (KMIP 2.1 and 3.0).
///
/// Like [`Name`], a structure in 2.1 and a Text String in 3.0.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateName {
    /// *Rotate Name Value*.
    pub value: String,
    /// *Rotate Name Type*.
    pub name_type: Enumerated<RotateNameType>,
}

made! { RotateName }

impl RotateName {
    /// A rotate name of type *Uninterpreted Text String*.
    pub fn new(value: impl Into<String>) -> RotateName {
        RotateName {
            value: value.into(),
            name_type: RotateNameType::UninterpretedTextString.into(),
        }
    }
}

impl Item for RotateName {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        match version {
            Version::V2_0 | Version::V2_1 => {
                let mut name = Writer::new(tag, version)?;
                name.put(Tag::RotateNameValue, text(&self.value))?;
                name.put_enumeration(Tag::RotateNameType, self.name_type)?;
                Ok(name.finish())
            }
            Version::V3_0 => {
                if self.name_type != RotateNameType::UninterpretedTextString {
                    return Err(Error::NotInVersion {
                        what: format!("Rotate Name Type {}", self.name_type),
                        version,
                    });
                }
                fields::item(tag, text(&self.value), version)
            }
        }
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<RotateName> {
        match version {
            Version::V2_0 | Version::V2_1 => {
                let mut name = Reader::new(item, tag, version)?;
                let decoded = RotateName {
                    value: fields::text(name.required(Tag::RotateNameValue)?)?,
                    name_type: fields::enumeration(name.required(Tag::RotateNameType)?)?,
                };
                name.finish()?;
                Ok(decoded)
            }
            Version::V3_0 => fields::text::<String>(item).map(RotateName::new),
        }
    }
}

/// *Alternative Name*: another way to identify an object (a URI, an e-mail
/// address, a DNS name, ...).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlternativeName {
    /// *Alternative Name Value*.
    pub value: String,
    /// *Alternative Name Type*.
    pub name_type: Enumerated<AlternativeNameType>,
}

made! { AlternativeName { value: String, name_type: Enumerated<AlternativeNameType>, } [] [] }

impl Item for AlternativeName {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut name = Writer::new(tag, version)?;
        name.put(Tag::AlternativeNameValue, text(&self.value))?;
        name.put_enumeration(Tag::AlternativeNameType, self.name_type)?;
        Ok(name.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<AlternativeName> {
        let mut name = Reader::new(item, tag, version)?;
        let decoded = AlternativeName {
            value: fields::text(name.required(Tag::AlternativeNameValue)?)?,
            name_type: fields::enumeration(name.required(Tag::AlternativeNameType)?)?,
        };
        name.finish()?;
        Ok(decoded)
    }
}

/// *Application Specific Information*: data an application attaches to an
/// object, under its own namespace.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationSpecificInformation {
    /// *Application Namespace*.
    pub namespace: String,
    /// *Application Data*; if absent in a request, the server generates it.
    pub data: Option<String>,
}

made! { ApplicationSpecificInformation { namespace: String, } [data] [] }

impl Item for ApplicationSpecificInformation {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut information = Writer::new(tag, version)?;
        information.put(Tag::ApplicationNamespace, text(&self.namespace))?;
        information.put_optional(Tag::ApplicationData, optional_text(&self.data))?;
        Ok(information.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<ApplicationSpecificInformation> {
        let mut information = Reader::new(item, tag, version)?;
        let decoded = ApplicationSpecificInformation {
            namespace: fields::text(information.required(Tag::ApplicationNamespace)?)?,
            data: optional!(information, ApplicationData, fields::text),
        };
        information.finish()?;
        Ok(decoded)
    }
}

/// *Cryptographic Domain Parameters*: parameters for generating an asymmetric
/// key pair.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptographicDomainParameters {
    /// *Qlength*: the bit length of Q, for DSA and DH.
    pub qlength: Option<i32>,
    /// *Recommended Curve*, for elliptic curve keys.
    pub recommended_curve: Option<Enumerated<RecommendedCurve>>,
}

made! { CryptographicDomainParameters }

impl CryptographicDomainParameters {
    /// The parameters of an elliptic curve key: its curve.
    pub fn curve(curve: impl Into<Enumerated<RecommendedCurve>>) -> CryptographicDomainParameters {
        CryptographicDomainParameters {
            qlength: None,
            recommended_curve: Some(curve.into()),
        }
    }

    /// The parameters of a DSA or DH key: the bit length of Q.
    pub fn qlength(qlength: i32) -> CryptographicDomainParameters {
        CryptographicDomainParameters {
            qlength: Some(qlength),
            recommended_curve: None,
        }
    }
}

impl Item for CryptographicDomainParameters {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut parameters = Writer::new(tag, version)?;
        parameters.put_optional(Tag::Qlength, self.qlength.map(Value::Integer))?;
        parameters.put_optional_enumeration(Tag::RecommendedCurve, self.recommended_curve)?;
        Ok(parameters.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<CryptographicDomainParameters> {
        let mut parameters = Reader::new(item, tag, version)?;
        let decoded = CryptographicDomainParameters {
            qlength: optional!(parameters, Qlength, fields::integer),
            recommended_curve: optional!(parameters, RecommendedCurve, fields::enumeration),
        };
        parameters.finish()?;
        Ok(decoded)
    }
}

/// *Cryptographic Parameters*: how a key is used in a cryptographic
/// operation. Every field is optional. Also used directly by operations such
/// as Encrypt and Sign.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptographicParameters {
    /// *Block Cipher Mode*.
    pub block_cipher_mode: Option<Enumerated<BlockCipherMode>>,
    /// *Padding Method*.
    pub padding_method: Option<Enumerated<PaddingMethod>>,
    /// *Hashing Algorithm*.
    pub hashing_algorithm: Option<Enumerated<HashingAlgorithm>>,
    /// *Key Role Type*.
    pub key_role_type: Option<Enumerated<KeyRoleType>>,
    /// *Digital Signature Algorithm*.
    pub digital_signature_algorithm: Option<Enumerated<DigitalSignatureAlgorithm>>,
    /// *Cryptographic Algorithm*.
    pub cryptographic_algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// *Random IV*: whether the server generates the IV.
    pub random_iv: Option<bool>,
    /// *IV Length*, in bits (96 for GCM).
    pub iv_length: Option<i32>,
    /// *Tag Length*, in bytes, for authenticated encryption.
    pub tag_length: Option<i32>,
    /// *Fixed Field Length*, in bits.
    pub fixed_field_length: Option<i32>,
    /// *Invocation Field Length*, in bits.
    pub invocation_field_length: Option<i32>,
    /// *Counter Length*, in bits.
    pub counter_length: Option<i32>,
    /// *Initial Counter Value*.
    pub initial_counter_value: Option<i32>,
    /// *Salt Length*, in bytes.
    pub salt_length: Option<i32>,
    /// *Mask Generator*; MGF1 if absent.
    pub mask_generator: Option<Enumerated<MaskGenerator>>,
    /// *Mask Generator Hashing Algorithm*; SHA-1 if absent.
    pub mask_generator_hashing_algorithm: Option<Enumerated<HashingAlgorithm>>,
    /// *P Source*: the encoding input P of OAEP.
    pub p_source: Option<Vec<u8>>,
    /// *Trailer Field* of PSS.
    pub trailer_field: Option<i32>,
    /// *KEM Algorithm*. KMIP 3.0.
    pub kem_algorithm: Option<Enumerated<KemAlgorithm>>,
    /// *Deterministic*. KMIP 3.0.
    pub deterministic: Option<bool>,
    /// *Context String*. KMIP 3.0.
    pub context_string: Option<Vec<u8>>,
    /// *Input Key Material*. KMIP 3.0.
    pub input_key_material: Option<Secret<Vec<u8>>>,
    /// *Internal*. KMIP 3.0.
    pub internal: Option<bool>,
    /// *External Mu*, for ML-DSA. KMIP 3.0.
    pub external_mu: Option<bool>,
    /// *Random*. KMIP 3.0.
    pub random: Option<Secret<Vec<u8>>>,
}

made! { CryptographicParameters }

impl CryptographicParameters {
    /// Parameters with no field set, to fill with the methods below, one
    /// per field: the same as `CryptographicParameters::default()`.
    ///
    /// ```
    /// use kmipkit::protocol::attributes::CryptographicParameters;
    /// use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm};
    ///
    /// let gcm = CryptographicParameters::new()
    ///     .cryptographic_algorithm(CryptographicAlgorithm::Aes)
    ///     .block_cipher_mode(BlockCipherMode::Gcm)
    ///     .iv_length(96)
    ///     .tag_length(16);
    /// assert_eq!(gcm.tag_length, Some(16));
    /// ```
    pub fn new() -> CryptographicParameters {
        CryptographicParameters::default()
    }

    /// Sets *Block Cipher Mode*.
    pub fn block_cipher_mode(
        mut self,
        value: impl Into<Enumerated<BlockCipherMode>>,
    ) -> CryptographicParameters {
        self.block_cipher_mode = Some(value.into());
        self
    }

    /// Sets *Padding Method*.
    pub fn padding_method(
        mut self,
        value: impl Into<Enumerated<PaddingMethod>>,
    ) -> CryptographicParameters {
        self.padding_method = Some(value.into());
        self
    }

    /// Sets *Hashing Algorithm*.
    pub fn hashing_algorithm(
        mut self,
        value: impl Into<Enumerated<HashingAlgorithm>>,
    ) -> CryptographicParameters {
        self.hashing_algorithm = Some(value.into());
        self
    }

    /// Sets *Key Role Type*.
    pub fn key_role_type(
        mut self,
        value: impl Into<Enumerated<KeyRoleType>>,
    ) -> CryptographicParameters {
        self.key_role_type = Some(value.into());
        self
    }

    /// Sets *Digital Signature Algorithm*.
    pub fn digital_signature_algorithm(
        mut self,
        value: impl Into<Enumerated<DigitalSignatureAlgorithm>>,
    ) -> CryptographicParameters {
        self.digital_signature_algorithm = Some(value.into());
        self
    }

    /// Sets *Cryptographic Algorithm*.
    pub fn cryptographic_algorithm(
        mut self,
        value: impl Into<Enumerated<CryptographicAlgorithm>>,
    ) -> CryptographicParameters {
        self.cryptographic_algorithm = Some(value.into());
        self
    }

    /// Sets *Random IV*: whether the server generates the IV.
    pub fn random_iv(mut self, value: bool) -> CryptographicParameters {
        self.random_iv = Some(value);
        self
    }

    /// Sets *IV Length*, in bits (96 for GCM).
    pub fn iv_length(mut self, value: i32) -> CryptographicParameters {
        self.iv_length = Some(value);
        self
    }

    /// Sets *Tag Length*, in bytes, for authenticated encryption.
    pub fn tag_length(mut self, value: i32) -> CryptographicParameters {
        self.tag_length = Some(value);
        self
    }

    /// Sets *Fixed Field Length*, in bits.
    pub fn fixed_field_length(mut self, value: i32) -> CryptographicParameters {
        self.fixed_field_length = Some(value);
        self
    }

    /// Sets *Invocation Field Length*, in bits.
    pub fn invocation_field_length(mut self, value: i32) -> CryptographicParameters {
        self.invocation_field_length = Some(value);
        self
    }

    /// Sets *Counter Length*, in bits.
    pub fn counter_length(mut self, value: i32) -> CryptographicParameters {
        self.counter_length = Some(value);
        self
    }

    /// Sets *Initial Counter Value*.
    pub fn initial_counter_value(mut self, value: i32) -> CryptographicParameters {
        self.initial_counter_value = Some(value);
        self
    }

    /// Sets *Salt Length*, in bytes.
    pub fn salt_length(mut self, value: i32) -> CryptographicParameters {
        self.salt_length = Some(value);
        self
    }

    /// Sets *Mask Generator*.
    pub fn mask_generator(
        mut self,
        value: impl Into<Enumerated<MaskGenerator>>,
    ) -> CryptographicParameters {
        self.mask_generator = Some(value.into());
        self
    }

    /// Sets *Mask Generator Hashing Algorithm*.
    pub fn mask_generator_hashing_algorithm(
        mut self,
        value: impl Into<Enumerated<HashingAlgorithm>>,
    ) -> CryptographicParameters {
        self.mask_generator_hashing_algorithm = Some(value.into());
        self
    }

    /// Sets *P Source*: the encoding input P of OAEP.
    pub fn p_source(mut self, value: impl Into<Vec<u8>>) -> CryptographicParameters {
        self.p_source = Some(value.into());
        self
    }

    /// Sets *Trailer Field* of PSS.
    pub fn trailer_field(mut self, value: i32) -> CryptographicParameters {
        self.trailer_field = Some(value);
        self
    }

    /// Sets *KEM Algorithm*. KMIP 3.0.
    pub fn kem_algorithm(
        mut self,
        value: impl Into<Enumerated<KemAlgorithm>>,
    ) -> CryptographicParameters {
        self.kem_algorithm = Some(value.into());
        self
    }

    /// Sets *Deterministic*. KMIP 3.0.
    pub fn deterministic(mut self, value: bool) -> CryptographicParameters {
        self.deterministic = Some(value);
        self
    }

    /// Sets *Context String*. KMIP 3.0.
    pub fn context_string(mut self, value: impl Into<Vec<u8>>) -> CryptographicParameters {
        self.context_string = Some(value.into());
        self
    }

    /// Sets *Input Key Material*. KMIP 3.0.
    pub fn input_key_material(
        mut self,
        value: impl Into<Secret<Vec<u8>>>,
    ) -> CryptographicParameters {
        self.input_key_material = Some(value.into());
        self
    }

    /// Sets *Internal*. KMIP 3.0.
    pub fn internal(mut self, value: bool) -> CryptographicParameters {
        self.internal = Some(value);
        self
    }

    /// Sets *External Mu*, for ML-DSA. KMIP 3.0.
    pub fn external_mu(mut self, value: bool) -> CryptographicParameters {
        self.external_mu = Some(value);
        self
    }

    /// Sets *Random*. KMIP 3.0.
    pub fn random(mut self, value: impl Into<Secret<Vec<u8>>>) -> CryptographicParameters {
        self.random = Some(value.into());
        self
    }
}

impl Item for CryptographicParameters {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut parameters = Writer::new(tag, version)?;
        parameters.put_optional_enumeration(Tag::BlockCipherMode, self.block_cipher_mode)?;
        parameters.put_optional_enumeration(Tag::PaddingMethod, self.padding_method)?;
        parameters.put_optional_enumeration(Tag::HashingAlgorithm, self.hashing_algorithm)?;
        parameters.put_optional_enumeration(Tag::KeyRoleType, self.key_role_type)?;
        parameters.put_optional_enumeration(
            Tag::DigitalSignatureAlgorithm,
            self.digital_signature_algorithm,
        )?;
        parameters
            .put_optional_enumeration(Tag::CryptographicAlgorithm, self.cryptographic_algorithm)?;
        parameters.put_optional(Tag::RandomIv, self.random_iv.map(Value::Boolean))?;
        parameters.put_optional(Tag::IvLength, self.iv_length.map(Value::Integer))?;
        parameters.put_optional(Tag::TagLength, self.tag_length.map(Value::Integer))?;
        parameters.put_optional(
            Tag::FixedFieldLength,
            self.fixed_field_length.map(Value::Integer),
        )?;
        parameters.put_optional(
            Tag::InvocationFieldLength,
            self.invocation_field_length.map(Value::Integer),
        )?;
        parameters.put_optional(Tag::CounterLength, self.counter_length.map(Value::Integer))?;
        parameters.put_optional(
            Tag::InitialCounterValue,
            self.initial_counter_value.map(Value::Integer),
        )?;
        parameters.put_optional(Tag::SaltLength, self.salt_length.map(Value::Integer))?;
        parameters.put_optional_enumeration(Tag::MaskGenerator, self.mask_generator)?;
        parameters.put_optional_enumeration(
            Tag::MaskGeneratorHashingAlgorithm,
            self.mask_generator_hashing_algorithm,
        )?;
        parameters.put_optional(Tag::PSource, optional_bytes(self.p_source.as_ref()))?;
        parameters.put_optional(Tag::TrailerField, self.trailer_field.map(Value::Integer))?;
        parameters.put_optional_enumeration(Tag::KemAlgorithm, self.kem_algorithm)?;
        parameters.put_optional(Tag::Deterministic, self.deterministic.map(Value::Boolean))?;
        parameters.put_optional(
            Tag::ContextString,
            optional_bytes(self.context_string.as_ref()),
        )?;
        parameters.put_optional(
            Tag::InputKeyMaterial,
            optional_bytes(self.input_key_material.as_deref()),
        )?;
        parameters.put_optional(Tag::Internal, self.internal.map(Value::Boolean))?;
        parameters.put_optional(Tag::ExternalMu, self.external_mu.map(Value::Boolean))?;
        parameters.put_optional(Tag::Random, optional_bytes(self.random.as_deref()))?;
        Ok(parameters.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<CryptographicParameters> {
        let mut parameters = Reader::new(item, tag, version)?;
        let decoded = CryptographicParameters {
            block_cipher_mode: optional!(parameters, BlockCipherMode, fields::enumeration),
            padding_method: optional!(parameters, PaddingMethod, fields::enumeration),
            hashing_algorithm: optional!(parameters, HashingAlgorithm, fields::enumeration),
            key_role_type: optional!(parameters, KeyRoleType, fields::enumeration),
            digital_signature_algorithm: optional!(
                parameters,
                DigitalSignatureAlgorithm,
                fields::enumeration
            ),
            cryptographic_algorithm: optional!(
                parameters,
                CryptographicAlgorithm,
                fields::enumeration
            ),
            random_iv: optional!(parameters, RandomIv, fields::boolean),
            iv_length: optional!(parameters, IvLength, fields::integer),
            tag_length: optional!(parameters, TagLength, fields::integer),
            fixed_field_length: optional!(parameters, FixedFieldLength, fields::integer),
            invocation_field_length: optional!(parameters, InvocationFieldLength, fields::integer),
            counter_length: optional!(parameters, CounterLength, fields::integer),
            initial_counter_value: optional!(parameters, InitialCounterValue, fields::integer),
            salt_length: optional!(parameters, SaltLength, fields::integer),
            mask_generator: optional!(parameters, MaskGenerator, fields::enumeration),
            mask_generator_hashing_algorithm: optional!(
                parameters,
                MaskGeneratorHashingAlgorithm,
                fields::enumeration
            ),
            p_source: optional!(parameters, PSource, fields::bytes),
            trailer_field: optional!(parameters, TrailerField, fields::integer),
            kem_algorithm: optional!(parameters, KemAlgorithm, fields::enumeration),
            deterministic: optional!(parameters, Deterministic, fields::boolean),
            context_string: optional!(parameters, ContextString, fields::bytes),
            input_key_material: optional!(parameters, InputKeyMaterial, fields::bytes),
            internal: optional!(parameters, Internal, fields::boolean),
            external_mu: optional!(parameters, ExternalMu, fields::boolean),
            random: optional!(parameters, Random, fields::bytes),
        };
        parameters.finish()?;
        Ok(decoded)
    }
}

/// *Digest*: a hash of the object's key material or content.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    /// *Hashing Algorithm*.
    pub hashing_algorithm: Enumerated<HashingAlgorithm>,
    /// *Digest Value*: present if the server has the key material.
    pub digest_value: Option<Vec<u8>>,
    /// *Key Format Type*: the format that was hashed, for keys and secret
    /// data.
    pub key_format_type: Option<Enumerated<KeyFormatType>>,
}

made! { Digest { hashing_algorithm: Enumerated<HashingAlgorithm>, } [digest_value key_format_type] [] }

impl Item for Digest {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut digest = Writer::new(tag, version)?;
        digest.put_enumeration(Tag::HashingAlgorithm, self.hashing_algorithm)?;
        digest.put_optional(Tag::DigestValue, optional_bytes(self.digest_value.as_ref()))?;
        digest.put_optional_enumeration(Tag::KeyFormatType, self.key_format_type)?;
        Ok(digest.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Digest> {
        let mut digest = Reader::new(item, tag, version)?;
        let decoded = Digest {
            hashing_algorithm: fields::enumeration(digest.required(Tag::HashingAlgorithm)?)?,
            digest_value: optional!(digest, DigestValue, fields::bytes),
            key_format_type: optional!(digest, KeyFormatType, fields::enumeration),
        };
        digest.finish()?;
        Ok(decoded)
    }
}

/// *Key Value Location*: where the key material is, when the server does not
/// hold it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyValueLocation {
    /// *Key Value Location Value*.
    pub value: String,
    /// *Key Value Location Type*.
    pub location_type: Enumerated<KeyValueLocationType>,
}

made! { KeyValueLocation { value: String, location_type: Enumerated<KeyValueLocationType>, } [] [] }

impl Item for KeyValueLocation {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut location = Writer::new(tag, version)?;
        location.put(Tag::KeyValueLocationValue, text(&self.value))?;
        location.put_enumeration(Tag::KeyValueLocationType, self.location_type)?;
        Ok(location.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<KeyValueLocation> {
        let mut location = Reader::new(item, tag, version)?;
        let decoded = KeyValueLocation {
            value: fields::text(location.required(Tag::KeyValueLocationValue)?)?,
            location_type: fields::enumeration(location.required(Tag::KeyValueLocationType)?)?,
        };
        location.finish()?;
        Ok(decoded)
    }
}

/// *Link* (KMIP 2.0 and 2.1): a typed link from one object to another.
///
/// KMIP 3.0 replaces it with one attribute per kind of link (*Public Key
/// Link*, *Parent Link*, ...).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// *Link Type*.
    pub link_type: Enumerated<LinkType>,
    /// *Linked Object Identifier*.
    pub linked_object: Identifier,
}

made! { Link }

impl Item for Link {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut link = Writer::new(tag, version)?;
        link.put_enumeration(Tag::LinkType, self.link_type)?;
        link.put_item(
            self.linked_object
                .encode(Tag::LinkedObjectIdentifier, version)?,
        );
        Ok(link.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Link> {
        let mut link = Reader::new(item, tag, version)?;
        let decoded = Link {
            link_type: fields::enumeration(link.required(Tag::LinkType)?)?,
            linked_object: Identifier::decode(
                link.required(Tag::LinkedObjectIdentifier)?,
                version,
            )?,
        };
        link.finish()?;
        Ok(decoded)
    }
}

/// What each *Link Type* of KMIP 2.0 and 2.1 is in KMIP 3.0, which has an
/// attribute for each kind of link instead (KMIP 3.0 §4.3, the attributes
/// whose names end in *Link*). KMIP 3.0 names the attribute of *Derived Key
/// Link* *Derived Object Link*, and its tag table names the one of
/// *Derivation Base Object Link* *Derivation Object Link*.
const LINKS_OF_3_0: [(LinkType, Tag); 14] = [
    (LinkType::CertificateLink, Tag::CertificateLink),
    (LinkType::PublicKeyLink, Tag::PublicKeyLink),
    (LinkType::PrivateKeyLink, Tag::PrivateKeyLink),
    (
        LinkType::DerivationBaseObjectLink,
        Tag::DerivationObjectLink,
    ),
    (LinkType::DerivedKeyLink, Tag::DerivedObjectLink),
    (LinkType::ReplacementObjectLink, Tag::ReplacementObjectLink),
    (LinkType::ReplacedObjectLink, Tag::ReplacedObjectLink),
    (LinkType::ParentLink, Tag::ParentLink),
    (LinkType::ChildLink, Tag::ChildLink),
    (LinkType::PreviousLink, Tag::PreviousLink),
    (LinkType::NextLink, Tag::NextLink),
    (LinkType::Pkcs12CertificateLink, Tag::Pkcs12CertificateLink),
    (LinkType::Pkcs12PasswordLink, Tag::Pkcs12PasswordLink),
    (LinkType::WrappingKeyLink, Tag::WrappingKeyLink),
];

impl Link {
    /// A link of this type to `linked_object`.
    pub fn new(
        link_type: impl Into<Enumerated<LinkType>>,
        linked_object: impl Into<Identifier>,
    ) -> Link {
        Link {
            link_type: link_type.into(),
            linked_object: linked_object.into(),
        }
    }

    /// The tag of the attribute a link of `link_type` is in `version`:
    /// *Link* in 2.0 and 2.1, and in 3.0 the attribute of that kind of link
    /// (*Replacement Object Link*...). `None` for a type of link 3.0 does
    /// not have.
    pub fn tag(link_type: impl Into<Enumerated<LinkType>>, version: Version) -> Option<Tag> {
        if Tag::Link.is_defined_in(version) {
            return Some(Tag::Link);
        }
        let link_type = link_type.into().known()?;
        LINKS_OF_3_0
            .iter()
            .find(|(of, _)| *of == link_type)
            .map(|(_, tag)| *tag)
            .filter(|tag| tag.is_defined_in(version))
    }

    /// How *Get Attributes* asks for the links of `link_type` in
    /// `version`: `None` as [`Link::tag`] says. In 2.0 and 2.1 it is every
    /// *Link*: the program keeps those of that type
    /// ([`Attribute::as_link`]).
    pub fn reference(
        link_type: impl Into<Enumerated<LinkType>>,
        version: Version,
    ) -> Option<AttributeReference> {
        Link::tag(link_type, version).map(AttributeReference::from)
    }

    /// The attribute that says this link in `version`: a *Link* in 2.0 and
    /// 2.1, and in 3.0 the attribute of its kind of link. Fails for a type
    /// of link 3.0 does not have.
    pub fn to_attribute(&self, version: Version) -> Result<Attribute> {
        let id = self.linked_object.clone();
        let Some(tag) = Link::tag(self.link_type, version) else {
            return Err(Error::NotInVersion {
                what: format!("the link type {:?}", self.link_type),
                version,
            });
        };
        Ok(match tag {
            Tag::Link => Attribute::Link(self.clone()),
            Tag::CertificateLink => Attribute::CertificateLink(id),
            Tag::PublicKeyLink => Attribute::PublicKeyLink(id),
            Tag::PrivateKeyLink => Attribute::PrivateKeyLink(id),
            Tag::DerivationObjectLink => Attribute::DerivationObjectLink(id),
            Tag::DerivedObjectLink => Attribute::DerivedObjectLink(id),
            Tag::ReplacementObjectLink => Attribute::ReplacementObjectLink(id),
            Tag::ReplacedObjectLink => Attribute::ReplacedObjectLink(id),
            Tag::ParentLink => Attribute::ParentLink(id),
            Tag::ChildLink => Attribute::ChildLink(id),
            Tag::PreviousLink => Attribute::PreviousLink(id),
            Tag::NextLink => Attribute::NextLink(id),
            Tag::Pkcs12CertificateLink => Attribute::Pkcs12CertificateLink(id),
            Tag::Pkcs12PasswordLink => Attribute::Pkcs12PasswordLink(id),
            Tag::WrappingKeyLink => Attribute::WrappingKeyLink(id),
            _ => unreachable!("LINKS_OF_3_0 has only these"),
        })
    }
}

impl Attribute {
    /// This attribute as a [`Link`], whichever version it was read in: a
    /// *Link* of 2.0 and 2.1, or one of the link attributes of 3.0 that has
    /// a *Link Type* in 2.x. `None` for any other attribute, and for the
    /// links only 3.0 has (*Group Link*, *Credential Link*...).
    pub fn as_link(&self) -> Option<Link> {
        let (tag, id) = match self {
            Attribute::Link(link) => return Some(link.clone()),
            Attribute::CertificateLink(id) => (Tag::CertificateLink, id),
            Attribute::PublicKeyLink(id) => (Tag::PublicKeyLink, id),
            Attribute::PrivateKeyLink(id) => (Tag::PrivateKeyLink, id),
            Attribute::DerivationObjectLink(id) => (Tag::DerivationObjectLink, id),
            Attribute::DerivedObjectLink(id) => (Tag::DerivedObjectLink, id),
            Attribute::ReplacementObjectLink(id) => (Tag::ReplacementObjectLink, id),
            Attribute::ReplacedObjectLink(id) => (Tag::ReplacedObjectLink, id),
            Attribute::ParentLink(id) => (Tag::ParentLink, id),
            Attribute::ChildLink(id) => (Tag::ChildLink, id),
            Attribute::PreviousLink(id) => (Tag::PreviousLink, id),
            Attribute::NextLink(id) => (Tag::NextLink, id),
            Attribute::Pkcs12CertificateLink(id) => (Tag::Pkcs12CertificateLink, id),
            Attribute::Pkcs12PasswordLink(id) => (Tag::Pkcs12PasswordLink, id),
            Attribute::WrappingKeyLink(id) => (Tag::WrappingKeyLink, id),
            _ => return None,
        };
        LINKS_OF_3_0
            .iter()
            .find(|(_, of)| *of == tag)
            .map(|(link_type, _)| {
                // As in a Link of 2.x, so that it names the object in a request.
                let id = match id {
                    Identifier::Reference(id) => Identifier::Id(id.clone()),
                    other => other.clone(),
                };
                Link::new(*link_type, id)
            })
    }
}

/// *RNG Parameters*: a random number generator. It is the value of the
/// *Random Number Generator* attribute.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RngParameters {
    /// *RNG Algorithm*.
    pub rng_algorithm: Enumerated<RngAlgorithm>,
    /// *Cryptographic Algorithm*.
    pub cryptographic_algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// *Cryptographic Length*.
    pub cryptographic_length: Option<i32>,
    /// *Hashing Algorithm*.
    pub hashing_algorithm: Option<Enumerated<HashingAlgorithm>>,
    /// *DRBG Algorithm*.
    pub drbg_algorithm: Option<Enumerated<DrbgAlgorithm>>,
    /// *Recommended Curve*.
    pub recommended_curve: Option<Enumerated<RecommendedCurve>>,
    /// *FIPS186 Variation*.
    pub fips186_variation: Option<Enumerated<Fips186Variation>>,
    /// *Prediction Resistance*.
    pub prediction_resistance: Option<bool>,
}

made! { RngParameters { rng_algorithm: Enumerated<RngAlgorithm>, } [cryptographic_algorithm cryptographic_length hashing_algorithm drbg_algorithm recommended_curve fips186_variation prediction_resistance] [] }

impl Item for RngParameters {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut rng = Writer::new(tag, version)?;
        rng.put_enumeration(Tag::RngAlgorithm, self.rng_algorithm)?;
        rng.put_optional_enumeration(Tag::CryptographicAlgorithm, self.cryptographic_algorithm)?;
        rng.put_optional(
            Tag::CryptographicLength,
            self.cryptographic_length.map(Value::Integer),
        )?;
        rng.put_optional_enumeration(Tag::HashingAlgorithm, self.hashing_algorithm)?;
        rng.put_optional_enumeration(Tag::DrbgAlgorithm, self.drbg_algorithm)?;
        rng.put_optional_enumeration(Tag::RecommendedCurve, self.recommended_curve)?;
        rng.put_optional_enumeration(Tag::Fips186Variation, self.fips186_variation)?;
        rng.put_optional(
            Tag::PredictionResistance,
            self.prediction_resistance.map(Value::Boolean),
        )?;
        Ok(rng.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<RngParameters> {
        let mut rng = Reader::new(item, tag, version)?;
        let decoded = RngParameters {
            rng_algorithm: fields::enumeration(rng.required(Tag::RngAlgorithm)?)?,
            cryptographic_algorithm: optional!(rng, CryptographicAlgorithm, fields::enumeration),
            cryptographic_length: optional!(rng, CryptographicLength, fields::integer),
            hashing_algorithm: optional!(rng, HashingAlgorithm, fields::enumeration),
            drbg_algorithm: optional!(rng, DrbgAlgorithm, fields::enumeration),
            recommended_curve: optional!(rng, RecommendedCurve, fields::enumeration),
            fips186_variation: optional!(rng, Fips186Variation, fields::enumeration),
            prediction_resistance: optional!(rng, PredictionResistance, fields::boolean),
        };
        rng.finish()?;
        Ok(decoded)
    }
}

/// *Revocation Reason*: why an object was revoked.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationReason {
    /// *Revocation Reason Code*.
    pub code: Enumerated<RevocationReasonCode>,
    /// *Revocation Message*.
    pub message: Option<String>,
}

made! { RevocationReason }

impl RevocationReason {
    /// A reason with its code and no message.
    pub fn new(code: impl Into<Enumerated<RevocationReasonCode>>) -> RevocationReason {
        RevocationReason {
            code: code.into(),
            message: None,
        }
    }

    /// The same reason with a *Revocation Message*.
    pub fn message(mut self, message: impl Into<String>) -> RevocationReason {
        self.message = Some(message.into());
        self
    }
}

impl Item for RevocationReason {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut reason = Writer::new(tag, version)?;
        reason.put_enumeration(Tag::RevocationReasonCode, self.code)?;
        reason.put_optional(Tag::RevocationMessage, optional_text(&self.message))?;
        Ok(reason.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<RevocationReason> {
        let mut reason = Reader::new(item, tag, version)?;
        let decoded = RevocationReason {
            code: fields::enumeration(reason.required(Tag::RevocationReasonCode)?)?,
            message: optional!(reason, RevocationMessage, fields::text),
        };
        reason.finish()?;
        Ok(decoded)
    }
}

/// *Deactivation Reason*: why an object was deactivated. KMIP 3.0.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeactivationReason {
    /// *Deactivation Reason Code*.
    pub code: Enumerated<DeactivationReasonCode>,
    /// *Deactivation Message*.
    pub message: Option<String>,
}

made! { DeactivationReason { code: Enumerated<DeactivationReasonCode>, } [message] [] }

impl Item for DeactivationReason {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut reason = Writer::new(tag, version)?;
        reason.put_enumeration(Tag::DeactivationReasonCode, self.code)?;
        reason.put_optional(Tag::DeactivationMessage, optional_text(&self.message))?;
        Ok(reason.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<DeactivationReason> {
        let mut reason = Reader::new(item, tag, version)?;
        let decoded = DeactivationReason {
            code: fields::enumeration(reason.required(Tag::DeactivationReasonCode)?)?,
            message: optional!(reason, DeactivationMessage, fields::text),
        };
        reason.finish()?;
        Ok(decoded)
    }
}

/// *Usage Limits*: how much data or how many objects a key may still protect.
///
/// Specification: *Usage Limits* in *Object Attributes* and in *Object Data
/// Structures*. The structure table marks *Usage Limits Count* as required,
/// but the attribute rules let a client set only the total and the unit, and
/// the OASIS test cases do so; the count is therefore optional here.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageLimits {
    /// *Usage Limits Total*: the limit for the whole life of the object.
    pub total: i64,
    /// *Usage Limits Count*: what remains of it.
    pub count: Option<i64>,
    /// *Usage Limits Unit*.
    pub unit: Enumerated<UsageLimitsUnit>,
}

made! { UsageLimits { total: i64, unit: Enumerated<UsageLimitsUnit>, } [count] [] }

impl Item for UsageLimits {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut limits = Writer::new(tag, version)?;
        limits.put(Tag::UsageLimitsTotal, Value::LongInteger(self.total))?;
        limits.put_optional(Tag::UsageLimitsCount, self.count.map(Value::LongInteger))?;
        limits.put_enumeration(Tag::UsageLimitsUnit, self.unit)?;
        Ok(limits.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<UsageLimits> {
        let mut limits = Reader::new(item, tag, version)?;
        let decoded = UsageLimits {
            total: fields::long_integer(limits.required(Tag::UsageLimitsTotal)?)?,
            count: optional!(limits, UsageLimitsCount, fields::long_integer),
            unit: fields::enumeration(limits.required(Tag::UsageLimitsUnit)?)?,
        };
        limits.finish()?;
        Ok(decoded)
    }
}

/// *X.509 Certificate Identifier*: the issuer and serial number of a
/// certificate, DER-encoded.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509CertificateIdentifier {
    /// *Issuer Distinguished Name*.
    pub issuer_distinguished_name: Vec<u8>,
    /// *Certificate Serial Number*.
    pub certificate_serial_number: Vec<u8>,
}

made! { X509CertificateIdentifier { issuer_distinguished_name: Vec<u8>, certificate_serial_number: Vec<u8>, } [] [] }

impl Item for X509CertificateIdentifier {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut identifier = Writer::new(tag, version)?;
        identifier.put(
            Tag::IssuerDistinguishedName,
            bytes(&self.issuer_distinguished_name),
        )?;
        identifier.put(
            Tag::CertificateSerialNumber,
            bytes(&self.certificate_serial_number),
        )?;
        Ok(identifier.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<X509CertificateIdentifier> {
        let mut identifier = Reader::new(item, tag, version)?;
        let decoded = X509CertificateIdentifier {
            issuer_distinguished_name: fields::bytes(
                identifier.required(Tag::IssuerDistinguishedName)?,
            )?,
            certificate_serial_number: fields::bytes(
                identifier.required(Tag::CertificateSerialNumber)?,
            )?,
        };
        identifier.finish()?;
        Ok(decoded)
    }
}

/// *X.509 Certificate Issuer*, DER-encoded.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509CertificateIssuer {
    /// *Issuer Distinguished Name*.
    pub issuer_distinguished_name: Vec<u8>,
    /// *Issuer Alternative Name*, any number of them.
    pub issuer_alternative_names: Vec<Vec<u8>>,
}

made! { X509CertificateIssuer { issuer_distinguished_name: Vec<u8>, } [issuer_alternative_names] [] }

impl Item for X509CertificateIssuer {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut issuer = Writer::new(tag, version)?;
        issuer.put(
            Tag::IssuerDistinguishedName,
            bytes(&self.issuer_distinguished_name),
        )?;
        for name in &self.issuer_alternative_names {
            issuer.put(Tag::IssuerAlternativeName, bytes(name))?;
        }
        Ok(issuer.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<X509CertificateIssuer> {
        let mut issuer = Reader::new(item, tag, version)?;
        let decoded = X509CertificateIssuer {
            issuer_distinguished_name: fields::bytes(
                issuer.required(Tag::IssuerDistinguishedName)?,
            )?,
            issuer_alternative_names: issuer
                .repeated(Tag::IssuerAlternativeName)
                .into_iter()
                .map(fields::bytes)
                .collect::<Result<_>>()?,
        };
        issuer.finish()?;
        Ok(decoded)
    }
}

/// *X.509 Certificate Subject*, DER-encoded.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509CertificateSubject {
    /// *Subject Distinguished Name*; may be empty.
    pub subject_distinguished_name: Vec<u8>,
    /// *Subject Alternative Name*, any number of them.
    pub subject_alternative_names: Vec<Vec<u8>>,
}

made! { X509CertificateSubject { subject_distinguished_name: Vec<u8>, } [subject_alternative_names] [] }

impl Item for X509CertificateSubject {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut subject = Writer::new(tag, version)?;
        subject.put(
            Tag::SubjectDistinguishedName,
            bytes(&self.subject_distinguished_name),
        )?;
        for name in &self.subject_alternative_names {
            subject.put(Tag::SubjectAlternativeName, bytes(name))?;
        }
        Ok(subject.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<X509CertificateSubject> {
        let mut subject = Reader::new(item, tag, version)?;
        let decoded = X509CertificateSubject {
            subject_distinguished_name: fields::bytes(
                subject.required(Tag::SubjectDistinguishedName)?,
            )?,
            subject_alternative_names: subject
                .repeated(Tag::SubjectAlternativeName)
                .into_iter()
                .map(fields::bytes)
                .collect::<Result<_>>()?,
        };
        subject.finish()?;
        Ok(decoded)
    }
}

/// The name of a vendor attribute: the vendor's and the attribute's.
///
/// A pair of texts is one, `("example", "tier")`, and so is a constant of a
/// product, [`cosmian::Attribute`](crate::vendors::cosmian::Attribute).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VendorAttributeName {
    /// *Vendor Identification*: letters, digits, underscores and periods.
    pub vendor_identification: String,
    /// *Attribute Name*.
    pub attribute_name: String,
}

made! { VendorAttributeName { vendor_identification: String, attribute_name: String, } [] [] }

impl<V: Into<String>, N: Into<String>> From<(V, N)> for VendorAttributeName {
    fn from((vendor, name): (V, N)) -> Self {
        VendorAttributeName {
            vendor_identification: vendor.into(),
            attribute_name: name.into(),
        }
    }
}

/// A vendor attribute: one the specification does not define, named by a
/// vendor identification and an attribute name.
///
/// ```
/// use kmipkit::protocol::attributes::{VendorAttribute, WithAttributes};
/// use kmipkit::ttlv::Value;
///
/// let attributes = Vec::new().vendor_attribute(("example", "tier"), "gold");
/// assert_eq!(
///     VendorAttribute::find(&attributes, ("example", "tier")),
///     Some(&Value::TextString("gold".into()))
/// );
/// assert_eq!(VendorAttribute::find(&attributes, ("example", "colour")), None);
/// ```
///
/// Specification: *Vendor Attribute* in *Object Attributes*.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct VendorAttribute {
    /// *Vendor Identification*: letters, digits, underscores and periods.
    pub vendor_identification: String,
    /// *Attribute Name*.
    pub attribute_name: String,
    /// *Attribute Value*, of any type; absent only in the Notify operation.
    pub attribute_value: Option<Value>,
}

made! { VendorAttribute }

// The value may be a key: it is shown as in every raw item.
impl std::fmt::Debug for VendorAttribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = self.attribute_value.clone();
        let value = value.map(|value| Ttlv::new(Tag::AttributeValue, value));
        f.debug_struct("VendorAttribute")
            .field("vendor_identification", &self.vendor_identification)
            .field("attribute_name", &self.attribute_name)
            .field("attribute_value", &Hidden(value.as_slice()))
            .finish()
    }
}

impl VendorAttribute {
    /// The attribute with this name and this value: a text, a number, a
    /// Boolean, a time, bytes, or any [`Value`].
    pub fn new(name: impl Into<VendorAttributeName>, value: impl Into<Value>) -> VendorAttribute {
        let name = name.into();
        VendorAttribute {
            vendor_identification: name.vendor_identification,
            attribute_name: name.attribute_name,
            attribute_value: Some(value.into()),
        }
    }

    /// The value of the first attribute with this name that has one, in
    /// `attributes`, those of a response for instance; `None` if none has.
    /// Both parts of the name are compared exactly.
    pub fn find(attributes: &[Attribute], name: impl Into<VendorAttributeName>) -> Option<&Value> {
        let name = name.into();
        attributes.iter().find_map(|attribute| match attribute {
            Attribute::Vendor(one)
                if one.vendor_identification == name.vendor_identification
                    && one.attribute_name == name.attribute_name =>
            {
                one.attribute_value.as_ref()
            }
            _ => None,
        })
    }
}

impl From<VendorAttribute> for Attribute {
    fn from(attribute: VendorAttribute) -> Attribute {
        Attribute::Vendor(attribute)
    }
}

impl Item for VendorAttribute {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut attribute = Writer::new(tag, version)?;
        attribute.put(Tag::VendorIdentification, text(&self.vendor_identification))?;
        attribute.put(Tag::AttributeName, text(&self.attribute_name))?;
        attribute.put_optional(Tag::AttributeValue, self.attribute_value.clone())?;
        Ok(attribute.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<VendorAttribute> {
        let mut attribute = Reader::new(item, tag, version)?;
        let decoded = VendorAttribute {
            vendor_identification: fields::text(attribute.required(Tag::VendorIdentification)?)?,
            attribute_name: fields::text(attribute.required(Tag::AttributeName)?)?,
            attribute_value: attribute
                .optional(Tag::AttributeValue)
                .map(|item| item.value.clone()),
        };
        attribute.finish()?;
        Ok(decoded)
    }
}

/// An attribute of KMIP 3.0 that points to another object (*Public Key
/// Link*...): a Reference or a Name Reference, never an Identifier, which
/// names the object of a request (KMIP 3.0 §4.35).
pub(crate) struct Pointer;

impl Encoding for Pointer {
    type Value = Identifier;

    fn encode(value: &Identifier, tag: Tag, version: Version) -> Result<Ttlv> {
        match value {
            Identifier::Id(id) => Identifier::Reference(id.clone()).encode(tag, version),
            other => other.encode(tag, version),
        }
    }

    fn decode(item: &Ttlv, _tag: Tag, version: Version) -> Result<Identifier> {
        Identifier::decode(item, version)
    }
}

impl Item for Identifier {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        Identifier::encode(self, tag, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, version: Version) -> Result<Identifier> {
        Identifier::decode(item, version)
    }
}
