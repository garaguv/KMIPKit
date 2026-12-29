//! The attributes whose value is a structure.
//!
//! Each type cites its section of *Object Attributes* (KMIP 2.0, 2.1 and 3.0);
//! unless a version is named, the three versions define the same structure.

use crate::protocol::description::{Described, Form, V2, V3, wire_name};
use crate::protocol::fields::{self, Item, Reader, Result, Writer};
use crate::protocol::layout::{
    Any, Boolean, ByteString, Encoding, Enumerate, Integer, LongInteger, Optional, Repeated,
    Required, SecretByteString, TextString, Typed,
};
use crate::protocol::operations::AttributeReference;
use crate::protocol::{Enumerated, Error, Identifier};
use crate::{Secret, Version};

use super::Attribute;
use crate::spec::{
    AlternativeNameType, BlockCipherMode, CryptographicAlgorithm, DeactivationReasonCode,
    DigitalSignatureAlgorithm, DrbgAlgorithm, Enumeration as _, Fips186Variation, HashingAlgorithm,
    ItemType, KemAlgorithm, KeyFormatType, KeyRoleType, KeyValueLocationType, LinkType,
    MaskGenerator, NameType, PaddingMethod, RecommendedCurve, RevocationReasonCode, RngAlgorithm,
    RotateNameType, Tag, UniqueIdentifier, UsageLimitsUnit,
};
use crate::ttlv::{Ttlv, Value};

fn text(text: &str) -> Value {
    Value::TextString(text.to_string())
}

/// *Name*: a name people use for an object.
///
/// KMIP 2.0 and 2.1 write it as a structure of *Name Value* and *Name Type*;
/// KMIP 3.0 writes it as a Text String, without a type. In 3.0 the type is
/// therefore always *Uninterpreted Text String*, and any other is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// *Name Value*.
    pub value: String,
    /// *Name Type*.
    pub name_type: Enumerated<NameType>,
}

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

impl Described for Name {
    const FORMS: &'static [Form] = &[
        Form::structure(
            wire_name::<Tag>(Tag::Name as usize),
            &[
                table_line!(row ["*Name Value*."] Required<TextString>, NameValue),
                table_line!(row ["*Name Type*."] Required<Enumerate<NameType>>, NameType),
            ],
        )
        .only(V2),
        Form::plain(ItemType::TextString).only(V3),
    ];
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateName {
    /// *Rotate Name Value*.
    pub value: String,
    /// *Rotate Name Type*.
    pub name_type: Enumerated<RotateNameType>,
}

impl RotateName {
    /// A rotate name of type *Uninterpreted Text String*.
    pub fn new(value: impl Into<String>) -> RotateName {
        RotateName {
            value: value.into(),
            name_type: RotateNameType::UninterpretedTextString.into(),
        }
    }
}

impl Described for RotateName {
    const FORMS: &'static [Form] = &[
        Form::structure(
            wire_name::<Tag>(Tag::RotateName as usize),
            &[
                table_line!(row ["*Rotate Name Value*."] Required<TextString>, RotateNameValue),
                table_line!(row ["*Rotate Name Type*."] Required<Enumerate<RotateNameType>>, RotateNameType),
            ],
        )
        .only(V2),
        Form::plain(ItemType::TextString).only(V3),
    ];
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

structure! {
    /// *Alternative Name*: another way to identify an object (a URI, an e-mail
    /// address, a DNS name, ...).
    pub struct AlternativeName {
        /// *Alternative Name Value*.
        pub value: String = Required<TextString>[AlternativeNameValue],
        /// *Alternative Name Type*.
        pub name_type: Enumerated<AlternativeNameType> = Required<Enumerate<AlternativeNameType>>[AlternativeNameType],
    }
}

structure! {
    /// *Application Specific Information*: data an application attaches to an
    /// object, under its own namespace.
    pub struct ApplicationSpecificInformation {
        /// *Application Namespace*.
        pub namespace: String = Required<TextString>[ApplicationNamespace],
        /// *Application Data*; if absent in a request, the server generates it.
        pub data: Option<String> = Optional<TextString>[ApplicationData],
    }
}

structure! {
    /// *Cryptographic Domain Parameters*: parameters for generating an asymmetric
    /// key pair.
    #[derive(Default)]
    pub struct CryptographicDomainParameters {
        /// *Qlength*: the bit length of Q, for DSA and DH.
        pub qlength: Option<i32> = Optional<Integer>[Qlength],
        /// *Recommended Curve*, for elliptic curve keys.
        pub recommended_curve: Option<Enumerated<RecommendedCurve>> = Optional<Enumerate<RecommendedCurve>>[RecommendedCurve],
    }
}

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

structure! {
    /// *Cryptographic Parameters*: how a key is used in a cryptographic
    /// operation. Every field is optional. Also used directly by operations such
    /// as Encrypt and Sign.
    #[derive(Default)]
    pub struct CryptographicParameters {
        /// *Block Cipher Mode*.
        pub block_cipher_mode: Option<Enumerated<BlockCipherMode>> = Optional<Enumerate<BlockCipherMode>>[BlockCipherMode],
        /// *Padding Method*.
        pub padding_method: Option<Enumerated<PaddingMethod>> = Optional<Enumerate<PaddingMethod>>[PaddingMethod],
        /// *Hashing Algorithm*.
        pub hashing_algorithm: Option<Enumerated<HashingAlgorithm>> = Optional<Enumerate<HashingAlgorithm>>[HashingAlgorithm],
        /// *Key Role Type*.
        pub key_role_type: Option<Enumerated<KeyRoleType>> = Optional<Enumerate<KeyRoleType>>[KeyRoleType],
        /// *Digital Signature Algorithm*.
        pub digital_signature_algorithm: Option<Enumerated<DigitalSignatureAlgorithm>> = Optional<Enumerate<DigitalSignatureAlgorithm>>[DigitalSignatureAlgorithm],
        /// *Cryptographic Algorithm*.
        pub cryptographic_algorithm: Option<Enumerated<CryptographicAlgorithm>> = Optional<Enumerate<CryptographicAlgorithm>>[CryptographicAlgorithm],
        /// *Random IV*: whether the server generates the IV.
        pub random_iv: Option<bool> = Optional<Boolean>[RandomIv],
        /// *IV Length*, in bits (96 for GCM).
        pub iv_length: Option<i32> = Optional<Integer>[IvLength],
        /// *Tag Length*, in bytes, for authenticated encryption.
        pub tag_length: Option<i32> = Optional<Integer>[TagLength],
        /// *Fixed Field Length*, in bits.
        pub fixed_field_length: Option<i32> = Optional<Integer>[FixedFieldLength],
        /// *Invocation Field Length*, in bits.
        pub invocation_field_length: Option<i32> = Optional<Integer>[InvocationFieldLength],
        /// *Counter Length*, in bits.
        pub counter_length: Option<i32> = Optional<Integer>[CounterLength],
        /// *Initial Counter Value*.
        pub initial_counter_value: Option<i32> = Optional<Integer>[InitialCounterValue],
        /// *Salt Length*, in bytes.
        pub salt_length: Option<i32> = Optional<Integer>[SaltLength],
        /// *Mask Generator*; MGF1 if absent.
        pub mask_generator: Option<Enumerated<MaskGenerator>> = Optional<Enumerate<MaskGenerator>>[MaskGenerator],
        /// *Mask Generator Hashing Algorithm*; SHA-1 if absent.
        pub mask_generator_hashing_algorithm: Option<Enumerated<HashingAlgorithm>> = Optional<Enumerate<HashingAlgorithm>>[MaskGeneratorHashingAlgorithm],
        /// *P Source*: the encoding input P of OAEP.
        pub p_source: Option<Vec<u8>> = Optional<ByteString>[PSource],
        /// *Trailer Field* of PSS.
        pub trailer_field: Option<i32> = Optional<Integer>[TrailerField],
        /// *KEM Algorithm*. KMIP 3.0.
        pub kem_algorithm: Option<Enumerated<KemAlgorithm>> = Optional<Enumerate<KemAlgorithm>>[KemAlgorithm],
        /// *Deterministic*. KMIP 3.0.
        pub deterministic: Option<bool> = Optional<Boolean>[Deterministic],
        /// *Context String*. KMIP 3.0.
        pub context_string: Option<Vec<u8>> = Optional<ByteString>[ContextString],
        /// *Input Key Material*. KMIP 3.0.
        pub input_key_material: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[InputKeyMaterial],
        /// *Internal*. KMIP 3.0.
        pub internal: Option<bool> = Optional<Boolean>[Internal],
        /// *External Mu*, for ML-DSA. KMIP 3.0.
        pub external_mu: Option<bool> = Optional<Boolean>[ExternalMu],
        /// *Random*. KMIP 3.0.
        pub random: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[Random],
    }
}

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

structure! {
    /// *Digest*: a hash of the object's key material or content.
    pub struct Digest {
        /// *Hashing Algorithm*.
        pub hashing_algorithm: Enumerated<HashingAlgorithm> = Required<Enumerate<HashingAlgorithm>>[HashingAlgorithm],
        /// *Digest Value*: present if the server has the key material.
        pub digest_value: Option<Vec<u8>> = Optional<ByteString>[DigestValue],
        /// *Key Format Type*: the format that was hashed, for keys and secret
        /// data.
        pub key_format_type: Option<Enumerated<KeyFormatType>> = Optional<Enumerate<KeyFormatType>>[KeyFormatType],
    }
}

structure! {
    /// *Key Value Location*: where the key material is, when the server does not
    /// hold it.
    pub struct KeyValueLocation {
        /// *Key Value Location Value*.
        pub value: String = Required<TextString>[KeyValueLocationValue],
        /// *Key Value Location Type*.
        pub location_type: Enumerated<KeyValueLocationType> = Required<Enumerate<KeyValueLocationType>>[KeyValueLocationType],
    }
}

structure! {
    /// *Link* (KMIP 2.0 and 2.1): a typed link from one object to another.
    ///
    /// KMIP 3.0 replaces it with one attribute per kind of link (*Public Key
    /// Link*, *Parent Link*, ...).
    pub struct Link {
        /// *Link Type*.
        pub link_type: Enumerated<LinkType> = Required<Enumerate<LinkType>>[LinkType],
        /// *Linked Object Identifier*.
        pub linked_object: Identifier = Required<Typed<Identifier>>[LinkedObjectIdentifier],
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
    pub fn new(link_type: LinkType, linked_object: impl Into<Identifier>) -> Link {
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

structure! {
    /// *RNG Parameters*: a random number generator. It is the value of the
    /// *Random Number Generator* attribute.
    pub struct RngParameters {
        /// *RNG Algorithm*.
        pub rng_algorithm: Enumerated<RngAlgorithm> = Required<Enumerate<RngAlgorithm>>[RngAlgorithm],
        /// *Cryptographic Algorithm*.
        pub cryptographic_algorithm: Option<Enumerated<CryptographicAlgorithm>> = Optional<Enumerate<CryptographicAlgorithm>>[CryptographicAlgorithm],
        /// *Cryptographic Length*.
        pub cryptographic_length: Option<i32> = Optional<Integer>[CryptographicLength],
        /// *Hashing Algorithm*.
        pub hashing_algorithm: Option<Enumerated<HashingAlgorithm>> = Optional<Enumerate<HashingAlgorithm>>[HashingAlgorithm],
        /// *DRBG Algorithm*.
        pub drbg_algorithm: Option<Enumerated<DrbgAlgorithm>> = Optional<Enumerate<DrbgAlgorithm>>[DrbgAlgorithm],
        /// *Recommended Curve*.
        pub recommended_curve: Option<Enumerated<RecommendedCurve>> = Optional<Enumerate<RecommendedCurve>>[RecommendedCurve],
        /// *FIPS186 Variation*.
        pub fips186_variation: Option<Enumerated<Fips186Variation>> = Optional<Enumerate<Fips186Variation>>[Fips186Variation],
        /// *Prediction Resistance*.
        pub prediction_resistance: Option<bool> = Optional<Boolean>[PredictionResistance],
    }
}

structure! {
    /// *Revocation Reason*: why an object was revoked.
    pub struct RevocationReason {
        /// *Revocation Reason Code*.
        pub code: Enumerated<RevocationReasonCode> = Required<Enumerate<RevocationReasonCode>>[RevocationReasonCode],
        /// *Revocation Message*.
        pub message: Option<String> = Optional<TextString>[RevocationMessage],
    }
}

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

structure! {
    /// *Deactivation Reason*: why an object was deactivated. KMIP 3.0.
    pub struct DeactivationReason {
        /// *Deactivation Reason Code*.
        pub code: Enumerated<DeactivationReasonCode> = Required<Enumerate<DeactivationReasonCode>>[DeactivationReasonCode],
        /// *Deactivation Message*.
        pub message: Option<String> = Optional<TextString>[DeactivationMessage],
    }
}

structure! {
    /// *Usage Limits*: how much data or how many objects a key may still protect.
    ///
    /// Specification: *Usage Limits* in *Object Attributes* and in *Object Data
    /// Structures*. The structure table marks *Usage Limits Count* as required,
    /// but the attribute rules let a client set only the total and the unit, and
    /// the OASIS test cases do so; the count is therefore optional here.
    pub struct UsageLimits {
        /// *Usage Limits Total*: the limit for the whole life of the object.
        pub total: i64 = Required<LongInteger>[UsageLimitsTotal],
        /// *Usage Limits Count*: what remains of it.
        pub count: Option<i64> = Optional<LongInteger>[UsageLimitsCount],
        /// *Usage Limits Unit*.
        pub unit: Enumerated<UsageLimitsUnit> = Required<Enumerate<UsageLimitsUnit>>[UsageLimitsUnit],
    }
}

structure! {
    /// *X.509 Certificate Identifier*: the issuer and serial number of a
    /// certificate, DER-encoded.
    pub struct X509CertificateIdentifier {
        /// *Issuer Distinguished Name*.
        pub issuer_distinguished_name: Vec<u8> = Required<ByteString>[IssuerDistinguishedName],
        /// *Certificate Serial Number*.
        pub certificate_serial_number: Vec<u8> = Required<ByteString>[CertificateSerialNumber],
    }
}

structure! {
    /// *X.509 Certificate Issuer*, DER-encoded.
    pub struct X509CertificateIssuer {
        /// *Issuer Distinguished Name*.
        pub issuer_distinguished_name: Vec<u8> = Required<ByteString>[IssuerDistinguishedName],
        /// *Issuer Alternative Name*, any number of them.
        pub issuer_alternative_names: Vec<Vec<u8>> = Repeated<ByteString>[IssuerAlternativeName],
    }
}

structure! {
    /// *X.509 Certificate Subject*, DER-encoded.
    pub struct X509CertificateSubject {
        /// *Subject Distinguished Name*; may be empty.
        pub subject_distinguished_name: Vec<u8> = Required<ByteString>[SubjectDistinguishedName],
        /// *Subject Alternative Name*, any number of them.
        pub subject_alternative_names: Vec<Vec<u8>> = Repeated<ByteString>[SubjectAlternativeName],
    }
}

/// The name of a vendor attribute: the vendor's and the attribute's.
///
/// A pair of texts is one, `("example", "tier")`, and so is a constant of a
/// product, [`cosmian::Attribute`](crate::vendors::cosmian::Attribute).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VendorAttributeName {
    /// *Vendor Identification*: letters, digits, underscores and periods.
    pub vendor_identification: String,
    /// *Attribute Name*.
    pub attribute_name: String,
}

impl<V: Into<String>, N: Into<String>> From<(V, N)> for VendorAttributeName {
    fn from((vendor, name): (V, N)) -> Self {
        VendorAttributeName {
            vendor_identification: vendor.into(),
            attribute_name: name.into(),
        }
    }
}

structure! {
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
    pub struct VendorAttribute as "VendorAttribute" {
        /// *Vendor Identification*: letters, digits, underscores and periods.
        pub vendor_identification: String = Required<TextString>[VendorIdentification],
        /// *Attribute Name*.
        pub attribute_name: String = Required<TextString>[AttributeName],
        /// *Attribute Value*, of any type; absent only in the Notify operation.
        pub attribute_value: Option<Value> = Optional<Any>[AttributeValue],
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

/// An attribute of KMIP 3.0 that points to another object (*Public Key
/// Link*...): a Reference or a Name Reference, never an Identifier, which
/// names the object of a request (KMIP 3.0 §4.35). An Identifier is read as
/// what a server means by it, and is not one of its forms.
pub(crate) struct Pointer;

impl Encoding for Pointer {
    type Value = Identifier;
    const FORMS: &'static [Form] = &[
        Form::plain(ItemType::Reference),
        Form::plain(ItemType::NameReference),
        Form::enumeration::<UniqueIdentifier>(),
        Form::plain(ItemType::Integer),
    ];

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
