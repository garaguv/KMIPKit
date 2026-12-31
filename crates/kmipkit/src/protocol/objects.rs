//! Managed objects: the keys, certificates and other items a server stores.
//!
//! [`ManagedObject`] is any of them. The cryptographic ones carry a
//! [`KeyBlock`], which holds the key in the format named by its *Key Format
//! Type*: either bytes in a standard encoding (Raw, PKCS#1, PKCS#8, X.509...)
//! or one of the *Transparent* layouts, where each number of the key is a
//! separate field ([`KeyMaterial`]).
//!
//! Specification: KMIP 2.0, 2.1 and 3.0, *Objects* and *Object Data
//! Structures*. The three versions define the same structures, except that:
//!
//! - KMIP 3.0 adds the credential objects ([`PasswordCredential`],
//!   [`DeviceCredential`], [`OtpCredential`], [`HashedPasswordCredential`])
//!   and the *Seed Private Key* key material.
//! - KMIP 3.0 also adds the *User* and *Group* objects, which have attributes
//!   only: no structure of their own, so no variant here.
//! - The *Unique Identifier* inside [`KeyInformation`] follows the rules of
//!   [`Identifier`] for each version.
//!
//! Big integers (the numbers of a transparent key) are bytes: big-endian
//! two's complement, as in TTLV. Key material, the private numbers,
//! passwords, seeds and hashes are [`Secret`]s: erased from memory when
//! dropped, and never shown by `Debug`. Public numbers are `Vec<u8>`.

use crate::Secret;
use std::fmt;

use super::attributes::{Attribute, CryptographicParameters};
use super::credential::REDACTED;
use super::fields::{self, Item, Reader, Result, Writer};
use super::{Enumerated, Error, Identifier};
use crate::Version;
use crate::spec::{
    CertificateRequestType, CertificateType, CryptographicAlgorithm, EncodingOption, Enumeration,
    HashingAlgorithm, ItemType, KeyCompressionType, KeyFormatType, ObjectType, OtpAlgorithm,
    RecommendedCurve, SecretDataType, SplitKeyMethod, Tag, WrappingMethod,
};
use crate::ttlv::{Ttlv, Value};

fn bytes(bytes: &[u8]) -> Value {
    Value::ByteString(bytes.to_vec())
}

fn optional_bytes(bytes: &Option<impl AsRef<[u8]>>) -> Option<Value> {
    bytes.as_ref().map(|bytes| self::bytes(bytes.as_ref()))
}

/// Checks that a *Seed Private Key* has one of its two fields: "At least one of
/// Seed and Key SHALL be specified" (KMIP 3.0 §3.4).
fn seed_or_key(given: bool) -> Result<()> {
    match given {
        true => Ok(()),
        false => Err(Error::Invalid {
            tag: Tag::KeyMaterial.into(),
            reason: "a Seed Private Key has its Seed, its Key or both".into(),
        }),
    }
}

fn big(number: &[u8]) -> Value {
    Value::BigInteger(number.to_vec())
}

fn optional_big(number: &Option<impl AsRef<[u8]>>) -> Option<Value> {
    number.as_ref().map(|number| big(number.as_ref()))
}

fn optional_text(text: &Option<impl AsRef<str>>) -> Option<Value> {
    let text = text.as_ref()?;
    Some(Value::TextString(text.as_ref().to_string()))
}

fn number<B: From<Vec<u8>>>(reader: &mut Reader<'_>, tag: Tag) -> Result<B> {
    reader.required(tag).and_then(fields::big_integer)
}

fn optional_number<B: From<Vec<u8>>>(reader: &mut Reader<'_>, tag: Tag) -> Result<Option<B>> {
    reader.optional(tag).map(fields::big_integer).transpose()
}

/// `Some("<redacted>")` if the secret is present: what `Debug` shows for it.
fn secret<T>(value: &Option<T>) -> Option<&'static str> {
    value.as_ref().map(|_| REDACTED)
}

// --- Managed objects --------------------------------------------------------------

/// Declares [`ManagedObject`]: `Variant(Rust value) = ObjectType variant`. The
/// variant has the name of the object's tag in [`Tag`].
macro_rules! managed_objects {
    ($( $(#[$doc:meta])* $name:ident($value:ty) = $object_type:ident, )*) => {
        /// One managed object, as it travels in a payload.
        ///
        /// See the [module documentation](self).
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum ManagedObject {
            $( $(#[$doc])* $name($value), )*
        }

        impl ManagedObject {
            /// The tag this object is written with.
            pub fn tag(&self) -> Tag {
                match self {
                    $( ManagedObject::$name(_) => Tag::$name, )*
                }
            }

            /// The *Object Type* of this object.
            pub fn object_type(&self) -> ObjectType {
                match self {
                    $( ManagedObject::$name(_) => ObjectType::$object_type, )*
                }
            }

            /// Whether an item with this tag is a managed object.
            pub fn is_object_tag(tag: Tag) -> bool {
                matches!(tag, $( Tag::$name )|*)
            }

            /// The *Object Type* of the managed object an item with this
            /// tag is (`Tag::SymmetricKey` gives `ObjectType::SymmetricKey`),
            /// or `None` if the tag is not that of a managed object. What
            /// [`object_type`](ManagedObject::object_type) says, for an
            /// object that is still an item: the bindings use it to fill the
            /// *Object Type* of *Register* from the object.
            pub fn object_type_of(tag: Tag) -> Option<ObjectType> {
                match tag {
                    $( Tag::$name => Some(ObjectType::$object_type), )*
                    _ => None,
                }
            }

            /// Writes the object as one item. Fails if the object, or a value
            /// in it, does not exist in `version`.
            pub fn encode(&self, version: Version) -> Result<Ttlv> {
                match self {
                    $( ManagedObject::$name(value) => Item::encode(value, Tag::$name, version), )*
                }
            }

            /// Reads an object from one item, whose tag says which object it
            /// is. Fails if the object does not exist in `version` or is not
            /// encoded as that version defines.
            pub fn decode(item: &Ttlv, version: Version) -> Result<ManagedObject> {
                match item.tag.known() {
                    $( Some(Tag::$name) => {
                        fields::check_version(Tag::$name, version)?;
                        Item::decode(item, Tag::$name, version).map(ManagedObject::$name)
                    } )*
                    _ => Err(Error::Invalid {
                        tag: item.tag,
                        reason: "not a managed object".into(),
                    }),
                }
            }
        }
    };
}

managed_objects! {
    /// *Certificate*.
    Certificate(Certificate) = Certificate,
    /// *Certificate Request*.
    CertificateRequest(CertificateRequest) = CertificateRequest,
    /// *Opaque Object*: bytes the server stores without interpreting them.
    OpaqueObject(OpaqueObject) = OpaqueObject,
    /// *PGP Key*.
    PgpKey(PgpKey) = PgpKey,
    /// *Private Key*: the private half of an asymmetric key pair.
    PrivateKey(KeyBlock) = PrivateKey,
    /// *Public Key*: the public half of an asymmetric key pair.
    PublicKey(KeyBlock) = PublicKey,
    /// *Secret Data*: a password, a seed or another shared secret.
    SecretData(SecretData) = SecretData,
    /// *Split Key*: one part of a secret shared among several holders.
    SplitKey(SplitKey) = SplitKey,
    /// *Symmetric Key*.
    SymmetricKey(KeyBlock) = SymmetricKey,
    /// *Password Credential*. KMIP 3.0.
    PasswordCredential(PasswordCredential) = PasswordCredential,
    /// *Device Credential*. KMIP 3.0.
    DeviceCredential(DeviceCredential) = DeviceCredential,
    /// *One Time Password Credential*. KMIP 3.0.
    OtpCredential(OtpCredential) = OneTimePasswordCredential,
    /// *Hashed Password Credential*. KMIP 3.0.
    HashedPasswordCredential(HashedPasswordCredential) = HashedPasswordCredential,
}

impl ManagedObject {
    /// The key (or secret) as bytes, if the object has one in a Byte String
    /// format (Raw, PKCS#8...) that is not wrapped.
    pub fn key_bytes(&self) -> Option<&[u8]> {
        match self.key_block()?.key_material()? {
            KeyMaterial::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// As [`ManagedObject::key_block`], to change it.
    pub(crate) fn key_block_mut(&mut self) -> Option<&mut KeyBlock> {
        match self {
            ManagedObject::PrivateKey(key_block)
            | ManagedObject::PublicKey(key_block)
            | ManagedObject::SymmetricKey(key_block) => Some(key_block),
            ManagedObject::PgpKey(key) => Some(&mut key.key_block),
            ManagedObject::SecretData(secret) => Some(&mut secret.key_block),
            ManagedObject::SplitKey(split) => Some(&mut split.key_block),
            _ => None,
        }
    }

    /// The key block of the object, if it is one that has it.
    pub fn key_block(&self) -> Option<&KeyBlock> {
        match self {
            ManagedObject::PrivateKey(key_block)
            | ManagedObject::PublicKey(key_block)
            | ManagedObject::SymmetricKey(key_block) => Some(key_block),
            ManagedObject::PgpKey(key) => Some(&key.key_block),
            ManagedObject::SecretData(secret) => Some(&secret.key_block),
            ManagedObject::SplitKey(split) => Some(&split.key_block),
            ManagedObject::Certificate(_)
            | ManagedObject::CertificateRequest(_)
            | ManagedObject::OpaqueObject(_)
            | ManagedObject::PasswordCredential(_)
            | ManagedObject::DeviceCredential(_)
            | ManagedObject::OtpCredential(_)
            | ManagedObject::HashedPasswordCredential(_) => None,
        }
    }
}

/// *Certificate*.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// *Certificate Type*.
    pub certificate_type: Enumerated<CertificateType>,
    /// *Certificate Value*: the certificate, in the encoding of its type (DER
    /// for X.509).
    pub certificate_value: Vec<u8>,
}

made! { Certificate }

impl Certificate {
    /// A *Certificate* of type `certificate_type` with its value (DER for
    /// X.509).
    pub fn new(
        certificate_type: impl Into<Enumerated<CertificateType>>,
        certificate_value: impl Into<Vec<u8>>,
    ) -> Certificate {
        Certificate {
            certificate_type: certificate_type.into(),
            certificate_value: certificate_value.into(),
        }
    }
}

impl Item for Certificate {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut certificate = Writer::new(tag, version)?;
        certificate.put_enumeration(Tag::CertificateType, self.certificate_type)?;
        certificate.put(Tag::CertificateValue, bytes(&self.certificate_value))?;
        Ok(certificate.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Certificate> {
        let mut certificate = Reader::new(item, tag, version)?;
        let decoded = Certificate {
            certificate_type: fields::enumeration(certificate.required(Tag::CertificateType)?)?,
            certificate_value: fields::bytes(certificate.required(Tag::CertificateValue)?)?,
        };
        certificate.finish()?;
        Ok(decoded)
    }
}

/// *Certificate Request*.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRequest {
    /// *Certificate Request Type*.
    pub certificate_request_type: Enumerated<CertificateRequestType>,
    /// *Certificate Request Value*.
    pub certificate_request_value: Vec<u8>,
}

made! { CertificateRequest { certificate_request_type: Enumerated<CertificateRequestType>, certificate_request_value: Vec<u8>, } [] [] }

impl Item for CertificateRequest {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut request = Writer::new(tag, version)?;
        request.put_enumeration(Tag::CertificateRequestType, self.certificate_request_type)?;
        request.put(
            Tag::CertificateRequestValue,
            bytes(&self.certificate_request_value),
        )?;
        Ok(request.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<CertificateRequest> {
        let mut request = Reader::new(item, tag, version)?;
        let decoded = CertificateRequest {
            certificate_request_type: fields::enumeration(
                request.required(Tag::CertificateRequestType)?,
            )?,
            certificate_request_value: fields::bytes(
                request.required(Tag::CertificateRequestValue)?,
            )?,
        };
        request.finish()?;
        Ok(decoded)
    }
}

/// *Opaque Object*.
///
/// In `new`, a number written alone says its type: `OpaqueObject::new(0x8000_0001_u32, data)`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueObject {
    /// *Opaque Data Type*: the specification defines no values, only the
    /// extension range.
    pub opaque_data_type: u32,
    /// *Opaque Data Value*.
    pub opaque_data_value: Secret<Vec<u8>>,
}

made! { OpaqueObject { opaque_data_type: u32, opaque_data_value: Secret<Vec<u8>>, } [] [] }

impl Item for OpaqueObject {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut object = Writer::new(tag, version)?;
        object.put(
            Tag::OpaqueDataType,
            Value::Enumeration(self.opaque_data_type),
        )?;
        object.put(Tag::OpaqueDataValue, bytes(&self.opaque_data_value))?;
        Ok(object.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<OpaqueObject> {
        let mut object = Reader::new(item, tag, version)?;
        let decoded = OpaqueObject {
            opaque_data_type: fields::extension_enumeration(object.required(Tag::OpaqueDataType)?)?,
            opaque_data_value: fields::bytes(object.required(Tag::OpaqueDataValue)?)?,
        };
        object.finish()?;
        Ok(decoded)
    }
}

/// *PGP Key*.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgpKey {
    /// *PGP Key Version*.
    pub pgp_key_version: i32,
    /// *Key Block*.
    pub key_block: KeyBlock,
}

made! { PgpKey { pgp_key_version: i32, key_block: KeyBlock, } [] [] }

impl Item for PgpKey {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut key = Writer::new(tag, version)?;
        key.put(Tag::PgpKeyVersion, Value::Integer(self.pgp_key_version))?;
        key.put_item(self.key_block.encode(Tag::KeyBlock, version)?);
        Ok(key.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<PgpKey> {
        let mut key = Reader::new(item, tag, version)?;
        let decoded = PgpKey {
            pgp_key_version: fields::integer(key.required(Tag::PgpKeyVersion)?)?,
            key_block: KeyBlock::decode(key.required(Tag::KeyBlock)?, Tag::KeyBlock, version)?,
        };
        key.finish()?;
        Ok(decoded)
    }
}

/// *Secret Data*.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretData {
    /// *Secret Data Type*.
    pub secret_data_type: Enumerated<SecretDataType>,
    /// *Key Block*.
    pub key_block: KeyBlock,
}

made! { SecretData }

impl SecretData {
    /// A *Secret Data* of type `secret_data_type` around `key_block`,
    /// usually in the *Opaque* format ([`KeyBlock::opaque`]):
    ///
    /// ```
    /// use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
    /// use kmipkit::spec::SecretDataType;
    ///
    /// let password = SecretData::new(SecretDataType::Password, KeyBlock::opaque(b"hunter2".to_vec()));
    /// let object = ManagedObject::SecretData(password);
    /// assert_eq!(object.key_bytes(), Some(&b"hunter2"[..]));
    /// ```
    pub fn new(
        secret_data_type: impl Into<Enumerated<SecretDataType>>,
        key_block: KeyBlock,
    ) -> SecretData {
        SecretData {
            secret_data_type: secret_data_type.into(),
            key_block,
        }
    }
}

impl Item for SecretData {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut secret = Writer::new(tag, version)?;
        secret.put_enumeration(Tag::SecretDataType, self.secret_data_type)?;
        secret.put_item(self.key_block.encode(Tag::KeyBlock, version)?);
        Ok(secret.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<SecretData> {
        let mut secret = Reader::new(item, tag, version)?;
        let decoded = SecretData {
            secret_data_type: fields::enumeration(secret.required(Tag::SecretDataType)?)?,
            key_block: KeyBlock::decode(secret.required(Tag::KeyBlock)?, Tag::KeyBlock, version)?,
        };
        secret.finish()?;
        Ok(decoded)
    }
}

/// *Split Key*.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitKey {
    /// *Split Key Parts*: how many parts the key was split into.
    pub split_key_parts: i32,
    /// *Key Part Identifier*: which part this is.
    pub key_part_identifier: i32,
    /// *Split Key Threshold*: how many parts rebuild the key.
    pub split_key_threshold: i32,
    /// *Split Key Method*.
    pub split_key_method: Enumerated<SplitKeyMethod>,
    /// *Prime Field Size*, a big integer; only for the methods that use one.
    pub prime_field_size: Option<Vec<u8>>,
    /// *Key Block*.
    pub key_block: KeyBlock,
}

made! { SplitKey { split_key_parts: i32, key_part_identifier: i32, split_key_threshold: i32, split_key_method: Enumerated<SplitKeyMethod>, key_block: KeyBlock, } [prime_field_size] [] }

impl Item for SplitKey {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut split = Writer::new(tag, version)?;
        split.put(Tag::SplitKeyParts, Value::Integer(self.split_key_parts))?;
        split.put(
            Tag::KeyPartIdentifier,
            Value::Integer(self.key_part_identifier),
        )?;
        split.put(
            Tag::SplitKeyThreshold,
            Value::Integer(self.split_key_threshold),
        )?;
        split.put_enumeration(Tag::SplitKeyMethod, self.split_key_method)?;
        split.put_optional(Tag::PrimeFieldSize, optional_big(&self.prime_field_size))?;
        split.put_item(self.key_block.encode(Tag::KeyBlock, version)?);
        Ok(split.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<SplitKey> {
        let mut split = Reader::new(item, tag, version)?;
        let decoded = SplitKey {
            split_key_parts: fields::integer(split.required(Tag::SplitKeyParts)?)?,
            key_part_identifier: fields::integer(split.required(Tag::KeyPartIdentifier)?)?,
            split_key_threshold: fields::integer(split.required(Tag::SplitKeyThreshold)?)?,
            split_key_method: fields::enumeration(split.required(Tag::SplitKeyMethod)?)?,
            prime_field_size: split
                .optional(Tag::PrimeFieldSize)
                .map(fields::big_integer)
                .transpose()?,
            key_block: KeyBlock::decode(split.required(Tag::KeyBlock)?, Tag::KeyBlock, version)?,
        };
        split.finish()?;
        Ok(decoded)
    }
}

/// The key objects are a structure with a *Key Block* and nothing else.
impl Item for KeyBlock {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        if tag == Tag::KeyBlock {
            return self.encode_block(version);
        }
        let mut object = Writer::new(tag, version)?;
        object.put_item(self.encode_block(version)?);
        Ok(object.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<KeyBlock> {
        if tag == Tag::KeyBlock {
            return KeyBlock::decode_block(item, version);
        }
        let mut object = Reader::new(item, tag, version)?;
        let decoded = KeyBlock::decode_block(object.required(Tag::KeyBlock)?, version)?;
        object.finish()?;
        Ok(decoded)
    }
}

// --- Key block --------------------------------------------------------------------

/// *Key Block*: a key and what is needed to interpret it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBlock {
    /// *Key Format Type*: how the key material is laid out.
    pub key_format_type: Enumerated<KeyFormatType>,
    /// *Key Compression Type*, for elliptic curve public keys.
    pub key_compression_type: Option<Enumerated<KeyCompressionType>>,
    /// *Key Value*. A server omits it when it returns only the description
    /// of a key.
    pub key_value: Option<KeyValue>,
    /// *Cryptographic Algorithm*.
    pub cryptographic_algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// *Cryptographic Length*, in bits.
    pub cryptographic_length: Option<i32>,
    /// *Key Wrapping Data*: present if, and only if, the key is wrapped.
    pub key_wrapping_data: Option<KeyWrappingData>,
}

made! { KeyBlock }

impl KeyBlock {
    /// A key block holding `key_material` in the clear, in the format
    /// `key_format_type`, without algorithm or length: add them with
    /// [`cryptographic_algorithm`](KeyBlock::cryptographic_algorithm) and
    /// [`cryptographic_length`](KeyBlock::cryptographic_length) where the
    /// object needs them (a key does; a secret usually does not).
    ///
    /// ```
    /// use kmipkit::protocol::objects::KeyBlock;
    /// use kmipkit::spec::{CryptographicAlgorithm, KeyFormatType};
    ///
    /// let private = KeyBlock::new(KeyFormatType::Pkcs8, vec![0x30, 0x82])
    ///     .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
    ///     .cryptographic_length(2048);
    /// assert_eq!(private.cryptographic_length, Some(2048));
    /// ```
    pub fn new(
        key_format_type: impl Into<Enumerated<KeyFormatType>>,
        key_material: impl Into<Secret<Vec<u8>>>,
    ) -> KeyBlock {
        KeyBlock {
            key_format_type: key_format_type.into(),
            key_compression_type: None,
            key_value: Some(KeyValue::Plain {
                key_material: KeyMaterial::Bytes(key_material.into()),
                attributes: Vec::new(),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        }
    }

    /// A key block holding `bytes` in the *Opaque* format, not wrapped and
    /// without algorithm or length: what a [`SecretData`] holds (a
    /// password, a seed).
    pub fn opaque(bytes: impl Into<Secret<Vec<u8>>>) -> KeyBlock {
        KeyBlock::new(KeyFormatType::Opaque, bytes)
    }

    /// The same key block with its *Cryptographic Algorithm*.
    pub fn cryptographic_algorithm(
        mut self,
        algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
    ) -> KeyBlock {
        self.cryptographic_algorithm = Some(algorithm.into());
        self
    }

    /// The same key block with its *Cryptographic Length*, in bits.
    pub fn cryptographic_length(mut self, length: i32) -> KeyBlock {
        self.cryptographic_length = Some(length);
        self
    }

    /// A key block holding `bytes` in the *Raw* format, not wrapped.
    pub fn raw(
        bytes: impl Into<Secret<Vec<u8>>>,
        algorithm: CryptographicAlgorithm,
        length: i32,
    ) -> KeyBlock {
        KeyBlock {
            key_format_type: KeyFormatType::Raw.into(),
            key_compression_type: None,
            key_value: Some(KeyValue::Plain {
                key_material: KeyMaterial::Bytes(bytes.into()),
                attributes: Vec::new(),
            }),
            cryptographic_algorithm: Some(algorithm.into()),
            cryptographic_length: Some(length),
            key_wrapping_data: None,
        }
    }

    /// The key material, if the block has a key value that is not wrapped.
    pub fn key_material(&self) -> Option<&KeyMaterial> {
        match &self.key_value {
            Some(KeyValue::Plain { key_material, .. }) => Some(key_material),
            Some(KeyValue::Wrapped(_)) | None => None,
        }
    }

    fn encode_block(&self, version: Version) -> Result<Ttlv> {
        let mut block = Writer::new(Tag::KeyBlock, version)?;
        block.put_enumeration(Tag::KeyFormatType, self.key_format_type)?;
        block.put_optional_enumeration(Tag::KeyCompressionType, self.key_compression_type)?;
        if let Some(key_value) = &self.key_value {
            block.put_item(key_value.encode(self.key_format_type, version)?);
        }
        block
            .put_optional_enumeration(Tag::CryptographicAlgorithm, self.cryptographic_algorithm)?;
        block.put_optional(
            Tag::CryptographicLength,
            self.cryptographic_length.map(Value::Integer),
        )?;
        if let Some(wrapping) = &self.key_wrapping_data {
            block.put_item(wrapping.encode(Tag::KeyWrappingData, version)?);
        }
        Ok(block.finish())
    }

    fn decode_block(item: &Ttlv, version: Version) -> Result<KeyBlock> {
        let mut block = Reader::new(item, Tag::KeyBlock, version)?;
        let key_format_type = fields::enumeration(block.required(Tag::KeyFormatType)?)?;
        let decoded = KeyBlock {
            key_format_type,
            key_compression_type: block
                .optional(Tag::KeyCompressionType)
                .map(fields::enumeration)
                .transpose()?,
            key_value: block
                .optional(Tag::KeyValue)
                .map(|value| KeyValue::decode(value, key_format_type, version))
                .transpose()?,
            cryptographic_algorithm: block
                .optional(Tag::CryptographicAlgorithm)
                .map(fields::enumeration)
                .transpose()?,
            cryptographic_length: block
                .optional(Tag::CryptographicLength)
                .map(fields::integer)
                .transpose()?,
            key_wrapping_data: block
                .optional(Tag::KeyWrappingData)
                .map(|wrapping| KeyWrappingData::decode(wrapping, Tag::KeyWrappingData, version))
                .transpose()?,
        };
        block.finish()?;
        Ok(decoded)
    }
}

/// *Key Value*: the key itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyValue {
    /// A wrapped (encrypted, or MACed/signed) key value: a Byte String that
    /// only the holder of the wrapping key can interpret; or, with the
    /// *Wrapping Method* *MAC/sign*, anybody can: so it is a [`Secret`].
    Wrapped(Secret<Vec<u8>>),
    /// A key value in the clear.
    Plain {
        /// *Key Material*.
        key_material: KeyMaterial,
        /// *Attributes* that travel with the key; usually none.
        attributes: Vec<Attribute>,
    },
}

impl KeyValue {
    fn encode(&self, format: Enumerated<KeyFormatType>, version: Version) -> Result<Ttlv> {
        match self {
            KeyValue::Wrapped(wrapped) => fields::item(Tag::KeyValue, bytes(wrapped), version),
            KeyValue::Plain {
                key_material,
                attributes,
            } => {
                let mut value = Writer::new(Tag::KeyValue, version)?;
                value.put_item(key_material.encode(format, version)?);
                if !attributes.is_empty() {
                    value.put_item(Attribute::encode_all(Tag::Attributes, attributes, version)?);
                }
                Ok(value.finish())
            }
        }
    }

    fn decode(item: &Ttlv, format: Enumerated<KeyFormatType>, version: Version) -> Result<Self> {
        if let Value::ByteString(wrapped) = &item.value {
            return Ok(KeyValue::Wrapped(wrapped.clone().into()));
        }
        let mut value = Reader::new(item, Tag::KeyValue, version)?;
        let decoded = KeyValue::Plain {
            key_material: KeyMaterial::decode(value.required(Tag::KeyMaterial)?, format, version)?,
            attributes: value
                .optional(Tag::Attributes)
                .map(|attributes| Attribute::decode_all(attributes, Tag::Attributes, version))
                .transpose()?
                .unwrap_or_default(),
        };
        value.finish()?;
        Ok(decoded)
    }
}

/// *Key Material*: the bytes or numbers of a key.
///
/// Which variant applies is decided by the *Key Format Type* of the key
/// block: [`KeyMaterial::Bytes`] for the formats that are a Byte String, and
/// one variant for each *Transparent* format. The numbers are big integers
/// (see the [module documentation](self)), named as in the specification.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyMaterial {
    /// Raw, Opaque, PKCS#1, PKCS#8, X.509, ECPrivateKey, PKCS#12, PKCS#10 and
    /// vendor formats that are a Byte String.
    Bytes(Secret<Vec<u8>>),
    /// *Transparent Symmetric Key*.
    #[non_exhaustive]
    TransparentSymmetricKey {
        /// *Key*.
        key: Secret<Vec<u8>>,
    },
    /// *Transparent DSA Private Key*.
    #[non_exhaustive]
    TransparentDsaPrivateKey {
        /// *P*.
        p: Vec<u8>,
        /// *Q*.
        q: Vec<u8>,
        /// *G*.
        g: Vec<u8>,
        /// *X*.
        x: Secret<Vec<u8>>,
    },
    /// *Transparent DSA Public Key*.
    #[non_exhaustive]
    TransparentDsaPublicKey {
        /// *P*.
        p: Vec<u8>,
        /// *Q*.
        q: Vec<u8>,
        /// *G*.
        g: Vec<u8>,
        /// *Y*.
        y: Vec<u8>,
    },
    /// *Transparent RSA Private Key*.
    #[non_exhaustive]
    TransparentRsaPrivateKey {
        /// *Modulus*.
        modulus: Vec<u8>,
        /// *Private Exponent*.
        private_exponent: Option<Secret<Vec<u8>>>,
        /// *Public Exponent*.
        public_exponent: Option<Vec<u8>>,
        /// *P*.
        p: Option<Secret<Vec<u8>>>,
        /// *Q*.
        q: Option<Secret<Vec<u8>>>,
        /// *Prime Exponent P*.
        prime_exponent_p: Option<Secret<Vec<u8>>>,
        /// *Prime Exponent Q*.
        prime_exponent_q: Option<Secret<Vec<u8>>>,
        /// *CRT Coefficient*.
        crt_coefficient: Option<Secret<Vec<u8>>>,
    },
    /// *Transparent RSA Public Key*.
    #[non_exhaustive]
    TransparentRsaPublicKey {
        /// *Modulus*.
        modulus: Vec<u8>,
        /// *Public Exponent*.
        public_exponent: Vec<u8>,
    },
    /// *Transparent DH Private Key*.
    #[non_exhaustive]
    TransparentDhPrivateKey {
        /// *P*.
        p: Vec<u8>,
        /// *Q*.
        q: Option<Vec<u8>>,
        /// *G*.
        g: Vec<u8>,
        /// *J*.
        j: Option<Vec<u8>>,
        /// *X*.
        x: Secret<Vec<u8>>,
    },
    /// *Transparent DH Public Key*.
    #[non_exhaustive]
    TransparentDhPublicKey {
        /// *P*.
        p: Vec<u8>,
        /// *Q*.
        q: Option<Vec<u8>>,
        /// *G*.
        g: Vec<u8>,
        /// *J*.
        j: Option<Vec<u8>>,
        /// *Y*.
        y: Vec<u8>,
    },
    /// *Transparent EC Private Key*.
    #[non_exhaustive]
    TransparentEcPrivateKey {
        /// *Recommended Curve*.
        recommended_curve: Enumerated<RecommendedCurve>,
        /// *D*.
        d: Secret<Vec<u8>>,
    },
    /// *Transparent EC Public Key*.
    #[non_exhaustive]
    TransparentEcPublicKey {
        /// *Recommended Curve*.
        recommended_curve: Enumerated<RecommendedCurve>,
        /// *Q String*: the public point, as a Byte String.
        q_string: Vec<u8>,
    },
    /// *Seed Private Key*: the seed a private key is derived from, the
    /// expanded key, or both. KMIP 3.0.
    #[non_exhaustive]
    SeedPrivateKey {
        /// *Seed*.
        seed: Option<Secret<Vec<u8>>>,
        /// *Key*.
        key: Option<Secret<Vec<u8>>>,
    },
    /// The fields of a structure in a format this library has no layout for
    /// (a vendor format), kept as received.
    Other(Vec<Ttlv>),
}

/// The material of each structure of KMIP. A later one may add a field to it: it is
/// made with these, and a pattern of one ends in `..`.
impl KeyMaterial {
    /// *Transparent Symmetric Key*.
    pub fn transparent_symmetric_key(key: impl Into<Secret<Vec<u8>>>) -> KeyMaterial {
        KeyMaterial::TransparentSymmetricKey { key: key.into() }
    }

    /// *Transparent DSA Private Key*.
    pub fn transparent_dsa_private_key(
        p: impl Into<Vec<u8>>,
        q: impl Into<Vec<u8>>,
        g: impl Into<Vec<u8>>,
        x: impl Into<Secret<Vec<u8>>>,
    ) -> KeyMaterial {
        KeyMaterial::TransparentDsaPrivateKey {
            p: p.into(),
            q: q.into(),
            g: g.into(),
            x: x.into(),
        }
    }

    /// *Transparent DSA Public Key*.
    pub fn transparent_dsa_public_key(
        p: impl Into<Vec<u8>>,
        q: impl Into<Vec<u8>>,
        g: impl Into<Vec<u8>>,
        y: impl Into<Vec<u8>>,
    ) -> KeyMaterial {
        KeyMaterial::TransparentDsaPublicKey {
            p: p.into(),
            q: q.into(),
            g: g.into(),
            y: y.into(),
        }
    }

    /// *Transparent RSA Private Key*, in the order of KMIP. *P*, *Q* and the three that
    /// come of them go together.
    #[allow(clippy::too_many_arguments)] // The numbers of a key, which KMIP names so.
    pub fn transparent_rsa_private_key(
        modulus: impl Into<Vec<u8>>,
        private_exponent: Option<Secret<Vec<u8>>>,
        public_exponent: Option<Vec<u8>>,
        p: Option<Secret<Vec<u8>>>,
        q: Option<Secret<Vec<u8>>>,
        prime_exponent_p: Option<Secret<Vec<u8>>>,
        prime_exponent_q: Option<Secret<Vec<u8>>>,
        crt_coefficient: Option<Secret<Vec<u8>>>,
    ) -> KeyMaterial {
        KeyMaterial::TransparentRsaPrivateKey {
            modulus: modulus.into(),
            private_exponent,
            public_exponent,
            p,
            q,
            prime_exponent_p,
            prime_exponent_q,
            crt_coefficient,
        }
    }

    /// *Transparent RSA Public Key*.
    pub fn transparent_rsa_public_key(
        modulus: impl Into<Vec<u8>>,
        public_exponent: impl Into<Vec<u8>>,
    ) -> KeyMaterial {
        KeyMaterial::TransparentRsaPublicKey {
            modulus: modulus.into(),
            public_exponent: public_exponent.into(),
        }
    }

    /// *Transparent DH Private Key*.
    pub fn transparent_dh_private_key(
        p: impl Into<Vec<u8>>,
        q: Option<Vec<u8>>,
        g: impl Into<Vec<u8>>,
        j: Option<Vec<u8>>,
        x: impl Into<Secret<Vec<u8>>>,
    ) -> KeyMaterial {
        KeyMaterial::TransparentDhPrivateKey {
            p: p.into(),
            q,
            g: g.into(),
            j,
            x: x.into(),
        }
    }

    /// *Transparent DH Public Key*.
    pub fn transparent_dh_public_key(
        p: impl Into<Vec<u8>>,
        q: Option<Vec<u8>>,
        g: impl Into<Vec<u8>>,
        j: Option<Vec<u8>>,
        y: impl Into<Vec<u8>>,
    ) -> KeyMaterial {
        KeyMaterial::TransparentDhPublicKey {
            p: p.into(),
            q,
            g: g.into(),
            j,
            y: y.into(),
        }
    }

    /// *Transparent EC Private Key*.
    pub fn transparent_ec_private_key(
        recommended_curve: impl Into<Enumerated<RecommendedCurve>>,
        d: impl Into<Secret<Vec<u8>>>,
    ) -> KeyMaterial {
        KeyMaterial::TransparentEcPrivateKey {
            recommended_curve: recommended_curve.into(),
            d: d.into(),
        }
    }

    /// *Transparent EC Public Key*.
    pub fn transparent_ec_public_key(
        recommended_curve: impl Into<Enumerated<RecommendedCurve>>,
        q_string: impl Into<Vec<u8>>,
    ) -> KeyMaterial {
        KeyMaterial::TransparentEcPublicKey {
            recommended_curve: recommended_curve.into(),
            q_string: q_string.into(),
        }
    }

    /// *Seed Private Key*: KMIP asks for one of the two, or both.
    pub fn seed_private_key(
        seed: Option<Secret<Vec<u8>>>,
        key: Option<Secret<Vec<u8>>>,
    ) -> KeyMaterial {
        KeyMaterial::SeedPrivateKey { seed, key }
    }

    /// The *Key Format Type* this layout belongs to, if it is tied to one.
    pub fn format(&self) -> Option<KeyFormatType> {
        Some(match self {
            KeyMaterial::Bytes(_) | KeyMaterial::Other(_) => return None,
            KeyMaterial::TransparentSymmetricKey { .. } => KeyFormatType::TransparentSymmetricKey,
            KeyMaterial::TransparentDsaPrivateKey { .. } => KeyFormatType::TransparentDsaPrivateKey,
            KeyMaterial::TransparentDsaPublicKey { .. } => KeyFormatType::TransparentDsaPublicKey,
            KeyMaterial::TransparentRsaPrivateKey { .. } => KeyFormatType::TransparentRsaPrivateKey,
            KeyMaterial::TransparentRsaPublicKey { .. } => KeyFormatType::TransparentRsaPublicKey,
            KeyMaterial::TransparentDhPrivateKey { .. } => KeyFormatType::TransparentDhPrivateKey,
            KeyMaterial::TransparentDhPublicKey { .. } => KeyFormatType::TransparentDhPublicKey,
            KeyMaterial::TransparentEcPrivateKey { .. } => KeyFormatType::TransparentEcPrivateKey,
            KeyMaterial::TransparentEcPublicKey { .. } => KeyFormatType::TransparentEcPublicKey,
            KeyMaterial::SeedPrivateKey { .. } => KeyFormatType::SeedPrivateKey,
        })
    }

    fn encode(&self, format: Enumerated<KeyFormatType>, version: Version) -> Result<Ttlv> {
        // By its number, which is what is sent, however the value was made.
        let seed = KeyFormatType::SeedPrivateKey;
        let is_seed = format.value() == seed.value();
        let format = if is_seed { seed.into() } else { format };
        if let Some(own) = self.format()
            && format != own
        {
            return Err(Error::Invalid {
                tag: Tag::KeyMaterial.into(),
                reason: format!("{} material in a key block of format {format}", own.name()),
            });
        }
        let mut material = Writer::new(Tag::KeyMaterial, version)?;
        match self {
            KeyMaterial::Bytes(_) if !may_be_bytes(format) => {
                return Err(Error::Invalid {
                    tag: Tag::KeyMaterial.into(),
                    reason: format!("bytes in a key block of format {format}, a structure"),
                });
            }
            KeyMaterial::Bytes(value) => {
                return fields::item(Tag::KeyMaterial, bytes(value), version);
            }
            KeyMaterial::Other(items) => items.iter().for_each(|i| material.put_item(i.clone())),
            KeyMaterial::TransparentSymmetricKey { key } => material.put(Tag::Key, bytes(key))?,
            KeyMaterial::TransparentDsaPrivateKey { p, q, g, x } => {
                material.put(Tag::P, big(p))?;
                material.put(Tag::Q, big(q))?;
                material.put(Tag::G, big(g))?;
                material.put(Tag::X, big(x))?;
            }
            KeyMaterial::TransparentDsaPublicKey { p, q, g, y } => {
                material.put(Tag::P, big(p))?;
                material.put(Tag::Q, big(q))?;
                material.put(Tag::G, big(g))?;
                material.put(Tag::Y, big(y))?;
            }
            KeyMaterial::TransparentRsaPrivateKey {
                modulus,
                private_exponent,
                public_exponent,
                p,
                q,
                prime_exponent_p,
                prime_exponent_q,
                crt_coefficient,
            } => {
                material.put(Tag::Modulus, big(modulus))?;
                material.put_optional(Tag::PrivateExponent, optional_big(private_exponent))?;
                material.put_optional(Tag::PublicExponent, optional_big(public_exponent))?;
                material.put_optional(Tag::P, optional_big(p))?;
                material.put_optional(Tag::Q, optional_big(q))?;
                material.put_optional(Tag::PrimeExponentP, optional_big(prime_exponent_p))?;
                material.put_optional(Tag::PrimeExponentQ, optional_big(prime_exponent_q))?;
                material.put_optional(Tag::CrtCoefficient, optional_big(crt_coefficient))?;
            }
            KeyMaterial::TransparentRsaPublicKey {
                modulus,
                public_exponent,
            } => {
                material.put(Tag::Modulus, big(modulus))?;
                material.put(Tag::PublicExponent, big(public_exponent))?;
            }
            KeyMaterial::TransparentDhPrivateKey { p, q, g, j, x } => {
                material.put(Tag::P, big(p))?;
                material.put_optional(Tag::Q, optional_big(q))?;
                material.put(Tag::G, big(g))?;
                material.put_optional(Tag::J, optional_big(j))?;
                material.put(Tag::X, big(x))?;
            }
            KeyMaterial::TransparentDhPublicKey { p, q, g, j, y } => {
                material.put(Tag::P, big(p))?;
                material.put_optional(Tag::Q, optional_big(q))?;
                material.put(Tag::G, big(g))?;
                material.put_optional(Tag::J, optional_big(j))?;
                material.put(Tag::Y, big(y))?;
            }
            KeyMaterial::TransparentEcPrivateKey {
                recommended_curve,
                d,
            } => {
                material.put_enumeration(Tag::RecommendedCurve, *recommended_curve)?;
                material.put(Tag::D, big(d))?;
            }
            KeyMaterial::TransparentEcPublicKey {
                recommended_curve,
                q_string,
            } => {
                material.put_enumeration(Tag::RecommendedCurve, *recommended_curve)?;
                material.put(Tag::QString, bytes(q_string))?;
            }
            KeyMaterial::SeedPrivateKey { seed, key } => {
                material.put_optional(Tag::Seed, optional_bytes(seed))?;
                material.put_optional(Tag::Key, optional_bytes(key))?;
            }
        }
        let material = material.finish();
        if is_seed {
            // What is sent is what can be read, whether it was given by its fields
            // or as `Other`.
            KeyMaterial::decode(&material, format, version)?;
        }
        Ok(material)
    }

    fn decode(item: &Ttlv, format: Enumerated<KeyFormatType>, version: Version) -> Result<Self> {
        if matches!(item.value, Value::ByteString(_)) && may_be_bytes(format) {
            return fields::bytes(item).map(KeyMaterial::Bytes);
        }
        let mut material = Reader::new(item, Tag::KeyMaterial, version)?;
        let Some(format) = format.known() else {
            return Ok(KeyMaterial::Other(fields::structure(item)?.to_vec()));
        };
        let decoded = match format {
            KeyFormatType::TransparentSymmetricKey => KeyMaterial::TransparentSymmetricKey {
                key: fields::bytes(material.required(Tag::Key)?)?,
            },
            KeyFormatType::TransparentDsaPrivateKey => KeyMaterial::TransparentDsaPrivateKey {
                p: number(&mut material, Tag::P)?,
                q: number(&mut material, Tag::Q)?,
                g: number(&mut material, Tag::G)?,
                x: number(&mut material, Tag::X)?,
            },
            KeyFormatType::TransparentDsaPublicKey => KeyMaterial::TransparentDsaPublicKey {
                p: number(&mut material, Tag::P)?,
                q: number(&mut material, Tag::Q)?,
                g: number(&mut material, Tag::G)?,
                y: number(&mut material, Tag::Y)?,
            },
            KeyFormatType::TransparentRsaPrivateKey => {
                let modulus = number(&mut material, Tag::Modulus)?;
                KeyMaterial::TransparentRsaPrivateKey {
                    modulus,
                    private_exponent: optional_number(&mut material, Tag::PrivateExponent)?,
                    public_exponent: optional_number(&mut material, Tag::PublicExponent)?,
                    p: optional_number(&mut material, Tag::P)?,
                    q: optional_number(&mut material, Tag::Q)?,
                    prime_exponent_p: optional_number(&mut material, Tag::PrimeExponentP)?,
                    prime_exponent_q: optional_number(&mut material, Tag::PrimeExponentQ)?,
                    crt_coefficient: optional_number(&mut material, Tag::CrtCoefficient)?,
                }
            }
            KeyFormatType::TransparentRsaPublicKey => KeyMaterial::TransparentRsaPublicKey {
                modulus: number(&mut material, Tag::Modulus)?,
                public_exponent: number(&mut material, Tag::PublicExponent)?,
            },
            KeyFormatType::TransparentDhPrivateKey => {
                let (p, g, x) = (
                    number(&mut material, Tag::P)?,
                    number(&mut material, Tag::G)?,
                    number(&mut material, Tag::X)?,
                );
                KeyMaterial::TransparentDhPrivateKey {
                    p,
                    q: optional_number(&mut material, Tag::Q)?,
                    g,
                    j: optional_number(&mut material, Tag::J)?,
                    x,
                }
            }
            KeyFormatType::TransparentDhPublicKey => {
                let (p, g, y) = (
                    number(&mut material, Tag::P)?,
                    number(&mut material, Tag::G)?,
                    number(&mut material, Tag::Y)?,
                );
                KeyMaterial::TransparentDhPublicKey {
                    p,
                    q: optional_number(&mut material, Tag::Q)?,
                    g,
                    j: optional_number(&mut material, Tag::J)?,
                    y,
                }
            }
            KeyFormatType::TransparentEcPrivateKey => KeyMaterial::TransparentEcPrivateKey {
                recommended_curve: fields::enumeration(material.required(Tag::RecommendedCurve)?)?,
                d: number(&mut material, Tag::D)?,
            },
            KeyFormatType::TransparentEcPublicKey => KeyMaterial::TransparentEcPublicKey {
                recommended_curve: fields::enumeration(material.required(Tag::RecommendedCurve)?)?,
                q_string: fields::bytes(material.required(Tag::QString)?)?,
            },
            KeyFormatType::SeedPrivateKey => {
                // Without it, a version that has no seed would be said to miss one.
                fields::check_version(Tag::Seed, version)?;
                let seed = material
                    .optional(Tag::Seed)
                    .map(fields::bytes)
                    .transpose()?;
                let key = material.optional(Tag::Key).map(fields::bytes).transpose()?;
                seed_or_key(seed.is_some() || key.is_some())?;
                KeyMaterial::SeedPrivateKey { seed, key }
            }
            // These formats are a Byte String, handled above.
            KeyFormatType::Raw
            | KeyFormatType::Opaque
            | KeyFormatType::Pkcs1
            | KeyFormatType::Pkcs8
            | KeyFormatType::X509
            | KeyFormatType::ECPrivateKey
            | KeyFormatType::Pkcs12
            | KeyFormatType::Pkcs10 => return Err(fields::wrong_type(item, ItemType::ByteString)),
        };
        material.finish()?;
        Ok(decoded)
    }
}

/// Whether the key material of `format` may be a Byte String: that of the
/// *Transparent* formats and of *Seed Private Key* is a structure, and that
/// of a vendor's either.
fn may_be_bytes(format: Enumerated<KeyFormatType>) -> bool {
    !matches!(
        format.known(),
        Some(
            KeyFormatType::TransparentSymmetricKey
                | KeyFormatType::TransparentDsaPrivateKey
                | KeyFormatType::TransparentDsaPublicKey
                | KeyFormatType::TransparentRsaPrivateKey
                | KeyFormatType::TransparentRsaPublicKey
                | KeyFormatType::TransparentDhPrivateKey
                | KeyFormatType::TransparentDhPublicKey
                | KeyFormatType::TransparentEcPrivateKey
                | KeyFormatType::TransparentEcPublicKey
                | KeyFormatType::SeedPrivateKey
        )
    )
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let layout = match self {
            KeyMaterial::Bytes(_) => "Bytes",
            KeyMaterial::Other(_) => "Other",
            _ => self.format().map_or("", |format| format.name()),
        };
        write!(f, "KeyMaterial::{layout}({REDACTED})")
    }
}

/// *Key Wrapping Data*: how a wrapped key value was wrapped.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyWrappingData {
    /// *Wrapping Method*.
    pub wrapping_method: Enumerated<WrappingMethod>,
    /// *Encryption Key Information*: the key that encrypted the key value.
    pub encryption_key_information: Option<KeyInformation>,
    /// *MAC/Signature Key Information*: the key that MACed or signed it.
    pub mac_signature_key_information: Option<KeyInformation>,
    /// *MAC/Signature* of the key value.
    pub mac_signature: Option<Vec<u8>>,
    /// *IV/Counter/Nonce*, if the wrapping method needs one.
    pub iv_counter_nonce: Option<Vec<u8>>,
    /// *Encoding Option*: how the key value was encoded before wrapping
    /// (TTLV if absent).
    pub encoding_option: Option<Enumerated<EncodingOption>>,
}

made! { KeyWrappingData { wrapping_method: Enumerated<WrappingMethod>, } [encryption_key_information mac_signature_key_information mac_signature iv_counter_nonce encoding_option] [] }

impl Item for KeyWrappingData {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut wrapping = Writer::new(tag, version)?;
        wrapping.put_enumeration(Tag::WrappingMethod, self.wrapping_method)?;
        if let Some(information) = &self.encryption_key_information {
            wrapping.put_item(information.encode(Tag::EncryptionKeyInformation, version)?);
        }
        if let Some(information) = &self.mac_signature_key_information {
            wrapping.put_item(information.encode(Tag::MacSignatureKeyInformation, version)?);
        }
        wrapping.put_optional(Tag::MacSignature, optional_bytes(&self.mac_signature))?;
        wrapping.put_optional(Tag::IvCounterNonce, optional_bytes(&self.iv_counter_nonce))?;
        wrapping.put_optional_enumeration(Tag::EncodingOption, self.encoding_option)?;
        Ok(wrapping.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<KeyWrappingData> {
        let mut wrapping = Reader::new(item, tag, version)?;
        let mut information = |tag| {
            wrapping
                .optional(tag)
                .map(|item| KeyInformation::decode(item, tag, version))
                .transpose()
        };
        let decoded = KeyWrappingData {
            encryption_key_information: information(Tag::EncryptionKeyInformation)?,
            mac_signature_key_information: information(Tag::MacSignatureKeyInformation)?,
            wrapping_method: fields::enumeration(wrapping.required(Tag::WrappingMethod)?)?,
            mac_signature: wrapping
                .optional(Tag::MacSignature)
                .map(fields::bytes)
                .transpose()?,
            iv_counter_nonce: wrapping
                .optional(Tag::IvCounterNonce)
                .map(fields::bytes)
                .transpose()?,
            encoding_option: wrapping
                .optional(Tag::EncodingOption)
                .map(fields::enumeration)
                .transpose()?,
        };
        wrapping.finish()?;
        Ok(decoded)
    }
}

/// *Encryption Key Information* and *MAC/Signature Key Information*: a key
/// and the parameters to use it with.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInformation {
    /// *Unique Identifier* of the key.
    pub unique_identifier: Identifier,
    /// *Cryptographic Parameters*.
    pub cryptographic_parameters: Option<CryptographicParameters>,
}

made! { KeyInformation { unique_identifier: Identifier, } [cryptographic_parameters] [] }

impl Item for KeyInformation {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut information = Writer::new(tag, version)?;
        information.put_item(
            self.unique_identifier
                .encode(Tag::UniqueIdentifier, version)?,
        );
        if let Some(parameters) = &self.cryptographic_parameters {
            information.put_item(parameters.encode(Tag::CryptographicParameters, version)?);
        }
        Ok(information.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<KeyInformation> {
        let mut information = Reader::new(item, tag, version)?;
        let decoded = KeyInformation {
            unique_identifier: Identifier::decode(
                information.required(Tag::UniqueIdentifier)?,
                version,
            )?,
            cryptographic_parameters: information
                .optional(Tag::CryptographicParameters)
                .map(|item| {
                    CryptographicParameters::decode(item, Tag::CryptographicParameters, version)
                })
                .transpose()?,
        };
        information.finish()?;
        Ok(decoded)
    }
}

// --- Credential objects (KMIP 3.0) -------------------------------------------------

/// *Password Credential*: a password a server stores for a user, in the clear
/// or salted and hashed. KMIP 3.0.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Default)]
pub struct PasswordCredential {
    /// *Password*.
    pub password: Option<Secret<String>>,
    /// *Password Salt*.
    pub password_salt: Option<Vec<u8>>,
    /// *Password Salt Algorithm*.
    pub password_salt_algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// *Salted Password*.
    pub salted_password: Option<Secret<Vec<u8>>>,
    /// *Iteration Count*.
    pub iteration_count: Option<i32>,
}

made! { PasswordCredential }

impl Item for PasswordCredential {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut credential = Writer::new(tag, version)?;
        credential.put_optional(Tag::Password, optional_text(&self.password))?;
        credential.put_optional(Tag::PasswordSalt, optional_bytes(&self.password_salt))?;
        credential
            .put_optional_enumeration(Tag::PasswordSaltAlgorithm, self.password_salt_algorithm)?;
        credential.put_optional(Tag::SaltedPassword, optional_bytes(&self.salted_password))?;
        credential.put_optional(
            Tag::IterationCount,
            self.iteration_count.map(Value::Integer),
        )?;
        Ok(credential.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<PasswordCredential> {
        let mut credential = Reader::new(item, tag, version)?;
        let decoded = PasswordCredential {
            password: credential
                .optional(Tag::Password)
                .map(fields::text)
                .transpose()?,
            password_salt: credential
                .optional(Tag::PasswordSalt)
                .map(fields::bytes)
                .transpose()?,
            password_salt_algorithm: credential
                .optional(Tag::PasswordSaltAlgorithm)
                .map(fields::enumeration)
                .transpose()?,
            salted_password: credential
                .optional(Tag::SaltedPassword)
                .map(fields::bytes)
                .transpose()?,
            iteration_count: credential
                .optional(Tag::IterationCount)
                .map(fields::integer)
                .transpose()?,
        };
        credential.finish()?;
        Ok(decoded)
    }
}

impl fmt::Debug for PasswordCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordCredential")
            .field("password", &secret(&self.password))
            .field("password_salt", &secret(&self.password_salt))
            .field("password_salt_algorithm", &self.password_salt_algorithm)
            .field("salted_password", &secret(&self.salted_password))
            .field("iteration_count", &self.iteration_count)
            .finish()
    }
}

/// *Device Credential*: what identifies a device. KMIP 3.0.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceCredential {
    /// *Device Serial Number*.
    pub device_serial_number: Option<String>,
    /// *Device Identifier*.
    pub device_identifier: Option<String>,
    /// *Network Identifier*.
    pub network_identifier: Option<String>,
    /// *Machine Identifier*.
    pub machine_identifier: Option<String>,
    /// *Media Identifier*.
    pub media_identifier: Option<String>,
}

made! { DeviceCredential }

impl DeviceCredential {
    fn fields(&self) -> [(Tag, &Option<String>); 5] {
        [
            (Tag::DeviceSerialNumber, &self.device_serial_number),
            (Tag::DeviceIdentifier, &self.device_identifier),
            (Tag::NetworkIdentifier, &self.network_identifier),
            (Tag::MachineIdentifier, &self.machine_identifier),
            (Tag::MediaIdentifier, &self.media_identifier),
        ]
    }
}

impl Item for DeviceCredential {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut credential = Writer::new(tag, version)?;
        for (tag, value) in self.fields() {
            credential.put_optional(tag, optional_text(value))?;
        }
        Ok(credential.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<DeviceCredential> {
        let mut credential = Reader::new(item, tag, version)?;
        let mut text = |tag| credential.optional(tag).map(fields::text).transpose();
        let decoded = DeviceCredential {
            device_serial_number: text(Tag::DeviceSerialNumber)?,
            device_identifier: text(Tag::DeviceIdentifier)?,
            network_identifier: text(Tag::NetworkIdentifier)?,
            machine_identifier: text(Tag::MachineIdentifier)?,
            media_identifier: text(Tag::MediaIdentifier)?,
        };
        credential.finish()?;
        Ok(decoded)
    }
}

/// *One Time Password Credential*: the parameters of a one-time password
/// generator. KMIP 3.0.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct OtpCredential {
    /// *OTP Algorithm*.
    pub otp_algorithm: Enumerated<OtpAlgorithm>,
    /// *OTP Digest*.
    pub otp_digest: Option<Enumerated<CryptographicAlgorithm>>,
    /// *OTP Serial*.
    pub otp_serial: Option<String>,
    /// *OTP Seed*.
    pub otp_seed: Option<Secret<Vec<u8>>>,
    /// *OTP Interval*, in seconds.
    pub otp_interval: Option<u32>,
    /// *OTP Digits*.
    pub otp_digits: Option<i32>,
}

made! { OtpCredential { otp_algorithm: Enumerated<OtpAlgorithm>, } [otp_digest otp_serial otp_seed otp_interval otp_digits] [] }

impl Item for OtpCredential {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut credential = Writer::new(tag, version)?;
        credential.put_enumeration(Tag::OtpAlgorithm, self.otp_algorithm)?;
        credential.put_optional_enumeration(Tag::OtpDigest, self.otp_digest)?;
        credential.put_optional(Tag::OtpSerial, optional_text(&self.otp_serial))?;
        credential.put_optional(Tag::OtpSeed, optional_bytes(&self.otp_seed))?;
        credential.put_optional(Tag::OtpInterval, self.otp_interval.map(Value::Interval))?;
        credential.put_optional(Tag::OtpDigits, self.otp_digits.map(Value::Integer))?;
        Ok(credential.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<OtpCredential> {
        let mut credential = Reader::new(item, tag, version)?;
        let decoded = OtpCredential {
            otp_algorithm: fields::enumeration(credential.required(Tag::OtpAlgorithm)?)?,
            otp_digest: credential
                .optional(Tag::OtpDigest)
                .map(fields::enumeration)
                .transpose()?,
            otp_serial: credential
                .optional(Tag::OtpSerial)
                .map(fields::text)
                .transpose()?,
            otp_seed: credential
                .optional(Tag::OtpSeed)
                .map(fields::bytes)
                .transpose()?,
            otp_interval: credential
                .optional(Tag::OtpInterval)
                .map(fields::interval)
                .transpose()?,
            otp_digits: credential
                .optional(Tag::OtpDigits)
                .map(fields::integer)
                .transpose()?,
        };
        credential.finish()?;
        Ok(decoded)
    }
}

impl fmt::Debug for OtpCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpCredential")
            .field("otp_algorithm", &self.otp_algorithm)
            .field("otp_digest", &self.otp_digest)
            .field("otp_serial", &self.otp_serial)
            .field("otp_seed", &secret(&self.otp_seed))
            .field("otp_interval", &self.otp_interval)
            .field("otp_digits", &self.otp_digits)
            .finish()
    }
}

/// *Hashed Password Credential*: the two hashes a server compares a hashed
/// password credential against. KMIP 3.0.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct HashedPasswordCredential {
    /// *Hashing Algorithm*.
    pub hashing_algorithm: Option<Enumerated<HashingAlgorithm>>,
    /// *Hashed Username Password*: the hash of username then password.
    pub hashed_username_password: Secret<Vec<u8>>,
    /// *Hashed Password Username*: the hash of password then username.
    pub hashed_password_username: Secret<Vec<u8>>,
}

made! { HashedPasswordCredential { hashed_username_password: Secret<Vec<u8>>, hashed_password_username: Secret<Vec<u8>>, } [hashing_algorithm] [] }

impl Item for HashedPasswordCredential {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut credential = Writer::new(tag, version)?;
        credential.put_optional_enumeration(Tag::HashingAlgorithm, self.hashing_algorithm)?;
        credential.put(
            Tag::HashedUsernamePassword,
            bytes(&self.hashed_username_password),
        )?;
        credential.put(
            Tag::HashedPasswordUsername,
            bytes(&self.hashed_password_username),
        )?;
        Ok(credential.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<HashedPasswordCredential> {
        let mut credential = Reader::new(item, tag, version)?;
        let decoded = HashedPasswordCredential {
            hashing_algorithm: credential
                .optional(Tag::HashingAlgorithm)
                .map(fields::enumeration)
                .transpose()?,
            hashed_username_password: fields::bytes(
                credential.required(Tag::HashedUsernamePassword)?,
            )?,
            hashed_password_username: fields::bytes(
                credential.required(Tag::HashedPasswordUsername)?,
            )?,
        };
        credential.finish()?;
        Ok(decoded)
    }
}

impl fmt::Debug for HashedPasswordCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashedPasswordCredential")
            .field("hashing_algorithm", &self.hashing_algorithm)
            .field("hashed_username_password", &REDACTED)
            .field("hashed_password_username", &REDACTED)
            .finish()
    }
}
