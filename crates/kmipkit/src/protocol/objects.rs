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
use super::description::{Described, Form, Row, Table, versions, wire_name};
use super::fields::{self, Item, Reader, Result, Writer};
use super::layout::{
    Any, Attributes, BigInteger, ByteString, Enumerate, ExtensionEnumeration, Field, Integer,
    Interval, Optional, Required, Rest, SecretByteString, SecretOf, TextString, Typed, Untagged,
};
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
            /// The form of the object that is written with this tag, for the
            /// constants that describe a payload.
            pub(crate) const fn form(tag: Tag) -> Form {
                match tag {
                    $( Tag::$name => Form::structure(
                        wire_name::<Tag>(Tag::$name as usize),
                        <$value as Table>::ROWS,
                    )
                    .only(versions::<Tag>(Tag::$name as usize)), )*
                    _ => panic!("not the tag of a managed object"),
                }
            }

            /// The form of every object.
            pub(crate) const FORMS: &'static [Form] = &[$( ManagedObject::form(Tag::$name), )*];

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

structure! {
    /// *Certificate*.
    pub struct Certificate {
        /// *Certificate Type*.
        pub certificate_type: Enumerated<CertificateType> = Required<Enumerate<CertificateType>>[CertificateType],
        /// *Certificate Value*: the certificate, in the encoding of its type (DER
        /// for X.509).
        pub certificate_value: Vec<u8> = Required<ByteString>[CertificateValue],
    }
}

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

structure! {
    /// *Certificate Request*.
    pub struct CertificateRequest {
        /// *Certificate Request Type*.
        pub certificate_request_type: Enumerated<CertificateRequestType> = Required<Enumerate<CertificateRequestType>>[CertificateRequestType],
        /// *Certificate Request Value*.
        pub certificate_request_value: Vec<u8> = Required<ByteString>[CertificateRequestValue],
    }
}

structure! {
    /// *Opaque Object*.
    pub struct OpaqueObject {
        /// *Opaque Data Type*: the specification defines no values, only the
        /// extension range.
        pub opaque_data_type: u32 = Required<ExtensionEnumeration>[OpaqueDataType],
        /// *Opaque Data Value*.
        pub opaque_data_value: Secret<Vec<u8>> = Required<SecretByteString>[OpaqueDataValue],
    }
}

structure! {
    /// *PGP Key*.
    pub struct PgpKey {
        /// *PGP Key Version*.
        pub pgp_key_version: i32 = Required<Integer>[PgpKeyVersion],
        /// *Key Block*.
        pub key_block: KeyBlock = Required<Typed<KeyBlock>>[KeyBlock],
    }
}

structure! {
    /// *Secret Data*.
    pub struct SecretData {
        /// *Secret Data Type*.
        pub secret_data_type: Enumerated<SecretDataType> = Required<Enumerate<SecretDataType>>[SecretDataType],
        /// *Key Block*.
        pub key_block: KeyBlock = Required<Typed<KeyBlock>>[KeyBlock],
    }
}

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

structure! {
    /// *Split Key*.
    pub struct SplitKey {
        /// *Split Key Parts*: how many parts the key was split into.
        pub split_key_parts: i32 = Required<Integer>[SplitKeyParts],
        /// *Key Part Identifier*: which part this is.
        pub key_part_identifier: i32 = Required<Integer>[KeyPartIdentifier],
        /// *Split Key Threshold*: how many parts rebuild the key.
        pub split_key_threshold: i32 = Required<Integer>[SplitKeyThreshold],
        /// *Split Key Method*.
        pub split_key_method: Enumerated<SplitKeyMethod> = Required<Enumerate<SplitKeyMethod>>[SplitKeyMethod],
        /// *Prime Field Size*, a big integer; only for the methods that use one.
        pub prime_field_size: Option<Vec<u8>> = Optional<BigInteger>[PrimeFieldSize],
        /// *Key Block*.
        pub key_block: KeyBlock = Required<Typed<KeyBlock>>[KeyBlock],
    }
}

/// The fields of a key object, not those of the block: see `Item`.
impl Table for KeyBlock {
    const ROWS: &'static [Row] =
        &[table_line!(row ["*Key Block*."] Required<Typed<KeyBlock>>, KeyBlock)];
}

impl Described for KeyBlock {
    const FORMS: &'static [Form] = &[Form::structure(
        wire_name::<Tag>(Tag::KeyBlock as usize),
        &[
            table_line!(row ["*Key Format Type*: how the key material is laid out."] Required<Enumerate<KeyFormatType>>, KeyFormatType),
            table_line!(row ["*Key Compression Type*, for elliptic curve public keys."] Optional<Enumerate<KeyCompressionType>>, KeyCompressionType),
            Row {
                forms: KeyValue::FORMS,
                ..table_line!(row ["*Key Value*. A server omits it when it returns only the description of a key."] Optional<Any>, KeyValue)
            },
            table_line!(row ["*Cryptographic Algorithm*."] Optional<Enumerate<CryptographicAlgorithm>>, CryptographicAlgorithm),
            table_line!(row ["*Cryptographic Length*, in bits."] Optional<Integer>, CryptographicLength),
            table_line!(row ["*Key Wrapping Data*: present if, and only if, the key is wrapped."] Optional<Typed<KeyWrappingData>>, KeyWrappingData),
        ],
    )];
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

impl Described for KeyValue {
    const FORMS: &'static [Form] = &[
        Form::structure(
            wire_name::<Tag>(Tag::KeyValue as usize),
            &[
                Row {
                    forms: KeyMaterial::FORMS,
                    ..table_line!(row ["*Key Material*: the key. The *Key Format Type* says its form: a Byte String, or the structure with its name."] Required<Any>, KeyMaterial)
                },
                table_line!(row ["*Attributes* that travel with the key; usually none."] Optional<Attributes>, Attributes),
            ],
        ),
        Form::plain(ItemType::ByteString).secret(),
    ];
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

/// Declares [`KeyMaterial`] from a table for each layout: the variant, which
/// has the name of its *Key Format Type*, and its fields, as in the tables of
/// [`layout`](super::layout).
macro_rules! key_material {
    ($(
        $(#[$meta:meta])*
        $layout:ident {
            $( $(#[doc = $doc:literal])* $field:ident: $value:ty = $kind:ty [$tag:ident], )*
        },
    )*) => {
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
            $(
                $(#[$meta])*
                $layout { $( $(#[doc = $doc])* $field: $value, )* },
            )*
            /// The fields of a structure in a format this library has no layout for
            /// (a vendor format), kept as received.
            Other(Vec<Ttlv>),
        }

        impl Described for KeyMaterial {
            const FORMS: &'static [Form] = &[
                Form::plain(ItemType::ByteString).secret(),
                $( Form::structure(
                    wire_name::<KeyFormatType>(KeyFormatType::$layout as usize),
                    &[$( table_line!(row [$($doc)*] $kind, $tag), )*],
                )
                .only(versions::<KeyFormatType>(KeyFormatType::$layout as usize)), )*
            ];
        }

        impl KeyMaterial {
            /// The *Key Format Type* this layout belongs to, if it is tied to one.
            pub fn format(&self) -> Option<KeyFormatType> {
                match self {
                    KeyMaterial::Bytes(_) | KeyMaterial::Other(_) => None,
                    $( KeyMaterial::$layout { .. } => Some(KeyFormatType::$layout), )*
                }
            }

            /// Writes the fields of a layout.
            fn put(&self, material: &mut Writer) -> Result<()> {
                match self {
                    KeyMaterial::Bytes(_) => {}
                    KeyMaterial::Other(items) => <Rest as Untagged>::put(material, items)?,
                    $( KeyMaterial::$layout { $( $field, )* } => {
                        $( <$kind as Field>::put(material, Tag::$tag, $field)?; )*
                    } )*
                }
                Ok(())
            }

            /// Reads the fields of the layout of `format`; `None` if its
            /// material is a Byte String.
            fn take(material: &mut Reader<'_>, format: KeyFormatType) -> Result<Option<Self>> {
                Ok(match format {
                    $( KeyFormatType::$layout => Some(KeyMaterial::$layout {
                        $( $field: <$kind as Field>::take(material, Tag::$tag)?, )*
                    }), )*
                    // The compiler asks for the line of a format that is added.
                    KeyFormatType::Raw
                    | KeyFormatType::Opaque
                    | KeyFormatType::Pkcs1
                    | KeyFormatType::Pkcs8
                    | KeyFormatType::X509
                    | KeyFormatType::ECPrivateKey
                    | KeyFormatType::Pkcs12
                    | KeyFormatType::Pkcs10 => None,
                })
            }
        }

        /// Whether the key material of `format` may be a Byte String: that of the
        /// *Transparent* formats and of *Seed Private Key* is a structure, and that
        /// of a vendor's either.
        fn may_be_bytes(format: Enumerated<KeyFormatType>) -> bool {
            !matches!(format.known(), Some($( KeyFormatType::$layout )|*))
        }
    };
}

key_material! {
    /// *Transparent Symmetric Key*.
    TransparentSymmetricKey {
        /// *Key*.
        key: Secret<Vec<u8>> = Required<SecretByteString>[Key],
    },
    /// *Transparent DSA Private Key*.
    TransparentDsaPrivateKey {
        /// *P*.
        p: Vec<u8> = Required<BigInteger>[P],
        /// *Q*.
        q: Vec<u8> = Required<BigInteger>[Q],
        /// *G*.
        g: Vec<u8> = Required<BigInteger>[G],
        /// *X*.
        x: Secret<Vec<u8>> = Required<SecretOf<BigInteger>>[X],
    },
    /// *Transparent DSA Public Key*.
    TransparentDsaPublicKey {
        /// *P*.
        p: Vec<u8> = Required<BigInteger>[P],
        /// *Q*.
        q: Vec<u8> = Required<BigInteger>[Q],
        /// *G*.
        g: Vec<u8> = Required<BigInteger>[G],
        /// *Y*.
        y: Vec<u8> = Required<BigInteger>[Y],
    },
    /// *Transparent RSA Private Key*.
    TransparentRsaPrivateKey {
        /// *Modulus*.
        modulus: Vec<u8> = Required<BigInteger>[Modulus],
        /// *Private Exponent*.
        private_exponent: Option<Secret<Vec<u8>>> = Optional<SecretOf<BigInteger>>[PrivateExponent],
        /// *Public Exponent*.
        public_exponent: Option<Vec<u8>> = Optional<BigInteger>[PublicExponent],
        /// *P*.
        p: Option<Secret<Vec<u8>>> = Optional<SecretOf<BigInteger>>[P],
        /// *Q*.
        q: Option<Secret<Vec<u8>>> = Optional<SecretOf<BigInteger>>[Q],
        /// *Prime Exponent P*.
        prime_exponent_p: Option<Secret<Vec<u8>>> = Optional<SecretOf<BigInteger>>[PrimeExponentP],
        /// *Prime Exponent Q*.
        prime_exponent_q: Option<Secret<Vec<u8>>> = Optional<SecretOf<BigInteger>>[PrimeExponentQ],
        /// *CRT Coefficient*.
        crt_coefficient: Option<Secret<Vec<u8>>> = Optional<SecretOf<BigInteger>>[CrtCoefficient],
    },
    /// *Transparent RSA Public Key*.
    TransparentRsaPublicKey {
        /// *Modulus*.
        modulus: Vec<u8> = Required<BigInteger>[Modulus],
        /// *Public Exponent*.
        public_exponent: Vec<u8> = Required<BigInteger>[PublicExponent],
    },
    /// *Transparent DH Private Key*.
    TransparentDhPrivateKey {
        /// *P*.
        p: Vec<u8> = Required<BigInteger>[P],
        /// *Q*.
        q: Option<Vec<u8>> = Optional<BigInteger>[Q],
        /// *G*.
        g: Vec<u8> = Required<BigInteger>[G],
        /// *J*.
        j: Option<Vec<u8>> = Optional<BigInteger>[J],
        /// *X*.
        x: Secret<Vec<u8>> = Required<SecretOf<BigInteger>>[X],
    },
    /// *Transparent DH Public Key*.
    TransparentDhPublicKey {
        /// *P*.
        p: Vec<u8> = Required<BigInteger>[P],
        /// *Q*.
        q: Option<Vec<u8>> = Optional<BigInteger>[Q],
        /// *G*.
        g: Vec<u8> = Required<BigInteger>[G],
        /// *J*.
        j: Option<Vec<u8>> = Optional<BigInteger>[J],
        /// *Y*.
        y: Vec<u8> = Required<BigInteger>[Y],
    },
    /// *Transparent EC Private Key*.
    TransparentEcPrivateKey {
        /// *Recommended Curve*.
        recommended_curve: Enumerated<RecommendedCurve> = Required<Enumerate<RecommendedCurve>>[RecommendedCurve],
        /// *D*.
        d: Secret<Vec<u8>> = Required<SecretOf<BigInteger>>[D],
    },
    /// *Transparent EC Public Key*.
    TransparentEcPublicKey {
        /// *Recommended Curve*.
        recommended_curve: Enumerated<RecommendedCurve> = Required<Enumerate<RecommendedCurve>>[RecommendedCurve],
        /// *Q String*: the public point, as a Byte String.
        q_string: Vec<u8> = Required<ByteString>[QString],
    },
    /// *Seed Private Key*: the seed a private key is derived from, the
    /// expanded key, or both. KMIP 3.0.
    SeedPrivateKey {
        /// *Seed*.
        seed: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[Seed],
        /// *Key*.
        key: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[Key],
    },
}

impl KeyMaterial {
    fn encode(&self, format: Enumerated<KeyFormatType>, version: Version) -> Result<Ttlv> {
        if let Some(own) = self.format()
            && format != own
        {
            return Err(Error::Invalid {
                tag: Tag::KeyMaterial.into(),
                reason: format!("{} material in a key block of format {format}", own.name()),
            });
        }
        let mut material = Writer::new(Tag::KeyMaterial, version)?;
        if let KeyMaterial::Bytes(value) = self {
            if !may_be_bytes(format) {
                return Err(Error::Invalid {
                    tag: Tag::KeyMaterial.into(),
                    reason: format!("bytes in a key block of format {format}, a structure"),
                });
            }
            return fields::item(Tag::KeyMaterial, bytes(value), version);
        }
        self.put(&mut material)?;
        Ok(material.finish())
    }

    fn decode(item: &Ttlv, format: Enumerated<KeyFormatType>, version: Version) -> Result<Self> {
        if matches!(item.value, Value::ByteString(_)) && may_be_bytes(format) {
            return fields::bytes(item).map(KeyMaterial::Bytes);
        }
        let mut material = Reader::new(item, Tag::KeyMaterial, version)?;
        let Some(format) = format.known() else {
            return Ok(KeyMaterial::Other(fields::structure(item)?.to_vec()));
        };
        let Some(decoded) = KeyMaterial::take(&mut material, format)? else {
            return Err(fields::wrong_type(item, ItemType::ByteString));
        };
        material.finish()?;
        Ok(decoded)
    }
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

structure! {
    /// *Key Wrapping Data*: how a wrapped key value was wrapped.
    pub struct KeyWrappingData {
        /// *Wrapping Method*.
        pub wrapping_method: Enumerated<WrappingMethod> = Required<Enumerate<WrappingMethod>>[WrappingMethod],
        /// *Encryption Key Information*: the key that encrypted the key value.
        pub encryption_key_information: Option<KeyInformation> = Optional<Typed<KeyInformation>>[EncryptionKeyInformation],
        /// *MAC/Signature Key Information*: the key that MACed or signed it.
        pub mac_signature_key_information: Option<KeyInformation> = Optional<Typed<KeyInformation>>[MacSignatureKeyInformation],
        /// *MAC/Signature* of the key value.
        pub mac_signature: Option<Vec<u8>> = Optional<ByteString>[MacSignature],
        /// *IV/Counter/Nonce*, if the wrapping method needs one.
        pub iv_counter_nonce: Option<Vec<u8>> = Optional<ByteString>[IvCounterNonce],
        /// *Encoding Option*: how the key value was encoded before wrapping
        /// (TTLV if absent).
        pub encoding_option: Option<Enumerated<EncodingOption>> = Optional<Enumerate<EncodingOption>>[EncodingOption],
    }
}

structure! {
    /// *Encryption Key Information* and *MAC/Signature Key Information*: a key
    /// and the parameters to use it with.
    pub struct KeyInformation as "KeyInformation" {
        /// *Unique Identifier* of the key.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Cryptographic Parameters*.
        pub cryptographic_parameters: Option<CryptographicParameters> = Optional<Typed<CryptographicParameters>>[CryptographicParameters],
    }
}

// --- Credential objects (KMIP 3.0) -------------------------------------------------

structure! {
    /// *Password Credential*: a password a server stores for a user, in the clear
    /// or salted and hashed. KMIP 3.0.
    pub struct PasswordCredential without Debug {
        /// *Password*.
        pub password: Option<Secret<String>> = Optional<SecretOf<TextString>>[Password],
        /// *Password Salt*.
        pub password_salt: Option<Vec<u8>> = Optional<ByteString>[PasswordSalt],
        /// *Password Salt Algorithm*.
        pub password_salt_algorithm: Option<Enumerated<CryptographicAlgorithm>> = Optional<Enumerate<CryptographicAlgorithm>>[PasswordSaltAlgorithm],
        /// *Salted Password*.
        pub salted_password: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[SaltedPassword],
        /// *Iteration Count*.
        pub iteration_count: Option<i32> = Optional<Integer>[IterationCount],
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

structure! {
    /// *Device Credential*: what identifies a device. KMIP 3.0.
    #[derive(Default)]
    pub struct DeviceCredential {
        /// *Device Serial Number*.
        pub device_serial_number: Option<String> = Optional<TextString>[DeviceSerialNumber],
        /// *Device Identifier*.
        pub device_identifier: Option<String> = Optional<TextString>[DeviceIdentifier],
        /// *Network Identifier*.
        pub network_identifier: Option<String> = Optional<TextString>[NetworkIdentifier],
        /// *Machine Identifier*.
        pub machine_identifier: Option<String> = Optional<TextString>[MachineIdentifier],
        /// *Media Identifier*.
        pub media_identifier: Option<String> = Optional<TextString>[MediaIdentifier],
    }
}

structure! {
    /// *One Time Password Credential*: the parameters of a one-time password
    /// generator. KMIP 3.0.
    pub struct OtpCredential without Debug {
        /// *OTP Algorithm*.
        pub otp_algorithm: Enumerated<OtpAlgorithm> = Required<Enumerate<OtpAlgorithm>>[OtpAlgorithm],
        /// *OTP Digest*.
        pub otp_digest: Option<Enumerated<CryptographicAlgorithm>> = Optional<Enumerate<CryptographicAlgorithm>>[OtpDigest],
        /// *OTP Serial*.
        pub otp_serial: Option<String> = Optional<TextString>[OtpSerial],
        /// *OTP Seed*.
        pub otp_seed: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[OtpSeed],
        /// *OTP Interval*, in seconds.
        pub otp_interval: Option<u32> = Optional<Interval>[OtpInterval],
        /// *OTP Digits*.
        pub otp_digits: Option<i32> = Optional<Integer>[OtpDigits],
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

structure! {
    /// *Hashed Password Credential*: the two hashes a server compares a hashed
    /// password credential against. KMIP 3.0.
    pub struct HashedPasswordCredential without Debug {
        /// *Hashing Algorithm*.
        pub hashing_algorithm: Option<Enumerated<HashingAlgorithm>> = Optional<Enumerate<HashingAlgorithm>>[HashingAlgorithm],
        /// *Hashed Username Password*: the hash of username then password.
        pub hashed_username_password: Secret<Vec<u8>> = Required<SecretByteString>[HashedUsernamePassword],
        /// *Hashed Password Username*: the hash of password then username.
        pub hashed_password_username: Secret<Vec<u8>> = Required<SecretByteString>[HashedPasswordUsername],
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
