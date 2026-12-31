//! The structures of KMIP that `kmipkit` has as a variant of an enumeration
//! or as an enumeration inside another, as structures of their own: C has no
//! enumerations with fields. Each converts to the type of `kmipkit` and is
//! written and read by it, so nothing of the protocol is said here.
//!
//! `cargo xtask ffi` reads the fields of these structures, as it reads those
//! of `kmipkit::protocol`, to generate `kmip_key_block`,
//! `kmip_transparent_rsa_private_key`, `kmip_credential_device`...

use kmipkit::protocol::attributes::{self, Attribute};
use kmipkit::protocol::credential::{Credential, Nonce, Ticket};
use kmipkit::protocol::objects::{self, KeyMaterial, KeyValue, KeyWrappingData};
use kmipkit::protocol::{Enumerated, Error, Item, as_received};
use kmipkit::spec::{
    AttestationType, CertificateType, CryptographicAlgorithm, HashingAlgorithm, KeyCompressionType,
    KeyFormatType, RecommendedCurve, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Secret, Version};

use crate::convert::in_any_version;

type Result<T> = std::result::Result<T, Error>;

/// *Key Block*: a key with what is needed to use it. The key is one of
/// three: `key_material` (bytes: Raw, Opaque, PKCS#1, PKCS#8, X.509...),
/// `key_material_structure` (the *Transparent* formats, *Seed Private Key*
/// and those of a vendor that are a structure) or `wrapped_key_value`.
/// None of them: a server that returns only the description of a key.
#[derive(Debug, Clone)]
pub struct KeyBlock {
    /// *Key Format Type*: how the key material is laid out.
    pub key_format_type: Enumerated<KeyFormatType>,
    /// *Key Compression Type*, for elliptic curve public keys.
    pub key_compression_type: Option<Enumerated<KeyCompressionType>>,
    /// *Key Material* in the clear, in a format that is bytes.
    pub key_material: Option<Secret<Vec<u8>>>,
    /// *Key Material* in the clear, in a format that is a structure:
    /// *Transparent RSA Private Key* and the others have a type of their
    /// own, which gives this item and is read from it.
    pub key_material_structure: Option<Ttlv>,
    /// *Attributes* that travel with a key in the clear; usually none.
    pub attributes: Vec<Attribute>,
    /// The whole *Key Value* of a wrapped key: bytes only the holder of the
    /// wrapping key can read. `key_wrapping_data` says how it was wrapped.
    pub wrapped_key_value: Option<Secret<Vec<u8>>>,
    /// *Cryptographic Algorithm*.
    pub cryptographic_algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// *Cryptographic Length*, in bits.
    pub cryptographic_length: Option<i32>,
    /// *Key Wrapping Data*: present if, and only if, the key is wrapped.
    pub key_wrapping_data: Option<KeyWrappingData>,
}

fn invalid(tag: Tag, reason: &str) -> Error {
    Error::Invalid {
        tag: tag.into(),
        reason: reason.into(),
    }
}

/// A key block with nothing but a format and a material: the material alone
/// is written and read as part of one, since its format says its fields.
fn block_of(key_format_type: Enumerated<KeyFormatType>, key_value: KeyValue) -> objects::KeyBlock {
    objects::KeyBlock::new(key_format_type, Vec::new())
        .with(|block| block.key_value = Some(key_value))
}

/// The *Key Material* item of `material`.
fn material_item(
    format: Enumerated<KeyFormatType>,
    material: &KeyMaterial,
    version: Version,
) -> Result<Ttlv> {
    let block = block_of(
        format,
        KeyValue::Plain {
            key_material: material.clone(),
            attributes: Vec::new(),
        },
    );
    let block = block.encode(Tag::KeyBlock, version)?;
    let key_value = block.child(Tag::KeyValue);
    let item = key_value.and_then(|value| value.child(Tag::KeyMaterial));
    item.cloned()
        .ok_or_else(|| invalid(Tag::KeyMaterial, "the key block has none"))
}

/// The material a *Key Material* item of `format` holds.
fn material_of(
    format: Enumerated<KeyFormatType>,
    item: &Ttlv,
    version: Version,
) -> Result<KeyMaterial> {
    if item.tag != Tag::KeyMaterial {
        return Err(Error::WrongTag {
            expected: Tag::KeyMaterial,
            found: item.tag,
        });
    }
    let block = Ttlv::new(
        Tag::KeyBlock,
        Value::Structure(vec![
            Ttlv::new(Tag::KeyFormatType, Value::Enumeration(format.value())),
            Ttlv::new(Tag::KeyValue, Value::Structure(vec![item.clone()])),
        ]),
    );
    match objects::KeyBlock::decode(&block, Tag::KeyBlock, version)?.key_value {
        Some(KeyValue::Plain { key_material, .. }) => Ok(key_material),
        _ => Err(invalid(Tag::KeyMaterial, "it is not one in the clear")),
    }
}

impl TryFrom<KeyBlock> for objects::KeyBlock {
    type Error = Error;

    fn try_from(block: KeyBlock) -> Result<objects::KeyBlock> {
        let given = [
            block.key_material.is_some(),
            block.key_material_structure.is_some(),
            block.wrapped_key_value.is_some(),
        ];
        if given.iter().filter(|given| **given).count() > 1 {
            return Err(invalid(
                Tag::KeyBlock,
                "it takes one of key material, a structure of key material and a wrapped key value",
            ));
        }
        let plain = |key_material| KeyValue::Plain {
            key_material,
            attributes: block.attributes.clone(),
        };
        let key_value = if let Some(bytes) = block.key_material {
            Some(plain(KeyMaterial::Bytes(bytes)))
        } else if let Some(item) = &block.key_material_structure {
            let read = |version| material_of(block.key_format_type, item, version);
            Some(plain(in_any_version(read)?))
        } else if !block.attributes.is_empty() {
            return Err(invalid(
                Tag::KeyBlock,
                "only a key in the clear has attributes in its key block",
            ));
        } else {
            block.wrapped_key_value.map(KeyValue::Wrapped)
        };
        let made = objects::KeyBlock::new(block.key_format_type, Vec::new());
        Ok(made.with(|made| {
            made.key_compression_type = block.key_compression_type;
            made.key_value = key_value;
            made.cryptographic_algorithm = block.cryptographic_algorithm;
            made.cryptographic_length = block.cryptographic_length;
            made.key_wrapping_data = block.key_wrapping_data;
        }))
    }
}

impl TryFrom<objects::KeyBlock> for KeyBlock {
    type Error = Error;

    fn try_from(block: objects::KeyBlock) -> Result<KeyBlock> {
        let mut key_material = None;
        let mut key_material_structure = None;
        let mut wrapped_key_value = None;
        let mut with_the_key = Vec::new();
        match block.key_value {
            None => {}
            Some(KeyValue::Wrapped(bytes)) => wrapped_key_value = Some(bytes),
            Some(KeyValue::Plain {
                key_material: material,
                attributes,
            }) => {
                with_the_key = attributes;
                match material {
                    KeyMaterial::Bytes(bytes) => key_material = Some(bytes),
                    material => {
                        let write = |version| {
                            as_received(|| material_item(block.key_format_type, &material, version))
                        };
                        key_material_structure = Some(in_any_version(write)?);
                    }
                }
            }
        }
        Ok(KeyBlock {
            key_format_type: block.key_format_type,
            key_compression_type: block.key_compression_type,
            key_material,
            key_material_structure,
            attributes: with_the_key,
            wrapped_key_value,
            cryptographic_algorithm: block.cryptographic_algorithm,
            cryptographic_length: block.cryptographic_length,
            key_wrapping_data: block.key_wrapping_data,
        })
    }
}

impl Item for KeyBlock {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        objects::KeyBlock::try_from(self.clone())?.encode(tag, version)
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<KeyBlock> {
        objects::KeyBlock::decode(item, tag, version)?.try_into()
    }
}

/// Declares the objects that are a *Key Block* and nothing else.
macro_rules! keys {
    ($( $(#[$doc:meta])* pub struct $name:ident {
        $(#[$field_doc:meta])* pub key_block: KeyBlock,
    } )*) => { $(
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name {
            $(#[$field_doc])*
            pub key_block: objects::KeyBlock,
        }

        impl Item for $name {
            fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
                self.key_block.encode(tag, version)
            }

            fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<$name> {
                let key_block = objects::KeyBlock::decode(item, tag, version)?;
                Ok($name { key_block })
            }
        }
    )* };
}

keys! {
    /// *Symmetric Key*.
    pub struct SymmetricKey {
        /// *Key Block*.
        pub key_block: KeyBlock,
    }

    /// *Private Key*: the private half of an asymmetric key pair.
    pub struct PrivateKey {
        /// *Key Block*.
        pub key_block: KeyBlock,
    }

    /// *Public Key*: the public half of an asymmetric key pair.
    pub struct PublicKey {
        /// *Key Block*.
        pub key_block: KeyBlock,
    }
}

/// Says which function of `kmipkit` makes the value of a structure, and of which
/// of its fields.
macro_rules! made_by {
    ($( $name:ident => $of:ident::$function:ident($( $field:ident ),*); )*) => { $(
        impl From<$name> for $of {
            fn from(own: $name) -> $of {
                $of::$function($( own.$field ),*)
            }
        }
    )* };
}

made_by! {
    TransparentSymmetricKey => KeyMaterial::transparent_symmetric_key(key);
    TransparentDsaPrivateKey => KeyMaterial::transparent_dsa_private_key(p, q, g, x);
    TransparentDsaPublicKey => KeyMaterial::transparent_dsa_public_key(p, q, g, y);
    TransparentRsaPrivateKey => KeyMaterial::transparent_rsa_private_key(
        modulus, private_exponent, public_exponent, p, q, prime_exponent_p, prime_exponent_q,
        crt_coefficient
    );
    TransparentRsaPublicKey => KeyMaterial::transparent_rsa_public_key(modulus, public_exponent);
    TransparentDhPrivateKey => KeyMaterial::transparent_dh_private_key(p, q, g, j, x);
    TransparentDhPublicKey => KeyMaterial::transparent_dh_public_key(p, q, g, j, y);
    TransparentEcPrivateKey => KeyMaterial::transparent_ec_private_key(recommended_curve, d);
    TransparentEcPublicKey => KeyMaterial::transparent_ec_public_key(recommended_curve, q_string);
    SeedPrivateKey => KeyMaterial::seed_private_key(seed, key);
    CredentialUsernameAndPassword => Credential::username_and_password(username, password);
    CredentialDevice => Credential::device(
        device_serial_number, password, device_identifier, network_identifier,
        machine_identifier, media_identifier
    );
    CredentialAttestation => Credential::attestation(
        nonce, attestation_type, attestation_measurement, attestation_assertion
    );
    CredentialOneTimePassword => Credential::one_time_password(
        username, password, one_time_password
    );
    CredentialHashedPassword => Credential::hashed_password(
        username, timestamp, hashing_algorithm, hashed_password
    );
}

/// Declares the layouts of *Key Material* that are a structure: the variant
/// of [`KeyMaterial`] and the *Key Format Type* have the same name.
macro_rules! materials {
    ($( $(#[$doc:meta])* pub struct $name:ident {
        $( $(#[$field_doc:meta])* pub $field:ident: $value:ty, )*
    } )*) => { $(
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name {
            $( $(#[$field_doc])* pub $field: $value, )*
        }

        impl Item for $name {
            fn encode(&self, _tag: Tag, version: Version) -> Result<Ttlv> {
                let material = KeyMaterial::from(self.clone());
                material_item(KeyFormatType::$name.into(), &material, version)
            }

            fn decode(item: &Ttlv, _tag: Tag, version: Version) -> Result<$name> {
                match material_of(KeyFormatType::$name.into(), item, version)? {
                    KeyMaterial::$name { $( $field, )* .. } => Ok($name { $( $field, )* }),
                    _ => Err(invalid(Tag::KeyMaterial, "it is of another format")),
                }
            }
        }
    )* };
}

materials! {
    /// *Transparent Symmetric Key*, a *Key Material*.
    pub struct TransparentSymmetricKey {
        /// *Key*.
        pub key: Secret<Vec<u8>>,
    }

    /// *Transparent DSA Private Key*, a *Key Material*. Its numbers are
    /// big-endian bytes in two's complement.
    pub struct TransparentDsaPrivateKey {
        /// *P*.
        pub p: Vec<u8>,
        /// *Q*.
        pub q: Vec<u8>,
        /// *G*.
        pub g: Vec<u8>,
        /// *X*.
        pub x: Secret<Vec<u8>>,
    }

    /// *Transparent DSA Public Key*, a *Key Material*. Its numbers are
    /// big-endian bytes in two's complement.
    pub struct TransparentDsaPublicKey {
        /// *P*.
        pub p: Vec<u8>,
        /// *Q*.
        pub q: Vec<u8>,
        /// *G*.
        pub g: Vec<u8>,
        /// *Y*.
        pub y: Vec<u8>,
    }

    /// *Transparent RSA Private Key*, a *Key Material*. Its numbers are
    /// big-endian bytes in two's complement.
    pub struct TransparentRsaPrivateKey {
        /// *Modulus*.
        pub modulus: Vec<u8>,
        /// *Private Exponent*.
        pub private_exponent: Option<Secret<Vec<u8>>>,
        /// *Public Exponent*.
        pub public_exponent: Option<Vec<u8>>,
        /// *P*.
        pub p: Option<Secret<Vec<u8>>>,
        /// *Q*.
        pub q: Option<Secret<Vec<u8>>>,
        /// *Prime Exponent P*.
        pub prime_exponent_p: Option<Secret<Vec<u8>>>,
        /// *Prime Exponent Q*.
        pub prime_exponent_q: Option<Secret<Vec<u8>>>,
        /// *CRT Coefficient*.
        pub crt_coefficient: Option<Secret<Vec<u8>>>,
    }

    /// *Transparent RSA Public Key*, a *Key Material*. Its numbers are
    /// big-endian bytes in two's complement.
    pub struct TransparentRsaPublicKey {
        /// *Modulus*.
        pub modulus: Vec<u8>,
        /// *Public Exponent*.
        pub public_exponent: Vec<u8>,
    }

    /// *Transparent DH Private Key*, a *Key Material*. Its numbers are
    /// big-endian bytes in two's complement.
    pub struct TransparentDhPrivateKey {
        /// *P*.
        pub p: Vec<u8>,
        /// *Q*.
        pub q: Option<Vec<u8>>,
        /// *G*.
        pub g: Vec<u8>,
        /// *J*.
        pub j: Option<Vec<u8>>,
        /// *X*.
        pub x: Secret<Vec<u8>>,
    }

    /// *Transparent DH Public Key*, a *Key Material*. Its numbers are
    /// big-endian bytes in two's complement.
    pub struct TransparentDhPublicKey {
        /// *P*.
        pub p: Vec<u8>,
        /// *Q*.
        pub q: Option<Vec<u8>>,
        /// *G*.
        pub g: Vec<u8>,
        /// *J*.
        pub j: Option<Vec<u8>>,
        /// *Y*.
        pub y: Vec<u8>,
    }

    /// *Transparent EC Private Key*, a *Key Material*.
    pub struct TransparentEcPrivateKey {
        /// *Recommended Curve*.
        pub recommended_curve: Enumerated<RecommendedCurve>,
        /// *D*, big-endian bytes in two's complement.
        pub d: Secret<Vec<u8>>,
    }

    /// *Transparent EC Public Key*, a *Key Material*.
    pub struct TransparentEcPublicKey {
        /// *Recommended Curve*.
        pub recommended_curve: Enumerated<RecommendedCurve>,
        /// *Q String*: the public point, as a Byte String.
        pub q_string: Vec<u8>,
    }

    /// *Seed Private Key*, a *Key Material*: the seed a private key is
    /// derived from, the expanded key, or both. KMIP 3.0.
    pub struct SeedPrivateKey {
        /// *Seed*.
        pub seed: Option<Secret<Vec<u8>>>,
        /// *Key*.
        pub key: Option<Secret<Vec<u8>>>,
    }
}

/// Declares the credentials: the variant of [`Credential`] each is.
macro_rules! credentials {
    ($( $(#[$doc:meta])* pub struct $name:ident {
        $( $(#[$field_doc:meta])* pub $field:ident: $value:ty, )*
    } = $variant:ident; )*) => { $(
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name {
            $( $(#[$field_doc])* pub $field: $value, )*
        }

        impl Item for $name {
            fn encode(&self, _tag: Tag, version: Version) -> Result<Ttlv> {
                Credential::from(self.clone()).encode(version)
            }

            fn decode(item: &Ttlv, _tag: Tag, version: Version) -> Result<$name> {
                match Credential::decode(item, version)? {
                    Credential::$variant { $( $field, )* .. } => Ok($name { $( $field, )* }),
                    _ => Err(invalid(Tag::CredentialType, "the credential is of another type")),
                }
            }
        }
    )* };
}

credentials! {
    /// A *Credential* of type *Username and Password*.
    pub struct CredentialUsernameAndPassword {
        /// *Username*.
        pub username: String,
        /// *Password*.
        pub password: Option<Secret<String>>,
    } = UsernameAndPassword;

    /// A *Credential* of type *Device*: identifies a device rather than a
    /// person.
    pub struct CredentialDevice {
        /// *Device Serial Number*.
        pub device_serial_number: Option<String>,
        /// *Password*.
        pub password: Option<Secret<String>>,
        /// *Device Identifier*.
        pub device_identifier: Option<String>,
        /// *Network Identifier*.
        pub network_identifier: Option<String>,
        /// *Machine Identifier*.
        pub machine_identifier: Option<String>,
        /// *Media Identifier*.
        pub media_identifier: Option<String>,
    } = Device;

    /// A *Credential* of type *Attestation*: proof of the state of the
    /// client's platform.
    pub struct CredentialAttestation {
        /// The *Nonce* received from the server.
        pub nonce: Nonce,
        /// *Attestation Type*.
        pub attestation_type: Enumerated<AttestationType>,
        /// *Attestation Measurement*.
        pub attestation_measurement: Option<Vec<u8>>,
        /// *Attestation Assertion*.
        pub attestation_assertion: Option<Vec<u8>>,
    } = Attestation;

    /// A *Credential* of type *One Time Password*.
    pub struct CredentialOneTimePassword {
        /// *Username*.
        pub username: String,
        /// *Password*.
        pub password: Option<Secret<String>>,
        /// *One Time Password*.
        pub one_time_password: Secret<String>,
    } = OneTimePassword;

    /// A *Credential* of type *Hashed Password*.
    pub struct CredentialHashedPassword {
        /// *Username*.
        pub username: String,
        /// *Timestamp*, in microseconds since the Unix epoch.
        pub timestamp: i64,
        /// *Hashing Algorithm*; SHA-256 if absent.
        pub hashing_algorithm: Option<Enumerated<HashingAlgorithm>>,
        /// *Hashed Password*.
        pub hashed_password: Secret<Vec<u8>>,
    } = HashedPassword;
}

/// Declares the credentials whose value is a structure `kmipkit` has: the
/// variant of [`Credential`] and that structure.
macro_rules! credentials_of {
    ($( $(#[$doc:meta])* pub struct $name:ident {
        $( $(#[$field_doc:meta])* pub $field:ident: $value:ty, )*
    } = $variant:ident($inner:ident::$make:ident($($needed:ident),*)); )*) => { $(
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name {
            $( $(#[$field_doc])* pub $field: $value, )*
        }

        impl Item for $name {
            fn encode(&self, _tag: Tag, version: Version) -> Result<Ttlv> {
                let $name { $( $field, )* } = self.clone();
                let mut made = objects::$inner::$make($( $needed.clone() ),*);
                $( made.$field = $field; )*
                Credential::$variant(made).encode(version)
            }

            fn decode(item: &Ttlv, _tag: Tag, version: Version) -> Result<$name> {
                match Credential::decode(item, version)? {
                    Credential::$variant(objects::$inner { $( $field, )* .. }) => {
                        Ok($name { $( $field, )* })
                    }
                    _ => Err(invalid(
                        Tag::CredentialType,
                        "the credential is of another type, or its value has other fields",
                    )),
                }
            }
        }
    )* };
}

credentials_of! {
    /// A *Credential* of type *Password*: a password alone, in the clear or
    /// salted; one of the two is required. KMIP 3.0, which names the type and
    /// gives its value no layout: these are the fields of the *Password
    /// Credential* object.
    pub struct CredentialPassword {
        /// *Password*.
        pub password: Option<Secret<String>>,
        /// *Password Salt*.
        pub password_salt: Option<Vec<u8>>,
        /// *Password Salt Algorithm*.
        pub password_salt_algorithm: Option<Enumerated<CryptographicAlgorithm>>,
        /// *Salted Password*.
        pub salted_password: Option<Secret<Vec<u8>>>,
        /// *Iteration Count*; 100 if absent.
        pub iteration_count: Option<i32>,
    } = Password(PasswordCredential::default());

    /// A *Credential* of type *Certificate*: the certificate of who sends the
    /// request. KMIP 3.0, which names the type and gives its value no layout:
    /// these are the fields of the *Certificate* object.
    pub struct CredentialCertificate {
        /// *Certificate Type*.
        pub certificate_type: Enumerated<CertificateType>,
        /// *Certificate Value*: the certificate, in the encoding of its type (DER
        /// for X.509).
        pub certificate_value: Vec<u8>,
    } = Certificate(Certificate::new(certificate_type, certificate_value));
}

/// A *Credential* of type *Ticket*: a ticket obtained from a previous
/// *Login*.
#[derive(Debug, Clone)]
pub struct CredentialTicket {
    /// The *Ticket*.
    pub ticket: Ticket,
}

impl Item for CredentialTicket {
    fn encode(&self, _tag: Tag, version: Version) -> Result<Ttlv> {
        Credential::Ticket(self.ticket.clone()).encode(version)
    }

    fn decode(item: &Ttlv, _tag: Tag, version: Version) -> Result<CredentialTicket> {
        match Credential::decode(item, version)? {
            Credential::Ticket(ticket) => Ok(CredentialTicket { ticket }),
            _ => Err(invalid(
                Tag::CredentialType,
                "the credential is of another type",
            )),
        }
    }
}

/// An attribute of a vendor: its value is an item, whose type is that of
/// the value.
#[derive(Debug, Clone)]
pub struct VendorAttribute {
    /// *Vendor Identification*: letters, digits, underscores and periods.
    pub vendor_identification: String,
    /// *Attribute Name*.
    pub attribute_name: String,
    /// *Attribute Value*, of any type: only its value is used, whatever its
    /// tag. Absent only in *Notify*.
    pub attribute_value: Option<Ttlv>,
}

impl Item for VendorAttribute {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let name = (&*self.vendor_identification, &*self.attribute_name);
        let value = self.attribute_value.as_ref().map(|item| item.value.clone());
        attributes::VendorAttribute::new(name, "")
            .with(|made| made.attribute_value = value)
            .encode(tag, version)
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<VendorAttribute> {
        let decoded = attributes::VendorAttribute::decode(item, tag, version)?;
        Ok(VendorAttribute {
            vendor_identification: decoded.vendor_identification,
            attribute_name: decoded.attribute_name,
            attribute_value: decoded
                .attribute_value
                .map(|value| Ttlv::new(Tag::AttributeValue, value)),
        })
    }
}
