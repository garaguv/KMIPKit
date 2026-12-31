//! Structures used by the payloads of several operations.
//!
//! Specification: *Operations Data Structures* (KMIP 2.0, 2.1 and 3.0).

use crate::Secret;
use std::fmt;

use crate::Version;
use crate::protocol::attributes::{Attribute, CryptographicParameters, VendorAttributeName};
use crate::protocol::fields::{self, Item, Reader, Result, Writer};
use crate::protocol::layout::{
    Attributes, ByteString, Enumerate, Integer, Optional, Repeated, Required, SecretByteString,
    Typed,
};
use crate::protocol::objects::KeyInformation;
use crate::protocol::{Enumerated, Error, Identifier};
use crate::spec::{self, EncodingOption, ItemType, ObjectType, Operation, Tag, WrappingMethod};
use crate::ttlv::{TagId, Ttlv, Value};

/// *Attribute Reference*: names an attribute, without a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeReference {
    /// An attribute of the specification, by its tag (written as an
    /// Enumeration whose values are the tags).
    Standard(TagId),
    /// A vendor attribute, by the name its vendor gave it.
    Vendor {
        /// *Vendor Identification*.
        vendor_identification: String,
        /// *Attribute Name*.
        attribute_name: String,
    },
}

impl From<Tag> for AttributeReference {
    fn from(tag: Tag) -> AttributeReference {
        AttributeReference::Standard(tag.into())
    }
}

/// The attribute of a vendor by its name: a pair, `("example", "tier")`, or a
/// constant of a product ([`cosmian::Attribute`](crate::vendors::cosmian::Attribute)).
impl<V: Into<String>, N: Into<String>> From<(V, N)> for AttributeReference {
    fn from(name: (V, N)) -> AttributeReference {
        VendorAttributeName::from(name).into()
    }
}

impl From<VendorAttributeName> for AttributeReference {
    fn from(name: VendorAttributeName) -> AttributeReference {
        AttributeReference::Vendor {
            vendor_identification: name.vendor_identification,
            attribute_name: name.attribute_name,
        }
    }
}

impl Item for AttributeReference {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        match self {
            AttributeReference::Standard(attribute) => {
                if let Some(attribute) = attribute.known() {
                    fields::check_version(attribute, version)?;
                }
                fields::item(tag, Value::Enumeration(attribute.raw()), version)
            }
            AttributeReference::Vendor {
                vendor_identification,
                attribute_name,
            } => {
                let mut reference = Writer::new(tag, version)?;
                reference.put(
                    Tag::VendorIdentification,
                    Value::TextString(vendor_identification.clone()),
                )?;
                reference.put(
                    Tag::AttributeName,
                    Value::TextString(attribute_name.clone()),
                )?;
                Ok(reference.finish())
            }
        }
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<AttributeReference> {
        if let Value::Enumeration(attribute) = item.value {
            let attribute = TagId::new(attribute).map_err(|_| Error::Invalid {
                tag: item.tag,
                reason: format!("{attribute:#08X} is not a tag"),
            })?;
            if let Some(attribute) = attribute.known() {
                fields::check_version(attribute, version)?;
            }
            return Ok(AttributeReference::Standard(attribute));
        }
        let mut reference = Reader::new(item, tag, version)?;
        let decoded = AttributeReference::Vendor {
            vendor_identification: fields::text(reference.required(Tag::VendorIdentification)?)?,
            attribute_name: fields::text(reference.required(Tag::AttributeName)?)?,
        };
        reference.finish()?;
        Ok(decoded)
    }
}

/// *Adjustment Value*: the amount of an *Adjust Attribute*, in the type of
/// the attribute adjusted (the types of KMIP 2.0 §11.1, KMIP 2.1 §11.1, KMIP 3.0
/// *Adjustment Type Enumeration*).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdjustmentValue {
    /// For Integer attributes.
    Integer(i32),
    /// For Long Integer attributes.
    LongInteger(i64),
    /// For Big Integer attributes: big-endian two's complement bytes.
    BigInteger(Vec<u8>),
    /// For Interval attributes, in seconds.
    Interval(u32),
    /// For Date Time attributes, in seconds.
    DateTime(i64),
    /// For Date Time Extended attributes, in microseconds.
    DateTimeExtended(i64),
}

impl Item for AdjustmentValue {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let value = match self {
            AdjustmentValue::Integer(amount) => Value::Integer(*amount),
            AdjustmentValue::LongInteger(amount) => Value::LongInteger(*amount),
            AdjustmentValue::BigInteger(amount) => Value::BigInteger(amount.clone()),
            AdjustmentValue::Interval(amount) => Value::Interval(*amount),
            AdjustmentValue::DateTime(amount) => Value::DateTime(*amount),
            AdjustmentValue::DateTimeExtended(amount) => Value::DateTimeExtended(*amount),
        };
        fields::item(tag, value, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<AdjustmentValue> {
        match &item.value {
            Value::Integer(amount) => Ok(AdjustmentValue::Integer(*amount)),
            Value::LongInteger(amount) => Ok(AdjustmentValue::LongInteger(*amount)),
            Value::BigInteger(amount) => Ok(AdjustmentValue::BigInteger(amount.clone())),
            Value::Interval(amount) => Ok(AdjustmentValue::Interval(*amount)),
            Value::DateTime(amount) => Ok(AdjustmentValue::DateTime(*amount)),
            Value::DateTimeExtended(amount) => Ok(AdjustmentValue::DateTimeExtended(*amount)),
            _ => Err(fields::wrong_type(item, ItemType::Integer)),
        }
    }
}

/// *Key Wrapping Specification*: how the server must wrap a key it returns.
///
/// The names of the attributes to wrap with the key are *Attribute Name*
/// fields in 2.x and *Attribute Reference* fields in 3.0, Text Strings in
/// both.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyWrappingSpecification {
    /// *Wrapping Method*.
    pub wrapping_method: Enumerated<WrappingMethod>,
    /// *Encryption Key Information*: the key to encrypt with.
    pub encryption_key_information: Option<KeyInformation>,
    /// *MAC/Signature Key Information*: the key to MAC or sign with.
    pub mac_signature_key_information: Option<KeyInformation>,
    /// The names of the attributes to wrap together with the key material.
    pub attribute_names: Vec<String>,
    /// *Encoding Option*: how to encode the key value before wrapping (TTLV
    /// if absent).
    pub encoding_option: Option<Enumerated<EncodingOption>>,
}

made! { KeyWrappingSpecification { wrapping_method: Enumerated<WrappingMethod>, } [encryption_key_information mac_signature_key_information attribute_names encoding_option] [] }

/// The tag of the attribute names of a [`KeyWrappingSpecification`].
fn attribute_name_tag(version: Version) -> Tag {
    match version {
        Version::V2_0 | Version::V2_1 => Tag::AttributeName,
        Version::V3_0 => Tag::AttributeReference,
    }
}

// Written by hand: the tag of one field depends on the version.
impl Item for KeyWrappingSpecification {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut specification = Writer::new(tag, version)?;
        specification.put_enumeration(Tag::WrappingMethod, self.wrapping_method)?;
        if let Some(information) = &self.encryption_key_information {
            specification.put_item(information.encode(Tag::EncryptionKeyInformation, version)?);
        }
        if let Some(information) = &self.mac_signature_key_information {
            specification.put_item(information.encode(Tag::MacSignatureKeyInformation, version)?);
        }
        for name in &self.attribute_names {
            specification.put(attribute_name_tag(version), Value::TextString(name.clone()))?;
        }
        specification.put_optional_enumeration(Tag::EncodingOption, self.encoding_option)?;
        Ok(specification.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<KeyWrappingSpecification> {
        let mut specification = Reader::new(item, tag, version)?;
        let mut information = |tag| {
            specification
                .optional(tag)
                .map(|item| KeyInformation::decode(item, tag, version))
                .transpose()
        };
        let decoded = KeyWrappingSpecification {
            encryption_key_information: information(Tag::EncryptionKeyInformation)?,
            mac_signature_key_information: information(Tag::MacSignatureKeyInformation)?,
            wrapping_method: fields::enumeration(specification.required(Tag::WrappingMethod)?)?,
            attribute_names: specification
                .repeated(attribute_name_tag(version))
                .into_iter()
                .map(fields::text)
                .collect::<Result<_>>()?,
            encoding_option: specification
                .optional(Tag::EncodingOption)
                .map(fields::enumeration)
                .transpose()?,
        };
        specification.finish()?;
        Ok(decoded)
    }
}

/// *Data*: the input of a cryptographic operation.
///
/// Besides the bytes themselves, a request can name data produced earlier in
/// the same batch, so that the program does not send it again (for example,
/// to decrypt with one key and encrypt with another). That earlier output
/// still comes back in its own answer unless its request is marked
/// ephemeral ([`Batch::ephemeral`](crate::client::Batch::ephemeral)).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Data {
    /// The data.
    Bytes(Secret<Vec<u8>>),
    /// The output of the most recent operation of this kind in the batch
    /// (the *Data* enumeration).
    OutputOf(Enumerated<spec::Data>),
    /// The nth data of the response, counting from zero; negative values
    /// count backwards from the current batch item.
    Index(i32),
}

impl<T: Into<Secret<Vec<u8>>>> From<T> for Data {
    fn from(bytes: T) -> Data {
        Data::Bytes(bytes.into())
    }
}

impl Item for Data {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        match self {
            Data::Bytes(bytes) => fields::item(tag, Value::ByteString(bytes.to_vec()), version),
            Data::OutputOf(operation) => fields::enumeration_item(tag, *operation, version),
            Data::Index(index) => fields::item(tag, Value::Integer(*index), version),
        }
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<Data> {
        match &item.value {
            Value::ByteString(_) => fields::bytes(item).map(Data::Bytes),
            Value::Enumeration(operation) => Ok(Data::OutputOf(Enumerated::from_value(*operation))),
            Value::Integer(index) => Ok(Data::Index(*index)),
            _ => Err(fields::wrong_type(item, ItemType::ByteString)),
        }
    }
}

impl fmt::Debug for Data {
    /// Shows how much data there is, not the data: it is often a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Data::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            Data::OutputOf(operation) => write!(f, "OutputOf({operation})"),
            Data::Index(index) => write!(f, "Index({index})"),
        }
    }
}

structure! {
    /// *Derivation Parameters*: the inputs of a key derivation besides the
    /// key.
    #[derive(Default)]
    pub struct DerivationParameters {
        /// *Cryptographic Parameters*: the pseudo-random function.
        pub cryptographic_parameters: Option<CryptographicParameters> = Optional<Typed<CryptographicParameters>>[CryptographicParameters],
        /// *Initialization Vector*.
        pub initialization_vector: Option<Vec<u8>> = Optional<ByteString>[InitializationVector],
        /// *Derivation Data*: data to derive from, unless it is in secret
        /// data objects named by the request.
        pub derivation_data: Vec<Secret<Vec<u8>>> = Repeated<SecretByteString>[DerivationData],
        /// *Salt*, for PBKDF2.
        pub salt: Option<Vec<u8>> = Optional<ByteString>[Salt],
        /// *Iteration Count*, for PBKDF2.
        pub iteration_count: Option<i32> = Optional<Integer>[IterationCount],
    }
}

/// *Lease Time* of a ticket: how long it lasts, or when it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeaseTime {
    /// The ticket lasts this many seconds.
    Interval(u32),
    /// The ticket ends at this time, in seconds since the Unix epoch.
    DateTime(i64),
}

impl Item for LeaseTime {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let value = match *self {
            LeaseTime::Interval(seconds) => Value::Interval(seconds),
            LeaseTime::DateTime(end) => Value::DateTime(end),
        };
        fields::item(tag, value, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<LeaseTime> {
        match item.value {
            Value::Interval(seconds) => Ok(LeaseTime::Interval(seconds)),
            Value::DateTime(end) => Ok(LeaseTime::DateTime(end)),
            _ => Err(fields::wrong_type(item, ItemType::Interval)),
        }
    }
}

structure! {
    /// *Operations*: a list of operations.
    #[derive(Default)]
    pub struct Operations {
        /// *Operation*, once for each.
        pub operations: Vec<Enumerated<Operation>> = Repeated<Enumerate<Operation>>[Operation],
    }
}

structure! {
    /// *Object Types*: a list of object types.
    #[derive(Default)]
    pub struct ObjectTypes {
        /// *Object Type*, once for each.
        pub object_types: Vec<Enumerated<ObjectType>> = Repeated<Enumerate<ObjectType>>[ObjectType],
    }
}

/// *Object Groups*: a list of object groups.
///
/// KMIP 2.x names each group with an *Object Group* Text String
/// ([`Identifier::Id`]); KMIP 3.0 refers to each group object with a *Group
/// Link*, a Reference or a Name Reference ([`Identifier::Reference`],
/// [`Identifier::Name`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectGroups {
    /// The groups.
    pub groups: Vec<Identifier>,
}

made! { ObjectGroups }

// Written by hand: the tag of the field depends on the version.
impl Item for ObjectGroups {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut groups = Writer::new(tag, version)?;
        for group in &self.groups {
            groups.put_item(group.encode(group_tag(version), version)?);
        }
        Ok(groups.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<ObjectGroups> {
        let mut groups = Reader::new(item, tag, version)?;
        let decoded = ObjectGroups {
            groups: groups
                .repeated(group_tag(version))
                .into_iter()
                .map(|group| Identifier::decode(group, version))
                .collect::<Result<_>>()?,
        };
        groups.finish()?;
        Ok(decoded)
    }
}

/// The tag of each group of an [`ObjectGroups`].
fn group_tag(version: Version) -> Tag {
    match version {
        Version::V2_0 | Version::V2_1 => Tag::ObjectGroup,
        Version::V3_0 => Tag::GroupLink,
    }
}

structure! {
    /// *Object Defaults*: the attributes the server gives to new objects of
    /// some types when the client does not.
    ///
    /// The specification's table has one *Object Type*; its test cases use
    /// either that or an *Object Types* list, so both are accepted and at
    /// least one is expected.
    #[derive(Default)]
    pub struct ObjectDefaults {
        /// *Object Type* the defaults are for.
        pub object_type: Option<Enumerated<ObjectType>> = Optional<Enumerate<ObjectType>>[ObjectType],
        /// *Object Types* the defaults are for.
        pub object_types: Option<ObjectTypes> = Optional<Typed<ObjectTypes>>[ObjectTypes],
        /// *Attributes*: the defaults.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
        /// *Object Groups* whose members the defaults are for.
        pub object_groups: Option<ObjectGroups> = Optional<Typed<ObjectGroups>>[ObjectGroups],
    }
}

structure! {
    /// *Defaults Information*: the defaults of the server.
    #[derive(Default)]
    pub struct DefaultsInformation {
        /// *Object Defaults*, once for each set of object types.
        pub object_defaults: Vec<ObjectDefaults> = Repeated<Typed<ObjectDefaults>>[ObjectDefaults],
    }
}

structure! {
    /// *Constraint*: attribute values the server requires of some objects.
    #[derive(Default)]
    pub struct Constraint {
        /// *Object Types* the constraint applies to.
        pub object_types: Option<ObjectTypes> = Optional<Typed<ObjectTypes>>[ObjectTypes],
        /// *Object Groups* whose members the constraint applies to.
        pub object_groups: Option<ObjectGroups> = Optional<Typed<ObjectGroups>>[ObjectGroups],
        /// *Attributes*: the values required.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
    }
}

structure! {
    /// *Constraints*: the constraints the server applies.
    #[derive(Default)]
    pub struct Constraints {
        /// *Constraint*, once for each.
        pub constraints: Vec<Constraint> = Repeated<Typed<Constraint>>[Constraint],
    }
}
