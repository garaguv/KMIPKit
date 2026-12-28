//! Structures used by the payloads of several operations.
//!
//! Specification: *Operations Data Structures* (KMIP 2.0, 2.1 and 3.0).

use crate::Secret;
use std::fmt;

use crate::Version;
use crate::protocol::attributes::{Attribute, CryptographicParameters, VendorAttributeName};
use crate::protocol::description::{Described, Form, MadeOf, V2, V3, wire_name};
use crate::protocol::fields::{self, Item, Reader, Result, Writer};
use crate::protocol::layout::{
    Attributes, ByteString, Enumerate, Field, Integer, Optional, Repeated, Required,
    SecretByteString, TextString, Typed,
};
use crate::protocol::objects::KeyInformation;
use crate::protocol::{Enumerated, Error, Identifier};
use crate::spec::{self, EncodingOption, ItemType, ObjectType, Operation, Tag, WrappingMethod};
use crate::ttlv::{TagId, Ttlv, Value};
use crate::version::VersionSet;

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

impl Described for AttributeReference {
    const FORMS: &'static [Form] = &[
        Form::new(ItemType::Enumeration, MadeOf::Attribute),
        Form::structure(
            wire_name::<Tag>(Tag::AttributeReference as usize),
            &[
                table_line!(row ["*Vendor Identification*."] Required<TextString>, VendorIdentification),
                table_line!(row ["*Attribute Name*."] Required<TextString>, AttributeName),
            ],
        ),
    ];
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
/// the attribute adjusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdjustmentValue {
    /// For Integer attributes.
    Integer(i32),
    /// For Long Integer attributes.
    LongInteger(i64),
    /// For Interval attributes, in seconds.
    Interval(u32),
}

impl Described for AdjustmentValue {
    const FORMS: &'static [Form] = &[
        Form::plain(ItemType::Integer),
        Form::plain(ItemType::LongInteger),
        Form::plain(ItemType::Interval),
    ];
}

impl Item for AdjustmentValue {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let value = match *self {
            AdjustmentValue::Integer(amount) => Value::Integer(amount),
            AdjustmentValue::LongInteger(amount) => Value::LongInteger(amount),
            AdjustmentValue::Interval(amount) => Value::Interval(amount),
        };
        fields::item(tag, value, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<AdjustmentValue> {
        match item.value {
            Value::Integer(amount) => Ok(AdjustmentValue::Integer(amount)),
            Value::LongInteger(amount) => Ok(AdjustmentValue::LongInteger(amount)),
            Value::Interval(amount) => Ok(AdjustmentValue::Interval(amount)),
            _ => Err(fields::wrong_type(item, ItemType::Integer)),
        }
    }
}

structure! {
    /// *Key Wrapping Specification*: how the server must wrap a key it returns.
    ///
    /// The names of the attributes to wrap with the key are *Attribute Name*
    /// fields in 2.x and *Attribute Reference* fields in 3.0, Text Strings in
    /// both.
    pub struct KeyWrappingSpecification {
        /// *Wrapping Method*.
        pub wrapping_method: Enumerated<WrappingMethod> = Required<Enumerate<WrappingMethod>>[WrappingMethod],
        /// *Encryption Key Information*: the key to encrypt with.
        pub encryption_key_information: Option<KeyInformation> = Optional<Typed<KeyInformation>>[EncryptionKeyInformation],
        /// *MAC/Signature Key Information*: the key to MAC or sign with.
        pub mac_signature_key_information: Option<KeyInformation> = Optional<Typed<KeyInformation>>[MacSignatureKeyInformation],
        /// The names of the attributes to wrap together with the key material.
        pub attribute_names: Vec<String> = AttributeNames[AttributeName],
        /// *Encoding Option*: how to encode the key value before wrapping (TTLV
        /// if absent).
        pub encoding_option: Option<Enumerated<EncodingOption>> = Optional<Enumerate<EncodingOption>>[EncodingOption],
    }
}

/// The attribute names of a [`KeyWrappingSpecification`]: KMIP 3.0 gives them
/// another tag.
struct AttributeNames;

impl Field for AttributeNames {
    type Value = Vec<String>;
    const FORMS: &'static [Form] = <Repeated<TextString>>::FORMS;
    const REQUIRED: VersionSet = <Repeated<TextString>>::REQUIRED;
    const REPEATED: bool = true;
    const TAG_IN_3_0: Option<Tag> = Some(Tag::AttributeReference);

    fn put(specification: &mut Writer, tag: Tag, names: &Vec<String>) -> Result<()> {
        let tag = AttributeNames::tag_in(tag, specification.version());
        <Repeated<TextString>>::put(specification, tag, names)
    }

    fn take(specification: &mut Reader<'_>, tag: Tag) -> Result<Vec<String>> {
        let tag = AttributeNames::tag_in(tag, specification.version());
        <Repeated<TextString>>::take(specification, tag)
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

impl Described for Data {
    const FORMS: &'static [Form] = &[
        Form::plain(ItemType::ByteString).secret(),
        Form::enumeration::<spec::Data>(),
        Form::plain(ItemType::Integer),
    ];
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

impl Described for LeaseTime {
    const FORMS: &'static [Form] = &[
        Form::plain(ItemType::Interval),
        Form::plain(ItemType::DateTime),
    ];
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

structure! {
    /// *Object Groups*: a list of object groups.
    ///
    /// KMIP 2.x names each group with an *Object Group* Text String
    /// ([`Identifier::Id`]); KMIP 3.0 refers to each group object with a *Group
    /// Link*, a Reference or a Name Reference ([`Identifier::Reference`],
    /// [`Identifier::Name`]).
    #[derive(Default)]
    pub struct ObjectGroups {
        /// The groups.
        pub groups: Vec<Identifier> = Groups[ObjectGroup],
    }
}

/// The groups of an [`ObjectGroups`]: KMIP 3.0 names them with links.
struct Groups;

impl Field for Groups {
    type Value = Vec<Identifier>;
    const FORMS: &'static [Form] = &[
        Form::plain(ItemType::TextString).only(V2),
        Form::plain(ItemType::Reference).only(V3),
        Form::plain(ItemType::NameReference).only(V3),
    ];
    const REQUIRED: VersionSet = <Repeated<Typed<Identifier>>>::REQUIRED;
    const REPEATED: bool = true;
    const TAG_IN_3_0: Option<Tag> = Some(Tag::GroupLink);

    fn put(groups: &mut Writer, tag: Tag, value: &Vec<Identifier>) -> Result<()> {
        let tag = Groups::tag_in(tag, groups.version());
        <Repeated<Typed<Identifier>>>::put(groups, tag, value)
    }

    fn take(groups: &mut Reader<'_>, tag: Tag) -> Result<Vec<Identifier>> {
        let tag = Groups::tag_in(tag, groups.version());
        <Repeated<Typed<Identifier>>>::take(groups, tag)
    }
}

structure! {
    /// *Object Defaults*: the attributes the server gives to new objects of
    /// some types when the client does not.
    ///
    /// The specification's table has one *Object Type*; its test cases use
    /// either that or an *Object Types* list, so both are accepted and at
    /// least one is expected.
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
