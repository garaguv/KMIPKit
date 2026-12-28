//! Declaring the layout of a structure as a table, like the specification
//! does.
//!
//! The specification describes every structure and payload as a table of
//! fields: name, encoding, whether it is required. [`structure!`] and
//! [`payload!`] turn the same table into a Rust type with its encoder and
//! decoder:
//!
//! ```ignore
//! payload! {
//!     /// The request payload of *Revoke*.
//!     pub struct RevokeRequest in RequestPayload {
//!         /// *Unique Identifier* of the object to revoke.
//!         pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
//!         /// *Revocation Reason*.
//!         pub revocation_reason: RevocationReason = Required<Typed<RevocationReason>>[RevocationReason],
//!         /// *Compromise Occurrence Date*.
//!         pub compromise_occurrence_date: Option<i64> = Optional<DateTime>[CompromiseOccurrenceDate],
//!     }
//! }
//! ```
//!
//! Each line is `field: Rust type = kind[tag]`. The *kind* says how often the
//! field appears ([`Required`], [`Optional`], [`Repeated`]) and, inside it,
//! how its value is encoded (an [`Encoding`]: [`Integer`], [`TextString`],
//! [`Enumerate`], [`Typed`]...). The Rust type is written out so that it is
//! visible in the source and in the documentation; the compiler checks that
//! it is the one the kind produces.
//!
//! Fields are written in the order of the table and read in any order, with
//! [`Reader`] and [`Writer`], so every type declared here follows the
//! conventions of [`protocol`](super).
//!
//! The same line is the field's [`Row`](super::description::Row): what
//! [`description`](super::description) tells a program about it. Each kind
//! and each encoding says there what it takes, beside the code that takes it.
//!
//! A field whose item has a tag of its own (a managed object) has no
//! `[tag]`, and its kind is an [`Untagged`].

use std::marker::PhantomData;

use zeroize::Zeroize;

use super::attributes::Attribute;
use super::description::{ANY, Described, Form, MadeOf, V3, wire_name};
use super::fields::{self, Item, Reader, Result, Writer};
use super::objects::ManagedObject;
use super::{Enumerated, Error, Identifier};
use crate::spec::{self, Enumeration, ItemType, Mask, Tag};
use crate::ttlv::{Ttlv, Value};
use crate::version::VersionSet;
use crate::{Secret, Version};

// --- A line of a table ------------------------------------------------------------

/// What a line of a table becomes: the call that writes the field, the one
/// that reads it, and its [`Row`](super::description::Row).
macro_rules! table_line {
    (put $structure:ident, $value:expr, $kind:ty, $tag:ident) => {
        <$kind as $crate::protocol::layout::Field>::put(
            &mut $structure,
            $crate::spec::Tag::$tag,
            $value,
        )?
    };
    (put $structure:ident, $value:expr, $kind:ty) => {
        <$kind as $crate::protocol::layout::Untagged>::put(&mut $structure, $value)?
    };
    (take $structure:ident, $kind:ty, $tag:ident) => {
        <$kind as $crate::protocol::layout::Field>::take(
            &mut $structure,
            $crate::spec::Tag::$tag,
        )?
    };
    (take $structure:ident, $kind:ty) => {
        <$kind as $crate::protocol::layout::Untagged>::take(&mut $structure)?
    };
    (row [$($doc:literal)*] $kind:ty, $tag:ident) => {
        $crate::protocol::description::Row {
            tag: Some($crate::spec::Tag::$tag),
            tag_in_3_0: <$kind as $crate::protocol::layout::Field>::TAG_IN_3_0,
            forms: <$kind as $crate::protocol::layout::Field>::FORMS,
            required: <$kind as $crate::protocol::layout::Field>::REQUIRED,
            repeated: <$kind as $crate::protocol::layout::Field>::REPEATED,
            doc: concat!($($doc),*),
        }
    };
    (row [$($doc:literal)*] $kind:ty) => {
        $crate::protocol::description::Row {
            tag: None,
            tag_in_3_0: None,
            forms: <$kind as $crate::protocol::layout::Untagged>::FORMS,
            required: <$kind as $crate::protocol::layout::Untagged>::REQUIRED,
            repeated: <$kind as $crate::protocol::layout::Untagged>::REPEATED,
            doc: concat!($($doc),*),
        }
    };
}

// --- How a value is encoded as one item -------------------------------------------

/// A way of writing a value as one item. The implementors are markers, named
/// like the specification's *Encoding* column.
pub(crate) trait Encoding {
    /// The Rust type of the value.
    type Value;
    /// The forms the item may have, the usual one first.
    const FORMS: &'static [Form];
    fn encode(value: &Self::Value, tag: Tag, version: Version) -> Result<Ttlv>;
    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Self::Value>;
}

/// Declares a marker for a simple item type.
macro_rules! simple_encoding {
    ($(#[$doc:meta])* $marker:ident, $value:ty, $variant:ident, $read:path) => {
        $(#[$doc])*
        pub(crate) struct $marker;

        impl Encoding for $marker {
            type Value = $value;
            const FORMS: &'static [Form] = &[Form::plain(ItemType::$variant)];

            fn encode(value: &$value, tag: Tag, version: Version) -> Result<Ttlv> {
                fields::item(tag, Value::$variant(value.clone()), version)
            }

            fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<$value> {
                $read(item)
            }
        }
    };
}

simple_encoding!(
    /// Seconds since the Unix epoch.
    DateTime,
    i64,
    DateTime,
    fields::date_time
);
simple_encoding!(
    /// Microseconds since the Unix epoch.
    DateTimeExtended,
    i64,
    DateTimeExtended,
    fields::date_time_extended
);
simple_encoding!(Boolean, bool, Boolean, fields::boolean);
simple_encoding!(Integer, i32, Integer, fields::integer);
simple_encoding!(LongInteger, i64, LongInteger, fields::long_integer);
simple_encoding!(
    /// Big-endian two's complement bytes.
    BigInteger,
    Vec<u8>,
    BigInteger,
    fields::big_integer
);
simple_encoding!(
    /// A duration in seconds.
    Interval,
    u32,
    Interval,
    fields::interval
);
simple_encoding!(TextString, String, TextString, fields::text);
simple_encoding!(ByteString, Vec<u8>, ByteString, fields::bytes);

/// An item of a simple type that holds a secret (see [`Secret`]).
pub(crate) struct SecretOf<E>(PhantomData<E>);

impl<E: Encoding<Value: Zeroize>> Encoding for SecretOf<E> {
    type Value = Secret<E::Value>;
    const FORMS: &'static [Form] = &[E::FORMS[0].secret()];

    fn encode(value: &Secret<E::Value>, tag: Tag, version: Version) -> Result<Ttlv> {
        E::encode(value, tag, version)
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Secret<E::Value>> {
        E::decode(item, tag, version).map(Secret::from)
    }
}

/// A Byte String that holds a secret.
pub(crate) type SecretByteString = SecretOf<ByteString>;

/// An Enumeration with a table in the specification.
pub(crate) struct Enumerate<T>(PhantomData<T>);

impl<T: Enumeration> Encoding for Enumerate<T> {
    type Value = Enumerated<T>;
    const FORMS: &'static [Form] = &[Form::enumeration::<T>()];

    fn encode(value: &Enumerated<T>, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::enumeration_item(tag, *value, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<Enumerated<T>> {
        fields::enumeration(item)
    }
}

/// An Enumeration for which the specification defines no values, only the
/// extension range (*Opaque Data Type*).
pub(crate) struct ExtensionEnumeration;

impl Encoding for ExtensionEnumeration {
    type Value = u32;
    const FORMS: &'static [Form] = &[Form::plain(ItemType::Enumeration)];

    fn encode(value: &u32, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::item(tag, Value::Enumeration(*value), version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<u32> {
        fields::extension_enumeration(item)
    }
}

/// An Integer holding a bit mask. Bits the specification does not define are
/// kept.
pub(crate) struct BitMask<T>(PhantomData<T>);

impl<T: Mask> Encoding for BitMask<T> {
    type Value = T;
    const FORMS: &'static [Form] = &[Form::mask::<T>()];

    fn encode(value: &T, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::item(tag, Value::Integer(value.bits() as i32), version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<T> {
        fields::integer(item).map(|bits| T::from_bits(bits as u32))
    }
}

/// A value with its own type, usually a structure.
pub(crate) struct Typed<T>(PhantomData<T>);

impl<T: Item + Described> Encoding for Typed<T> {
    type Value = T;
    const FORMS: &'static [Form] = T::FORMS;

    fn encode(value: &T, tag: Tag, version: Version) -> Result<Ttlv> {
        value.encode(tag, version)
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<T> {
        T::decode(item, tag, version)
    }
}

/// A structure of attributes: *Attributes*, *Common Attributes*...
pub(crate) struct Attributes;

impl Encoding for Attributes {
    type Value = Vec<Attribute>;
    const FORMS: &'static [Form] = &[Form::new(ItemType::Structure, MadeOf::Attributes)];

    fn encode(value: &Vec<Attribute>, tag: Tag, version: Version) -> Result<Ttlv> {
        Attribute::encode_all(tag, value, version)
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Vec<Attribute>> {
        Attribute::decode_all(item, tag, version)
    }
}

/// A structure holding exactly one attribute: *New Attribute*, *Current
/// Attribute*.
pub(crate) struct OneAttribute;

impl Encoding for OneAttribute {
    type Value = Attribute;
    const FORMS: &'static [Form] = &[Form::new(ItemType::Structure, MadeOf::Attribute)];

    fn encode(value: &Attribute, tag: Tag, version: Version) -> Result<Ttlv> {
        Attribute::encode_all(tag, std::slice::from_ref(value), version)
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Attribute> {
        let mut attributes = Attribute::decode_all(item, tag, version)?;
        match (attributes.pop(), attributes.is_empty()) {
            (Some(attribute), true) => Ok(attribute),
            _ => Err(Error::Invalid {
                tag: item.tag,
                reason: "must contain exactly one attribute".into(),
            }),
        }
    }
}

/// A structure of *Protection Storage Mask* integers: *Protection Storage
/// Masks* and its *Common*, *Private* and *Public* variants. The masks are
/// alternatives, any of which is acceptable.
pub(crate) struct StorageMasks;

impl Encoding for StorageMasks {
    type Value = Vec<spec::ProtectionStorageMask>;
    const FORMS: &'static [Form] = &[Form::structure(
        wire_name::<Tag>(Tag::ProtectionStorageMasks as usize),
        &[
            table_line!(row ["*Protection Storage Mask*: one acceptable way."]
            Repeated<BitMask<spec::ProtectionStorageMask>>, ProtectionStorageMask),
        ],
    )];

    fn encode(value: &Self::Value, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut masks = Writer::new(tag, version)?;
        for mask in value {
            masks.put(
                Tag::ProtectionStorageMask,
                Value::Integer(mask.bits() as i32),
            )?;
        }
        Ok(masks.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Self::Value> {
        let mut masks = Reader::new(item, tag, version)?;
        let decoded = <Repeated<BitMask<spec::ProtectionStorageMask>> as Field>::take(
            &mut masks,
            Tag::ProtectionStorageMask,
        )?;
        masks.finish()?;
        Ok(decoded)
    }
}

/// An item of any type (*Attribute Value*).
pub(crate) struct Any;

impl Encoding for Any {
    type Value = Value;
    const FORMS: &'static [Form] = ANY;

    fn encode(value: &Value, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::item(tag, value.clone(), version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<Value> {
        Ok(item.value.clone())
    }
}

// --- How often a field appears ----------------------------------------------------

/// A way of writing a value as the fields with one tag of a structure.
pub(crate) trait Field {
    /// The Rust type of the value.
    type Value;
    /// The forms of each item.
    const FORMS: &'static [Form];
    /// The versions in which the field must be there.
    const REQUIRED: VersionSet;
    /// Whether there may be several.
    const REPEATED: bool = false;
    /// The tag of the field in KMIP 3.0, for one that 3.0 renames: the tag of
    /// the table is then that of 2.x.
    const TAG_IN_3_0: Option<Tag> = None;
    /// The tag of the field in `version`, if the table says `tag`.
    fn tag_in(tag: Tag, version: Version) -> Tag {
        match version {
            Version::V2_0 | Version::V2_1 => tag,
            Version::V3_0 => Self::TAG_IN_3_0.unwrap_or(tag),
        }
    }
    fn put(structure: &mut Writer, tag: Tag, value: &Self::Value) -> Result<()>;
    fn take(structure: &mut Reader<'_>, tag: Tag) -> Result<Self::Value>;
}

/// A field that must be present ("Yes" in the specification's tables).
pub(crate) struct Required<E>(PhantomData<E>);

impl<E: Encoding> Field for Required<E> {
    type Value = E::Value;
    const FORMS: &'static [Form] = E::FORMS;
    const REQUIRED: VersionSet = VersionSet::ALL;

    fn put(structure: &mut Writer, tag: Tag, value: &E::Value) -> Result<()> {
        structure.put_item(E::encode(value, tag, structure.version())?);
        Ok(())
    }

    fn take(structure: &mut Reader<'_>, tag: Tag) -> Result<E::Value> {
        E::decode(structure.required(tag)?, tag, structure.version())
    }
}

/// A field that may be absent ("No").
pub(crate) struct Optional<E>(PhantomData<E>);

impl<E: Encoding> Field for Optional<E> {
    type Value = Option<E::Value>;
    const FORMS: &'static [Form] = E::FORMS;
    const REQUIRED: VersionSet = VersionSet::EMPTY;

    fn put(structure: &mut Writer, tag: Tag, value: &Option<E::Value>) -> Result<()> {
        if let Some(value) = value {
            structure.put_item(E::encode(value, tag, structure.version())?);
        }
        Ok(())
    }

    fn take(structure: &mut Reader<'_>, tag: Tag) -> Result<Option<E::Value>> {
        let version = structure.version();
        structure
            .optional(tag)
            .map(|item| E::decode(item, tag, version))
            .transpose()
    }
}

/// A field that may appear any number of times ("MAY be repeated").
pub(crate) struct Repeated<E>(PhantomData<E>);

impl<E: Encoding> Field for Repeated<E> {
    type Value = Vec<E::Value>;
    const FORMS: &'static [Form] = E::FORMS;
    const REQUIRED: VersionSet = VersionSet::EMPTY;
    const REPEATED: bool = true;

    fn put(structure: &mut Writer, tag: Tag, value: &Vec<E::Value>) -> Result<()> {
        for value in value {
            structure.put_item(E::encode(value, tag, structure.version())?);
        }
        Ok(())
    }

    fn take(structure: &mut Reader<'_>, tag: Tag) -> Result<Vec<E::Value>> {
        let version = structure.version();
        structure
            .repeated(tag)
            .into_iter()
            .map(|item| E::decode(item, tag, version))
            .collect()
    }
}

/// The *Unique Identifier* that says which object a request is about.
///
/// KMIP 2.0 and 2.1 let a request omit it, meaning the ID Placeholder (the
/// object of the previous batch item). KMIP 3.0 requires it; the placeholder
/// is then written explicitly, as [`Identifier::Placeholder`].
pub(crate) struct Target;

impl Field for Target {
    type Value = Option<Identifier>;
    const FORMS: &'static [Form] = Identifier::FORMS;
    const REQUIRED: VersionSet = V3;

    fn put(request: &mut Writer, tag: Tag, target: &Option<Identifier>) -> Result<()> {
        match request.version() {
            Version::V2_0 | Version::V2_1 => {
                <Optional<Typed<Identifier>> as Field>::put(request, tag, target)
            }
            Version::V3_0 => {
                let target = target.as_ref().ok_or(Error::Missing {
                    parent: Tag::RequestPayload.into(),
                    tag,
                })?;
                <Required<Typed<Identifier>> as Field>::put(request, tag, target)
            }
        }
    }

    fn take(request: &mut Reader<'_>, tag: Tag) -> Result<Option<Identifier>> {
        match request.version() {
            Version::V2_0 | Version::V2_1 => {
                <Optional<Typed<Identifier>> as Field>::take(request, tag)
            }
            Version::V3_0 => <Required<Typed<Identifier>> as Field>::take(request, tag).map(Some),
        }
    }
}

/// A way of writing a value as the fields of a structure whose tags the
/// value itself has.
pub(crate) trait Untagged {
    /// The Rust type of the value.
    type Value;
    /// The forms of each item.
    const FORMS: &'static [Form];
    /// The versions in which the field must be there.
    const REQUIRED: VersionSet;
    /// Whether there may be several.
    const REPEATED: bool;
    fn put(structure: &mut Writer, value: &Self::Value) -> Result<()>;
    fn take(structure: &mut Reader<'_>) -> Result<Self::Value>;
}

/// A managed object ("Any Object" in the specification's tables): the field
/// whose tag is that of an object.
pub(crate) struct AnyObject;

impl Untagged for AnyObject {
    type Value = ManagedObject;
    const FORMS: &'static [Form] = ManagedObject::FORMS;
    const REQUIRED: VersionSet = VersionSet::ALL;
    const REPEATED: bool = false;

    fn put(structure: &mut Writer, object: &ManagedObject) -> Result<()> {
        structure.put_item(object.encode(structure.version())?);
        Ok(())
    }

    fn take(structure: &mut Reader<'_>) -> Result<ManagedObject> {
        let object = structure
            .optional_where(ManagedObject::is_object_tag)
            .ok_or(Error::Invalid {
                tag: structure.parent(),
                reason: "has no managed object".into(),
            })?;
        ManagedObject::decode(object, structure.version())
    }
}

/// The items no other field took: those a vendor defines.
pub(crate) struct Rest;

impl Untagged for Rest {
    type Value = Vec<Ttlv>;
    const FORMS: &'static [Form] = ANY;
    const REQUIRED: VersionSet = VersionSet::EMPTY;
    const REPEATED: bool = true;

    fn put(structure: &mut Writer, items: &Vec<Ttlv>) -> Result<()> {
        for item in items {
            structure.put_item(item.clone());
        }
        Ok(())
    }

    fn take(structure: &mut Reader<'_>) -> Result<Vec<Ttlv>> {
        Ok(structure.rest().into_iter().cloned().collect())
    }
}

// --- The tables -------------------------------------------------------------------

/// Declares a structure, its `Item` implementation and its description from
/// a table of fields. See the [module documentation](self).
///
/// `pub struct Name without Debug` leaves `Debug` to be written by hand: a
/// structure with something to hide that is not a [`Secret`](crate::Secret).
/// `pub struct Name as "Name"` is for the structure that has no tag with its
/// own name, which is the name it has in its description.
macro_rules! structure {
    (
        $(#[$meta:meta])*
        pub struct $name:ident { $($fields:tt)* }
    ) => {
        structure! { @declare [$(#[$meta])* #[derive(Debug)]] $name
            [$crate::protocol::description::wire_name::<$crate::spec::Tag>(
                $crate::spec::Tag::$name as usize,
            )]
            { $($fields)* }
        }
    };
    (
        $(#[$meta:meta])*
        pub struct $name:ident without Debug { $($fields:tt)* }
    ) => {
        structure! { @declare [$(#[$meta])*] $name
            [$crate::protocol::description::wire_name::<$crate::spec::Tag>(
                $crate::spec::Tag::$name as usize,
            )]
            { $($fields)* }
        }
    };
    (
        $(#[$meta:meta])*
        pub struct $name:ident as $called:literal { $($fields:tt)* }
    ) => {
        structure! { @declare [$(#[$meta])* #[derive(Debug)]] $name [$called] { $($fields)* } }
    };
    (
        @declare [$(#[$meta:meta])*] $name:ident [$called:expr]
        {
            $( $(#[doc = $doc:literal])* pub $field:ident: $value:ty = $kind:ty $([$tag:ident])?, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name {
            $( $(#[doc = $doc])* pub $field: $value, )*
        }

        impl $crate::protocol::description::Table for $name {
            const ROWS: &'static [$crate::protocol::description::Row] =
                &[$( table_line!(row [$($doc)*] $kind $(, $tag)?), )*];
        }

        impl $crate::protocol::description::Described for $name {
            const FORMS: &'static [$crate::protocol::description::Form] =
                &[$crate::protocol::description::Form::structure(
                    $called,
                    <$name as $crate::protocol::description::Table>::ROWS,
                )];
        }

        impl $crate::protocol::fields::Item for $name {
            fn encode(
                &self,
                tag: $crate::spec::Tag,
                version: $crate::Version,
            ) -> $crate::protocol::fields::Result<$crate::ttlv::Ttlv> {
                #[allow(unused_mut)]
                let mut structure = $crate::protocol::fields::Writer::new(tag, version)?;
                $( table_line!(put structure, &self.$field, $kind $(, $tag)?); )*
                Ok(structure.finish())
            }

            fn decode(
                item: &$crate::ttlv::Ttlv,
                tag: $crate::spec::Tag,
                version: $crate::Version,
            ) -> $crate::protocol::fields::Result<$name> {
                #[allow(unused_mut)]
                let mut structure = $crate::protocol::fields::Reader::new(item, tag, version)?;
                let decoded = $name {
                    $( $field: table_line!(take structure, $kind $(, $tag)?), )*
                };
                structure.finish()?;
                Ok(decoded)
            }
        }
    };
}

/// Declares a request or response payload, its `Payload` implementation and
/// its description from a table of fields. `in RequestPayload` or `in ResponsePayload` says
/// which of the two it is; a response also gets the `raw_ttlv`, `raw_json`
/// and `raw_xml` fields ([`Raw`](super::operations::Raw)), `extensions` (the
/// fields with a vendor's tag, which it keeps instead of failing) and
/// `unread_attributes`, and implements `Response`. See the [module documentation](self).
///
/// After the table, `check` and a function of the payload: a rule between its
/// fields, looked at before it is written and after it is read.
macro_rules! payload {
    // A response also has the raw fields and implements `Response`.
    (
        $(#[$meta:meta])*
        pub struct $name:ident in ResponsePayload { $($fields:tt)* }
        $( check $check:expr )?
    ) => {
        payload! {
            @declare [$(#[$meta])*] $name ResponsePayload
            [
                /// The response message as it arrived, if it was TTLV.
                pub raw_ttlv: $crate::protocol::operations::Raw,
                /// The response message as it arrived, if it was JSON.
                pub raw_json: $crate::protocol::operations::Raw,
                /// The response message as it arrived, if it was XML.
                pub raw_xml: $crate::protocol::operations::Raw,
                /// The fields of the payload with a vendor's tag, as they
                /// arrived (see [`vendors`](crate::vendors)).
                pub extensions: Vec<$crate::ttlv::Ttlv>,
                /// The attributes the server sent that could not be read,
                /// as they arrived, if the client was told to keep them
                /// instead of failing (`UnreadableAttributes::Keep`).
                pub unread_attributes: Vec<$crate::ttlv::Ttlv>,
                /// The *Message Extensions* of the answer that are not
                /// critical, what a vendor says beside the payload. An
                /// answer with a critical one is an error.
                pub message_extensions: Vec<$crate::protocol::message::MessageExtension>,
            ]
            [
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
                raw_ttlv: $crate::protocol::operations::Raw::default(),
                raw_json: $crate::protocol::operations::Raw::default(),
                raw_xml: $crate::protocol::operations::Raw::default(),
            ]
            { $($fields)* }
            $( $check )?
        }

        impl $crate::protocol::operations::Response for $name {
            fn set_raw(&mut self, raw: $crate::protocol::operations::RawMessages) {
                self.raw_ttlv = raw.ttlv;
                self.raw_json = raw.json;
                self.raw_xml = raw.xml;
            }

            fn extensions(&self) -> &[$crate::ttlv::Ttlv] {
                &self.extensions
            }

            fn unread_attributes(&self) -> &[$crate::ttlv::Ttlv] {
                &self.unread_attributes
            }

            fn set_unread_attributes(&mut self, attributes: Vec<$crate::ttlv::Ttlv>) {
                self.unread_attributes = attributes;
            }

            fn set_message_extensions(
                &mut self,
                extensions: Vec<$crate::protocol::message::MessageExtension>,
            ) {
                self.message_extensions = extensions;
            }
        }
    };
    // The vendor fields of a payload: a response keeps them, a request has
    // none.
    (@put_extensions ResponsePayload $this:tt $payload:ident) => {
        for extension in &$this.extensions {
            $payload.put_item(extension.clone());
        }
    };
    (@put_extensions RequestPayload $this:tt $payload:ident) => {};
    (@take_extensions ResponsePayload $decoded:ident $payload:ident) => {
        $decoded.extensions = $payload.extensions();
    };
    (@take_extensions RequestPayload $decoded:ident $payload:ident) => {};
    // The fields every response has, in its `{:?}` form: of the raw trees,
    // nothing that may be a secret.
    (@debug_extensions ResponsePayload $this:tt $shown:ident) => {
        $shown
            .field("raw_ttlv", &$this.raw_ttlv)
            .field("raw_json", &$this.raw_json)
            .field("raw_xml", &$this.raw_xml)
            .field("extensions", &$crate::codec::Hidden(&$this.extensions))
            .field("unread_attributes", &$crate::codec::Hidden(&$this.unread_attributes))
            .field("message_extensions", &$this.message_extensions);
    };
    (@debug_extensions RequestPayload $this:tt $shown:ident) => {};
    (
        $(#[$meta:meta])*
        pub struct $name:ident in RequestPayload { $($fields:tt)* }
        $( check $check:expr )?
    ) => {
        payload! {
            @declare [$(#[$meta])*] $name RequestPayload [] [] { $($fields)* } $( $check )?
        }
    };
    (
        @declare [$(#[$meta:meta])*] $name:ident $payload:ident
        [$($extra_field:tt)*] [$($extra_value:tt)*]
        {
            $( $(#[doc = $doc:literal])* pub $field:ident: $value:ty = $kind:ty $([$tag:ident])?, )*
        }
        $( $check:expr )?
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name {
            $( $(#[doc = $doc])* pub $field: $value, )*
            $($extra_field)*
        }

        impl $crate::protocol::description::Table for $name {
            const ROWS: &'static [$crate::protocol::description::Row] =
                &[$( table_line!(row [$($doc)*] $kind $(, $tag)?), )*];
        }

        impl ::std::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                #[allow(unused_mut)]
                let mut shown = f.debug_struct(stringify!($name));
                $( shown.field(stringify!($field), &self.$field); )*
                payload! { @debug_extensions $payload self shown }
                shown.finish()
            }
        }

        impl $crate::protocol::operations::Payload for $name {
            fn encode(
                &self,
                version: $crate::Version,
            ) -> $crate::protocol::fields::Result<Vec<$crate::ttlv::Ttlv>> {
                $(
                    let check: fn(&$name) -> $crate::protocol::fields::Result<()> = $check;
                    check(self)?;
                )?
                #[allow(unused_mut)]
                let mut payload = $crate::protocol::fields::Writer::new(
                    $crate::spec::Tag::$payload,
                    version,
                )?;
                $( table_line!(put payload, &self.$field, $kind $(, $tag)?); )*
                payload! { @put_extensions $payload self payload }
                Ok(payload.into_fields())
            }

            fn decode(
                fields: &[$crate::ttlv::Ttlv],
                version: $crate::Version,
            ) -> $crate::protocol::fields::Result<$name> {
                #[allow(unused_mut)]
                let mut payload = $crate::protocol::fields::Reader::of_fields(
                    $crate::spec::Tag::$payload,
                    fields,
                    version,
                );
                #[allow(unused_mut)]
                let mut decoded = $name {
                    $( $field: table_line!(take payload, $kind $(, $tag)?), )*
                    $($extra_value)*
                };
                payload! { @take_extensions $payload decoded payload }
                payload.finish()?;
                $(
                    let check: fn(&$name) -> $crate::protocol::fields::Result<()> = $check;
                    check(&decoded)?;
                )?
                Ok(decoded)
            }
        }
    };
}

/// Declares which operation a request payload asks for and what answers it.
macro_rules! operation {
    ($request:ident, $operation:ident, $response:ident) => {
        impl $crate::protocol::operations::Operation for $request {
            const OPERATION: $crate::spec::Operation = $crate::spec::Operation::$operation;
            type Response = $response;
        }
    };
}
