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

use std::marker::PhantomData;

use super::attributes::Attribute;
use super::fields::{self, Item, Reader, Result, Writer};
use super::{Enumerated, Error, Identifier};
use crate::spec::{self, Enumeration, Mask, Tag};
use crate::ttlv::{Ttlv, Value};
use crate::{Secret, Version};

// --- How a value is encoded as one item -------------------------------------------

/// A way of writing a value as one item. The implementors are markers, named
/// like the specification's *Encoding* column.
pub(crate) trait Encoding {
    /// The Rust type of the value.
    type Value;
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

/// A Byte String that holds a secret (see [`Secret`]).
pub(crate) struct SecretByteString;

impl Encoding for SecretByteString {
    type Value = Secret<Vec<u8>>;

    fn encode(value: &Secret<Vec<u8>>, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::item(tag, Value::ByteString(value.to_vec()), version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<Secret<Vec<u8>>> {
        fields::bytes(item)
    }
}

/// An Enumeration with a table in the specification.
pub(crate) struct Enumerate<T>(PhantomData<T>);

impl<T: Enumeration> Encoding for Enumerate<T> {
    type Value = Enumerated<T>;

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

    fn encode(value: &T, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::item(tag, Value::Integer(value.bits() as i32), version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<T> {
        fields::integer(item).map(|bits| T::from_bits(bits as u32))
    }
}

/// A value with its own type, usually a structure.
pub(crate) struct Typed<T>(PhantomData<T>);

impl<T: Item> Encoding for Typed<T> {
    type Value = T;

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

// --- How often a field appears ----------------------------------------------------

/// A way of writing a value as the fields with one tag of a structure.
pub(crate) trait Field {
    /// The Rust type of the value.
    type Value;
    fn put(structure: &mut Writer, tag: Tag, value: &Self::Value) -> Result<()>;
    fn take(structure: &mut Reader<'_>, tag: Tag) -> Result<Self::Value>;
}

/// A field that must be present ("Yes" in the specification's tables).
pub(crate) struct Required<E>(PhantomData<E>);

impl<E: Encoding> Field for Required<E> {
    type Value = E::Value;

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

// --- The tables -------------------------------------------------------------------

/// How a structure is made outside the crate, where it is `#[non_exhaustive]`:
/// `new`, with what every version of KMIP requires, and `with`. One that requires
/// nothing has its `Default`, and no `new`.
///
/// `new` never gets another argument: what a later version requires is an
/// `Option` here.
macro_rules! made {
    ($name:ident) => {
        impl $name {
            /// The same, with what `change` puts in its fields.
            #[must_use]
            pub fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
                change(&mut self);
                self
            }
        }
    };
    ($name:ident {} [$($rest:ident)*] [$($extra:tt)*]) => {
        made! { $name }
    };
    ($name:ident { $($field:ident: $value:ty,)+ } [$($rest:ident)*] [$($extra:tt)*]) => {
        impl $name {
            /// With what it always needs. The rest, which is absent, is by field.
            #[must_use]
            pub fn new($($field: impl Into<$value>),+) -> $name {
                $name {
                    $( $field: $field.into(), )+
                    $( $rest: ::std::default::Default::default(), )*
                    $($extra)*
                }
            }
        }

        made! { $name }
    };
}

/// [`made!`] of the table of a structure: what is `Required` goes in `new`, but
/// for a list of attributes, which may be empty.
macro_rules! made_of {
    ($name:ident [$($needs:tt)*] [$($rest:ident)*] [$($extra:tt)*] {}) => {
        made! { $name { $($needs)* } [$($rest)*] [$($extra)*] }
    };
    ($name:ident [$($needs:tt)*] [$($rest:ident)*] $extra:tt {
        $(#[$meta:meta])* pub $field:ident: Vec<Attribute> = $($more:tt)*
    }) => {
        made_of! { @kind $name [$($needs)*] [$($rest)* $field] $extra { $($more)* } }
    };
    ($name:ident [$($needs:tt)*] [$($rest:ident)*] $extra:tt {
        $(#[$meta:meta])* pub $field:ident: $value:ty = Required $($more:tt)*
    }) => {
        made_of! { @kind $name [$($needs)* $field: $value,] [$($rest)*] $extra { $($more)* } }
    };
    ($name:ident [$($needs:tt)*] [$($rest:ident)*] $extra:tt {
        $(#[$meta:meta])* pub $field:ident: $value:ty = $($more:tt)*
    }) => {
        made_of! { @kind $name [$($needs)*] [$($rest)* $field] $extra { $($more)* } }
    };
    // What is left of the kind of a field, up to its tag.
    (@kind $name:ident $needs:tt $rest:tt $extra:tt { [$tag:ident], $($more:tt)* }) => {
        made_of! { $name $needs $rest $extra { $($more)* } }
    };
    (@kind $name:ident $needs:tt $rest:tt $extra:tt { $skipped:tt $($more:tt)* }) => {
        made_of! { @kind $name $needs $rest $extra { $($more)* } }
    };
}

/// Declares a structure and its `Item` implementation from a table of
/// fields. See the [module documentation](self).
macro_rules! structure {
    ($(#[$meta:meta])* pub struct $name:ident { $($fields:tt)* }) => {
        structure! { @declare $(#[$meta])* pub struct $name { $($fields)* } }
        made_of! { $name [] [] [] { $($fields)* } }
    };
    (
        @declare $(#[$meta:meta])*
        pub struct $name:ident {
            $( $(#[$field_meta:meta])* pub $field:ident: $value:ty = $kind:ty [$tag:ident], )*
        }
    ) => {
        $(#[$meta])*
        #[non_exhaustive]
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $( $(#[$field_meta])* pub $field: $value, )*
        }

        impl $crate::protocol::fields::Item for $name {
            fn encode(
                &self,
                tag: $crate::spec::Tag,
                version: $crate::Version,
            ) -> $crate::protocol::fields::Result<$crate::ttlv::Ttlv> {
                #[allow(unused_mut)]
                let mut structure = $crate::protocol::fields::Writer::new(tag, version)?;
                $( <$kind as $crate::protocol::layout::Field>::put(
                    &mut structure,
                    $crate::spec::Tag::$tag,
                    &self.$field,
                )?; )*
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
                    $( $field: <$kind as $crate::protocol::layout::Field>::take(
                        &mut structure,
                        $crate::spec::Tag::$tag,
                    )?, )*
                };
                structure.finish()?;
                Ok(decoded)
            }
        }
    };
}

/// Declares a request or response payload and its `Payload` implementation
/// from a table of fields. `in RequestPayload` or `in ResponsePayload` says
/// which of the two it is; a response also gets the `raw_ttlv`, `raw_json`
/// and `raw_xml` fields ([`Raw`](super::operations::Raw)), `extensions` (the
/// fields with a vendor's tag, which it keeps instead of failing) and
/// `unread_attributes`, and implements `Response`. See the [module documentation](self).
macro_rules! payload {
    // A response also has the raw fields and implements `Response`.
    (
        $(#[$meta:meta])*
        pub struct $name:ident in ResponsePayload { $($fields:tt)* }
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
        }

        made_of! { $name [] [] [
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
            raw_ttlv: $crate::protocol::operations::Raw::default(),
            raw_json: $crate::protocol::operations::Raw::default(),
            raw_xml: $crate::protocol::operations::Raw::default(),
        ] { $($fields)* } }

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
    ) => {
        payload! { @declare [$(#[$meta])*] $name RequestPayload [] [] { $($fields)* } }
        made_of! { $name [] [] [] { $($fields)* } }
    };
    (
        @declare [$(#[$meta:meta])*] $name:ident $payload:ident
        [$($extra_field:tt)*] [$($extra_value:tt)*]
        {
            $( $(#[$field_meta:meta])* pub $field:ident: $value:ty = $kind:ty [$tag:ident], )*
        }
    ) => {
        $(#[$meta])*
        #[non_exhaustive]
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name {
            $( $(#[$field_meta])* pub $field: $value, )*
            $($extra_field)*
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
                #[allow(unused_mut)]
                let mut payload = $crate::protocol::fields::Writer::new(
                    $crate::spec::Tag::$payload,
                    version,
                )?;
                $( <$kind as $crate::protocol::layout::Field>::put(
                    &mut payload,
                    $crate::spec::Tag::$tag,
                    &self.$field,
                )?; )*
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
                    $( $field: <$kind as $crate::protocol::layout::Field>::take(
                        &mut payload,
                        $crate::spec::Tag::$tag,
                    )?, )*
                    $($extra_value)*
                };
                payload! { @take_extensions $payload decoded payload }
                payload.finish()?;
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
