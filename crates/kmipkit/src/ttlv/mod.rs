//! TTLV, KMIP's binary encoding.
//!
//! A message is a tree of items. Each item has a tag (which field it is), a
//! type, a length and a value; a [`Structure`](Value::Structure) item contains
//! other items. This module models that tree ([`Ttlv`], [`Value`]) and converts
//! it to and from bytes ([`encode`], [`decode`]).
//!
//! This layer knows nothing about operations or versions: it accepts every tag
//! outside the specification's *unused* ranges, including tags it does not know
//! (vendor extensions, or tags from a newer KMIP version), and every item type.
//! Checking that a message makes sense for a KMIP version is the job of the
//! `protocol` layer.
//!
//! Encoding rules: KMIP 2.0 §10.1, KMIP 2.1 §10.1 and KMIP 3.0 §10.1 (*TTLV*).
//! KMIP 3.0 adds the *Identifier*, *Reference* and *Name Reference* item types.
//!
//! ```
//! use kmipkit::spec::Tag;
//! use kmipkit::ttlv::{self, Ttlv, Value};
//!
//! let version = Ttlv::structure(Tag::ProtocolVersion, vec![
//!     Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(2)),
//!     Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(1)),
//! ]);
//! let bytes = ttlv::encode(&version)?;
//! assert_eq!(bytes.len(), 8 + 2 * 16);
//! assert_eq!(ttlv::decode(&bytes)?, version);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod decode;
mod encode;

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub use decode::{DecodeError, DecodeErrorKind, Limits, decode, decode_with, message_length};
pub use encode::{EncodeError, encode};
pub(crate) use encode::{encode_within, encoded_length};

use zeroize::Zeroize;

use crate::spec::{EXTENSION_TAGS, Enumeration, ItemType, Tag, UNUSED_TAGS};

/// Length of an item header: 3 bytes of tag, 1 of type and 4 of length.
pub const HEADER_LEN: usize = 8;

/// Items are aligned to this many bytes.
const ALIGNMENT: usize = 8;

/// One TTLV item: a tag and a value.
///
/// Its `{:?}` form shows the tree with the names of its tags and of its
/// enumeration values, and every value: bytes in hexadecimal, nothing
/// hidden (`codec::describe` is the form for logs).
#[derive(Clone, PartialEq, Eq)]
pub struct Ttlv {
    /// Which field this item is.
    pub tag: TagId,
    /// The item's value; its variant determines the item type.
    pub value: Value,
}

impl Ttlv {
    /// An item with the given tag and value.
    pub fn new(tag: impl Into<TagId>, value: Value) -> Ttlv {
        Ttlv {
            tag: tag.into(),
            value,
        }
    }

    /// A structure item containing `children`, in order.
    pub fn structure(tag: impl Into<TagId>, children: Vec<Ttlv>) -> Ttlv {
        Ttlv::new(tag, Value::Structure(children))
    }

    /// The items inside this structure; empty if this item is not a structure.
    pub fn children(&self) -> &[Ttlv] {
        match &self.value {
            Value::Structure(children) => children,
            _ => &[],
        }
    }

    /// The first child with the given tag.
    pub fn child(&self, tag: impl Into<TagId>) -> Option<&Ttlv> {
        let tag = tag.into();
        self.children().iter().find(|c| c.tag == tag)
    }

    /// Every child with the given tag, in order.
    pub fn children_with(&self, tag: impl Into<TagId>) -> impl Iterator<Item = &Ttlv> {
        let tag = tag.into();
        self.children().iter().filter(move |c| c.tag == tag)
    }

    /// The first item with the given tag: this one, or one inside it at any
    /// depth, in the order they are written.
    pub fn find(&self, tag: impl Into<TagId>) -> Option<&Ttlv> {
        let tag = tag.into();
        let mut left = vec![self];
        while let Some(item) = left.pop() {
            if item.tag == tag {
                return Some(item);
            }
            left.extend(item.children().iter().rev());
        }
        None
    }
}

/// The value of a TTLV item. Each variant is one KMIP item type.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// Other items, in order.
    Structure(Vec<Ttlv>),
    /// A 32-bit signed integer.
    Integer(i32),
    /// A 64-bit signed integer.
    LongInteger(i64),
    /// An arbitrary-precision integer as big-endian two's-complement bytes.
    ///
    /// Any length is accepted; the encoder sign-extends it to a multiple of
    /// eight bytes. The decoder returns the bytes as received, including that
    /// padding.
    BigInteger(Vec<u8>),
    /// An enumeration value (see the enums in [`crate::spec`]).
    Enumeration(u32),
    /// A boolean.
    Boolean(bool),
    /// A UTF-8 string.
    TextString(String),
    /// Raw bytes.
    ByteString(Vec<u8>),
    /// Seconds since the Unix epoch (1970-01-01T00:00:00Z).
    DateTime(i64),
    /// A duration in seconds.
    Interval(u32),
    /// Microseconds since the Unix epoch.
    DateTimeExtended(i64),
    /// A UTF-8 identifier (KMIP 3.0).
    Identifier(String),
    /// A UTF-8 reference (KMIP 3.0).
    Reference(String),
    /// A UTF-8 name reference (KMIP 3.0).
    NameReference(String),
}

impl Drop for Value {
    /// Overwrites bytes and text with zeros before the memory is released.
    ///
    /// A tree cannot tell a key from a certificate, so every byte string, big
    /// integer and string is wiped (see
    /// [`docs/secrets.md`](https://github.com/garaguv/KMIPKit/blob/main/docs/secrets.md)).
    fn drop(&mut self) {
        match self {
            Value::BigInteger(bytes) | Value::ByteString(bytes) => bytes.zeroize(),
            Value::TextString(text)
            | Value::Identifier(text)
            | Value::Reference(text)
            | Value::NameReference(text) => text.zeroize(),
            // One after another: a level inside another would take stack for
            // each, and a tree a program builds has no limit of depth.
            Value::Structure(items) => {
                let mut left = std::mem::take(items);
                while let Some(mut item) = left.pop() {
                    if let Value::Structure(inside) = &mut item.value {
                        left.append(inside);
                    }
                }
            }
            Value::Integer(_)
            | Value::LongInteger(_)
            | Value::Enumeration(_)
            | Value::Boolean(_)
            | Value::DateTime(_)
            | Value::Interval(_)
            | Value::DateTimeExtended(_) => {}
        }
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Value {
        Value::TextString(text.into())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Value {
        Value::TextString(text)
    }
}

/// An Integer.
impl From<i32> for Value {
    fn from(number: i32) -> Value {
        Value::Integer(number)
    }
}

/// A Long Integer.
impl From<i64> for Value {
    fn from(number: i64) -> Value {
        Value::LongInteger(number)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Value {
        Value::Boolean(value)
    }
}

impl From<&[u8]> for Value {
    fn from(bytes: &[u8]) -> Value {
        Value::ByteString(bytes.into())
    }
}

impl From<Vec<u8>> for Value {
    fn from(bytes: Vec<u8>) -> Value {
        Value::ByteString(bytes)
    }
}

/// A Date Time, of whole seconds: the last one before that instant.
impl From<SystemTime> for Value {
    fn from(time: SystemTime) -> Value {
        Value::DateTime(match time.duration_since(UNIX_EPOCH) {
            Ok(after) => after.as_secs() as i64,
            Err(before) => {
                let before = before.duration();
                -(before.as_secs() as i64) - i64::from(before.subsec_nanos() > 0)
            }
        })
    }
}

impl Value {
    /// The KMIP item type of this value.
    pub fn item_type(&self) -> ItemType {
        match self {
            Value::Structure(_) => ItemType::Structure,
            Value::Integer(_) => ItemType::Integer,
            Value::LongInteger(_) => ItemType::LongInteger,
            Value::BigInteger(_) => ItemType::BigInteger,
            Value::Enumeration(_) => ItemType::Enumeration,
            Value::Boolean(_) => ItemType::Boolean,
            Value::TextString(_) => ItemType::TextString,
            Value::ByteString(_) => ItemType::ByteString,
            Value::DateTime(_) => ItemType::DateTime,
            Value::Interval(_) => ItemType::Interval,
            Value::DateTimeExtended(_) => ItemType::DateTimeExtended,
            Value::Identifier(_) => ItemType::Identifier,
            Value::Reference(_) => ItemType::Reference,
            Value::NameReference(_) => ItemType::NameReference,
        }
    }
}

/// The tag of a TTLV item: any 3-byte value outside the specification's unused
/// ranges.
///
/// Unlike [`Tag`], which lists the tags the specification defines, a `TagId`
/// can also hold tags this library does not know, such as vendor extensions.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TagId(u32);

impl TagId {
    /// The largest value that fits in the 3-byte tag field.
    const MAX: u32 = 0x00FF_FFFF;

    /// No tag of any message: marks, in an item of `kmipkit_c`, what its
    /// structure refused. No encoder writes it.
    #[doc(hidden)]
    pub const REFUSED: TagId = TagId(0);

    /// A tag from its numeric value. Fails if the value does not fit in three
    /// bytes or is in a range the specification marks as unused.
    pub fn new(raw: u32) -> Result<TagId, InvalidTag> {
        if raw > TagId::MAX || UNUSED_TAGS.iter().any(|r| r.contains(&raw)) {
            return Err(InvalidTag(raw));
        }
        Ok(TagId(raw))
    }

    /// The numeric value.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// The specification tag with this value, if this library knows it.
    pub fn known(self) -> Option<Tag> {
        Tag::from_value(self.0)
    }

    /// Whether this tag is in the range reserved for vendor extensions.
    pub fn is_extension(self) -> bool {
        EXTENSION_TAGS.contains(&self.0)
    }
}

impl From<Tag> for TagId {
    fn from(tag: Tag) -> TagId {
        TagId(tag.value())
    }
}

impl PartialEq<Tag> for TagId {
    fn eq(&self, other: &Tag) -> bool {
        self.0 == other.value()
    }
}

impl fmt::Debug for TagId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.known() {
            Some(tag) => write!(f, "{tag:?}"),
            None => write!(f, "TagId({:#08X})", self.0),
        }
    }
}

impl fmt::Display for TagId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.known() {
            Some(tag) => f.write_str(tag.name()),
            None => write!(f, "{:#08X}", self.0),
        }
    }
}

/// Error returned by [`TagId::new`] for a value that is not a valid tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTag(pub u32);

impl fmt::Display for InvalidTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#X} is not a valid KMIP tag", self.0)
    }
}

impl std::error::Error for InvalidTag {}

/// Number of padding bytes needed after `len` bytes to reach the alignment.
const fn padding(len: usize) -> usize {
    (ALIGNMENT - len % ALIGNMENT) % ALIGNMENT
}

#[cfg(test)]
mod tests;
