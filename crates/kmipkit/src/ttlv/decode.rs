//! TTLV decoder.

use std::fmt;

use super::{HEADER_LEN, InvalidTag, TagId, Ttlv, Value, padding};
use crate::spec::{Enumeration, ItemType};

/// Bounds that protect the decoder against hostile or broken input.
///
/// It is `#[non_exhaustive]`, so that a bound added later is not a breaking
/// change: start from `Limits::default()` and change the fields wanted. A field
/// of 0 is its default, as in the other languages.
///
/// ```
/// let mut limits = kmipkit::ttlv::Limits::default();
/// limits.max_message_size = 1024 * 1024;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Largest accepted message, in bytes, including its header. 0: 16 MiB,
    /// the default.
    pub max_message_size: usize,
    /// Deepest accepted nesting of structures (the outermost item is depth 1),
    /// in TTLV, JSON and XML alike. 0: 64, the default.
    ///
    /// At most [`Limits::DEEPEST`] (128): a larger value is taken as 128.
    /// The decoders recurse once per level, so a deeper message could
    /// overflow the stack of the thread that reads it, which no limit may
    /// allow.
    pub max_depth: usize,
    /// The most items a message may have, counting each structure and each
    /// field, in TTLV, JSON and XML alike. 0: the default, 262,144, or one
    /// for each 64 bytes of `max_message_size` if that is more.
    ///
    /// An item takes 8 bytes of a message and up to some 180 of memory once
    /// it is read: the size of a message alone does not bound what reading it
    /// costs.
    pub max_message_items: usize,
}

impl Limits {
    /// The deepest nesting any `Limits` accept, whatever
    /// [`max_depth`](Limits::max_depth) says: twice the default, and far
    /// below what overflows the stack of any thread (a thread of 512 KiB
    /// reads some 400 levels of JSON, the deepest of the three encodings
    /// for the stack).
    pub const DEEPEST: usize = 128;

    const SIZE: usize = 16 * 1024 * 1024;
    const DEPTH: usize = 64;
    const ITEMS: usize = 256 * 1024;

    /// The size the decoders accept: `max_message_size`, or its default if 0.
    #[doc(hidden)]
    pub fn size(&self) -> usize {
        match self.max_message_size {
            0 => Limits::SIZE,
            size => size,
        }
    }

    /// The nesting the decoders accept: `max_depth`, or its default if 0, at
    /// most [`DEEPEST`](Limits::DEEPEST).
    pub(crate) fn depth(&self) -> usize {
        match self.max_depth {
            0 => Limits::DEPTH,
            depth => depth.min(Limits::DEEPEST),
        }
    }

    /// The items the decoders accept: `max_message_items`, or its default if 0.
    pub(crate) fn items(&self) -> usize {
        match self.max_message_items {
            0 => Limits::ITEMS.max(self.size() / 64),
            items => items,
        }
    }
}

impl Default for Limits {
    /// 16 MiB, 64 levels and 262,144 items: far above what real KMIP messages
    /// need.
    fn default() -> Limits {
        Limits {
            max_message_size: Limits::SIZE,
            max_depth: Limits::DEPTH,
            // Not the number: it grows with the size a program sets.
            max_message_items: 0,
        }
    }
}

/// Decodes exactly one item from `bytes`, however many: they are in memory
/// already, and their size was limited where they came from (a connection:
/// `max_message_size`). The nesting keeps its default limit, 64 levels, which
/// protects the stack, and the number of items has none. [`decode_with`] is for
/// bytes the program does not trust.
pub fn decode(bytes: &[u8]) -> Result<Ttlv, DecodeError> {
    let limits = Limits {
        max_message_size: usize::MAX,
        max_message_items: usize::MAX,
        ..Limits::default()
    };
    decode_with(bytes, &limits)
}

/// Decodes exactly one item from `bytes`, within `limits`. Trailing bytes are
/// an error.
pub fn decode_with(bytes: &[u8], limits: &Limits) -> Result<Ttlv, DecodeError> {
    if bytes.len() > limits.size() {
        return Err(DecodeError::at(0, DecodeErrorKind::TooLarge));
    }
    let mut reader = Reader {
        bytes,
        limits,
        left: limits.items(),
    };
    let (item, end) = reader.item(0, 1)?;
    if end != bytes.len() {
        return Err(DecodeError::at(end, DecodeErrorKind::TrailingBytes));
    }
    Ok(item)
}

/// Total length in bytes (header included) of the message that starts with
/// `header`, for reading a message from a stream.
///
/// The header must be that of a structure, as every KMIP message is.
pub fn message_length(header: &[u8; HEADER_LEN], limits: &Limits) -> Result<usize, DecodeError> {
    let item_type = header[3];
    if ItemType::from_value(u32::from(item_type)) != Some(ItemType::Structure) {
        return Err(DecodeError::at(3, DecodeErrorKind::NotAStructure));
    }
    let length = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let total = usize::try_from(length)
        .ok()
        .and_then(|l| l.checked_add(HEADER_LEN))
        .filter(|t| *t <= limits.size())
        .ok_or(DecodeError::at(4, DecodeErrorKind::TooLarge))?;
    Ok(total)
}

/// Error returned by the decoder: what went wrong and where.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeError {
    /// Byte offset in the input where the problem was found.
    pub offset: usize,
    /// What went wrong.
    pub kind: DecodeErrorKind,
}

/// The kinds of [`DecodeError`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// The input ends in the middle of an item.
    Truncated,
    /// Bytes remain after the item.
    TrailingBytes,
    /// The input exceeds [`Limits::max_message_size`].
    TooLarge,
    /// Structures are nested deeper than [`Limits::max_depth`], or than
    /// [`Limits::DEEPEST`] if that is less.
    TooDeep,
    /// The message has more items than [`Limits::max_message_items`].
    TooManyItems,
    /// The tag is in a range the specification marks as unused.
    InvalidTag(u32),
    /// The type byte is not a KMIP item type.
    UnknownItemType(u8),
    /// The length is not allowed for the item type.
    InvalidLength {
        /// The item type.
        item_type: ItemType,
        /// The length found.
        length: u32,
    },
    /// A boolean whose value is neither 0 nor 1.
    InvalidBoolean(u64),
    /// A text value that is not valid UTF-8.
    InvalidUtf8,
    /// A structure's children do not end exactly at the structure's end.
    StructureOverrun,
    /// The message does not start with a structure.
    NotAStructure,
    /// What a transport of the program says is wrong with the answer, in its
    /// words: the library read nothing of it. From 1.6.0 on.
    Other(String),
}

impl DecodeError {
    /// What a transport of the program found wrong in an answer, in its words:
    /// for the [`Framing`](crate::transport::Error::Framing) it fails with.
    /// From 1.6.0 on.
    pub fn other(reason: impl Into<String>) -> DecodeError {
        DecodeError::at(0, DecodeErrorKind::Other(reason.into()))
    }

    fn at(offset: usize, kind: DecodeErrorKind) -> DecodeError {
        DecodeError { offset, kind }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !matches!(self.kind, DecodeErrorKind::Other(_)) {
            write!(f, "invalid TTLV at byte {}: ", self.offset)?;
        }
        match &self.kind {
            DecodeErrorKind::Truncated => f.write_str("input ends in the middle of an item"),
            DecodeErrorKind::TrailingBytes => f.write_str("unexpected bytes after the item"),
            DecodeErrorKind::TooLarge => f.write_str("message exceeds the size limit"),
            DecodeErrorKind::TooDeep => f.write_str("structures nested too deeply"),
            DecodeErrorKind::TooManyItems => f.write_str("message exceeds the item limit"),
            DecodeErrorKind::InvalidTag(t) => write!(f, "{}", InvalidTag(*t)),
            DecodeErrorKind::UnknownItemType(t) => write!(f, "unknown item type {t:#04X}"),
            DecodeErrorKind::InvalidLength { item_type, length } => {
                write!(f, "length {length} is not allowed for {}", item_type.name())
            }
            DecodeErrorKind::InvalidBoolean(v) => write!(f, "boolean value {v} is not 0 or 1"),
            DecodeErrorKind::InvalidUtf8 => f.write_str("text is not valid UTF-8"),
            DecodeErrorKind::StructureOverrun => {
                f.write_str("structure contents do not match its length")
            }
            DecodeErrorKind::NotAStructure => f.write_str("a message must be a structure"),
            DecodeErrorKind::Other(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for DecodeError {}

struct Reader<'a> {
    bytes: &'a [u8],
    limits: &'a Limits,
    /// How many more items are accepted.
    left: usize,
}

impl Reader<'_> {
    /// Reads the item at `at`; returns it and the offset just after its padding.
    fn item(&mut self, at: usize, depth: usize) -> Result<(Ttlv, usize), DecodeError> {
        if depth > self.limits.depth() {
            return Err(DecodeError::at(at, DecodeErrorKind::TooDeep));
        }
        self.left =
            (self.left.checked_sub(1)).ok_or(DecodeError::at(at, DecodeErrorKind::TooManyItems))?;
        let header = self.slice(at, HEADER_LEN)?;
        let raw_tag = u32::from_be_bytes([0, header[0], header[1], header[2]]);
        let tag = TagId::new(raw_tag)
            .map_err(|_| DecodeError::at(at, DecodeErrorKind::InvalidTag(raw_tag)))?;
        let item_type = ItemType::from_value(u32::from(header[3])).ok_or(DecodeError::at(
            at + 3,
            DecodeErrorKind::UnknownItemType(header[3]),
        ))?;
        let length = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let invalid_length =
            || DecodeError::at(at + 4, DecodeErrorKind::InvalidLength { item_type, length });

        if let Some(fixed) = fixed_length(item_type) {
            if length != fixed {
                return Err(invalid_length());
            }
        } else if must_be_aligned(item_type) && !(length as usize).is_multiple_of(super::ALIGNMENT)
        {
            return Err(invalid_length());
        }
        // An integer of no bytes has no value; the text encodings cannot
        // even write one.
        if item_type == ItemType::BigInteger && length == 0 {
            return Err(invalid_length());
        }

        let value_at = at + HEADER_LEN;
        let len = length as usize;
        let value_bytes = self.slice(value_at, len)?;
        let end = value_at + len + padding(len);
        self.slice(value_at + len, padding(len))?; // the padding must be present

        let value = match item_type {
            ItemType::Structure => {
                let mut children = Vec::new();
                let mut pos = value_at;
                while pos < value_at + len {
                    let (child, next) = self.item(pos, depth + 1)?;
                    if next > value_at + len {
                        return Err(DecodeError::at(pos, DecodeErrorKind::StructureOverrun));
                    }
                    children.push(child);
                    pos = next;
                }
                Value::Structure(children)
            }
            ItemType::Integer => Value::Integer(i32::from_be_bytes(array(value_bytes))),
            ItemType::LongInteger => Value::LongInteger(i64::from_be_bytes(array(value_bytes))),
            ItemType::BigInteger => Value::BigInteger(value_bytes.to_vec()),
            ItemType::Enumeration => Value::Enumeration(u32::from_be_bytes(array(value_bytes))),
            ItemType::Boolean => match u64::from_be_bytes(array(value_bytes)) {
                0 => Value::Boolean(false),
                1 => Value::Boolean(true),
                other => {
                    return Err(DecodeError::at(
                        value_at,
                        DecodeErrorKind::InvalidBoolean(other),
                    ));
                }
            },
            ItemType::TextString => Value::TextString(utf8(value_bytes, value_at)?),
            ItemType::ByteString => Value::ByteString(value_bytes.to_vec()),
            ItemType::DateTime => Value::DateTime(i64::from_be_bytes(array(value_bytes))),
            ItemType::Interval => Value::Interval(u32::from_be_bytes(array(value_bytes))),
            ItemType::DateTimeExtended => {
                Value::DateTimeExtended(i64::from_be_bytes(array(value_bytes)))
            }
            ItemType::Identifier => Value::Identifier(utf8(value_bytes, value_at)?),
            ItemType::Reference => Value::Reference(utf8(value_bytes, value_at)?),
            ItemType::NameReference => Value::NameReference(utf8(value_bytes, value_at)?),
        };
        Ok((Ttlv { tag, value }, end))
    }

    fn slice(&self, at: usize, len: usize) -> Result<&[u8], DecodeError> {
        at.checked_add(len)
            .and_then(|end| self.bytes.get(at..end))
            .ok_or(DecodeError::at(at, DecodeErrorKind::Truncated))
    }
}

/// The only allowed length for fixed-size item types (spec Table *Allowed Item
/// Length Values*).
fn fixed_length(item_type: ItemType) -> Option<u32> {
    match item_type {
        ItemType::Integer | ItemType::Enumeration | ItemType::Interval => Some(4),
        ItemType::LongInteger
        | ItemType::Boolean
        | ItemType::DateTime
        | ItemType::DateTimeExtended => Some(8),
        ItemType::Structure
        | ItemType::BigInteger
        | ItemType::TextString
        | ItemType::ByteString
        | ItemType::Identifier
        | ItemType::Reference
        | ItemType::NameReference => None,
    }
}

/// Variable-length types whose length must be a multiple of eight.
fn must_be_aligned(item_type: ItemType) -> bool {
    matches!(item_type, ItemType::Structure | ItemType::BigInteger)
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes
        .try_into()
        .expect("length checked against the item type")
}

fn utf8(bytes: &[u8], at: usize) -> Result<String, DecodeError> {
    // Checked before it is copied: the copy in the error of `from_utf8` would
    // not be erased.
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| DecodeError::at(at, DecodeErrorKind::InvalidUtf8))
}
