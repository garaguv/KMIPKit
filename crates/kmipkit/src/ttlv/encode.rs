//! TTLV encoder.

use std::fmt;

use super::{HEADER_LEN, Limits, TagId, Ttlv, Value, padding};
use crate::spec::Enumeration;

/// Encodes one item (usually a whole message) to bytes.
///
/// Fails only if the tree is deeper than [`Limits::default`] allows, an item
/// is longer than the 4-byte length field can express, or a tag is none.
///
/// The buffer is allocated once, at its final size: a buffer that grows
/// leaves copies of what it held, which nothing could erase afterwards.
pub fn encode(item: &Ttlv) -> Result<Vec<u8>, EncodeError> {
    encode_within(item, &Limits::default())
}

/// Like [`encode`], for a tree as deep as `limits` allow: the TTLV of a
/// JSON or XML message read with those limits.
pub(crate) fn encode_within(item: &Ttlv, limits: &Limits) -> Result<Vec<u8>, EncodeError> {
    // The only one that is no tag. Not in what calls itself, which would take stack
    // for it in each level.
    if item.find(TagId::REFUSED).is_some() {
        return Err(EncodeError::InvalidTag);
    }
    let length = encoded_length(item, 1, limits.depth())?;
    let mut out = Vec::with_capacity(length);
    write_item(&mut out, item)?;
    debug_assert_eq!(out.len(), length);
    Ok(out)
}

/// The number of bytes `item` takes when encoded, padding included. Fails
/// if it is nested deeper than `max_depth`, or if a value is longer than
/// its length field can say: before anything is reserved for it.
pub(crate) fn encoded_length(
    item: &Ttlv,
    depth: usize,
    max_depth: usize,
) -> Result<usize, EncodeError> {
    if depth > max_depth {
        return Err(EncodeError::TooDeep { max_depth });
    }
    let value = match &item.value {
        Value::Structure(children) => {
            let mut total: usize = 0;
            for child in children {
                let child = encoded_length(child, depth + 1, max_depth)?;
                total = total.checked_add(child).ok_or(EncodeError::TooLong)?;
            }
            total
        }
        Value::Integer(_) | Value::Enumeration(_) | Value::Interval(_) => 4,
        Value::LongInteger(_)
        | Value::DateTime(_)
        | Value::DateTimeExtended(_)
        | Value::Boolean(_) => 8,
        Value::BigInteger(bytes) => bytes
            .len()
            .checked_add(big_integer_extension(bytes))
            .ok_or(EncodeError::TooLong)?,
        Value::TextString(s)
        | Value::Identifier(s)
        | Value::Reference(s)
        | Value::NameReference(s) => s.len(),
        Value::ByteString(bytes) => bytes.len(),
    };
    item_length(value)
}

/// The bytes an item whose value is `value` bytes long takes: its header,
/// its value and its padding. Fails if the 4-byte length field cannot say
/// `value`.
fn item_length(value: usize) -> Result<usize, EncodeError> {
    u32::try_from(value).map_err(|_| EncodeError::TooLong)?;
    HEADER_LEN
        .checked_add(value)
        .and_then(|length| length.checked_add(padding(value)))
        .ok_or(EncodeError::TooLong)
}

/// Error returned by [`encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// Structures are nested deeper than the limit.
    TooDeep {
        /// The maximum nesting depth.
        max_depth: usize,
    },
    /// An item's value is longer than `u32::MAX` bytes.
    TooLong,
    /// An item has no tag that KMIP allows.
    InvalidTag,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::TooDeep { max_depth } => {
                write!(f, "structures are nested deeper than {max_depth} levels")
            }
            EncodeError::TooLong => f.write_str("an item is longer than 4 GiB"),
            EncodeError::InvalidTag => f.write_str("an item has no tag that KMIP allows"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// Appends `item`, whose depth [`encoded_length`] has already checked.
fn write_item(out: &mut Vec<u8>, item: &Ttlv) -> Result<(), EncodeError> {
    let header_at = out.len();
    out.extend_from_slice(&item.tag.raw().to_be_bytes()[1..]);
    out.push(item_type_byte(&item.value));
    out.extend_from_slice(&[0; 4]); // length, filled in below

    let value_at = out.len();
    match &item.value {
        Value::Structure(children) => {
            for child in children {
                write_item(out, child)?;
            }
        }
        Value::Integer(v) => out.extend_from_slice(&v.to_be_bytes()),
        Value::LongInteger(v) | Value::DateTime(v) | Value::DateTimeExtended(v) => {
            out.extend_from_slice(&v.to_be_bytes());
        }
        Value::BigInteger(bytes) => {
            // Sign-extend to a multiple of eight bytes; the extension is part of
            // the value and counted in the length.
            let fill = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                0xFF
            } else {
                0x00
            };
            out.resize(out.len() + big_integer_extension(bytes), fill);
            out.extend_from_slice(bytes);
        }
        Value::Enumeration(v) | Value::Interval(v) => out.extend_from_slice(&v.to_be_bytes()),
        Value::Boolean(v) => out.extend_from_slice(&u64::from(*v).to_be_bytes()),
        Value::TextString(s)
        | Value::Identifier(s)
        | Value::Reference(s)
        | Value::NameReference(s) => out.extend_from_slice(s.as_bytes()),
        Value::ByteString(bytes) => out.extend_from_slice(bytes),
    }

    let length = out.len() - value_at;
    let length_field = u32::try_from(length).map_err(|_| EncodeError::TooLong)?;
    out[header_at + 4..header_at + HEADER_LEN].copy_from_slice(&length_field.to_be_bytes());
    // Padding follows the value and is not counted in the length.
    out.resize(out.len() + padding(length), 0);
    Ok(())
}

fn item_type_byte(value: &Value) -> u8 {
    u8::try_from(value.item_type().value()).expect("item type values fit in one byte")
}

/// How many bytes of sign go before those of a Big Integer to make its
/// length a multiple of eight. An integer of no bytes is written as zero:
/// eight of them.
fn big_integer_extension(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        super::ALIGNMENT
    } else {
        padding(bytes.len())
    }
}

#[cfg(test)]
mod length_tests {
    use super::{EncodeError, item_length};

    /// A value too long for its length field is refused while the length
    /// is counted, before the buffer is reserved: not after reserving more
    /// than 4 GiB.
    #[test]
    fn a_value_longer_than_its_length_field_is_refused_before_reserving() {
        assert_eq!(item_length(0), Ok(8));
        assert_eq!(item_length(5), Ok(16));
        let longest = usize::try_from(u32::MAX).unwrap();
        if let Some(too_long) = longest.checked_add(1) {
            assert!(item_length(longest).is_ok());
            assert_eq!(item_length(too_long), Err(EncodeError::TooLong));
        }
        assert_eq!(item_length(usize::MAX), Err(EncodeError::TooLong));
    }
}
