//! The `{:?}` form of a TTLV tree: its structure, the names of its tags and
//! of its enumeration values, and every value, bytes in hexadecimal.
//!
//! It shows what the derived form showed, in a form people can read: a raw
//! tree does not know which of its bytes are a key, so nothing is hidden
//! ([`describe`](super::describe) is the form safe for logs).

use std::fmt;

use super::describe::{holds_secrets, is_hidden};
use super::{Naming, Syntax, datetime, enumeration_text, hex_bytes, mask_text, tag_label};
use crate::ttlv::{TagId, Ttlv, Value};

/// The latest second `datetime::format` is given: the end of year 9999.
/// Later (and earlier than year -9999) a date is shown as its number.
const LAST_DATE: i64 = 253_402_300_799;

/// `Tag: value`, and a structure as its items between braces:
///
/// ```
/// use kmipkit::spec::Tag;
/// use kmipkit::ttlv::{Ttlv, Value};
///
/// let block = Ttlv::structure(
///     Tag::KeyBlock,
///     vec![
///         Ttlv::new(Tag::KeyFormatType, Value::Enumeration(1)),
///         Ttlv::new(Tag::KeyMaterial, Value::ByteString(vec![0xAB, 0x01])),
///     ],
/// );
/// assert_eq!(
///     format!("{block:?}"),
///     "KeyBlock: {KeyFormatType: Enumeration(Raw), KeyMaterial: ByteString(AB01)}"
/// );
/// ```
impl fmt::Debug for Ttlv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", tag_label(self.tag))?;
        value(Some(self.tag), &self.value, f)
    }
}

/// As in [`Ttlv`]'s; without a tag, an enumeration value is its number.
impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        value(None, self, f)
    }
}

/// The `{:?}` form of the raw trees a typed value holds (the fields a vendor
/// added to a response, the payload of a *Poll*): that of [`Ttlv`], with what
/// [`describe`](super::describe) hides hidden, since a typed value may be
/// logged.
pub(crate) struct Hidden<'a>(pub(crate) &'a [Ttlv]);

impl fmt::Debug for Hidden<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|item| HiddenItem(item, false)))
            .finish()
    }
}

/// An item, and whether it is inside one that holds secrets.
struct HiddenItem<'a>(&'a Ttlv, bool);

impl fmt::Debug for HiddenItem<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let HiddenItem(item, inside) = *self;
        match &item.value {
            Value::Structure(children) => {
                let inside = holds_secrets(item.tag, inside);
                write!(f, "{}: ", tag_label(item.tag))?;
                f.debug_set()
                    .entries(children.iter().map(|child| HiddenItem(child, inside)))
                    .finish()
            }
            Value::ByteString(bytes) | Value::BigInteger(bytes) => {
                write!(
                    f,
                    "{}: ({} bytes, hidden)",
                    tag_label(item.tag),
                    bytes.len()
                )
            }
            _ if is_hidden(item, inside) => write!(f, "{}: (hidden)", tag_label(item.tag)),
            _ => item.fmt(f),
        }
    }
}

/// Writes the value of an item. A structure is its items between braces,
/// one per line in `{:#?}`; any other value is `Type(value)` on one line.
fn value(tag: Option<TagId>, value: &Value, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match value {
        Value::Structure(children) => f.debug_set().entries(children).finish(),
        Value::Integer(v) => {
            match tag.and_then(|tag| mask_text(tag, *v, Syntax::Json, &Naming::default(), None)) {
                Some(bits) => write!(f, "Integer({bits})"),
                None => write!(f, "Integer({v})"),
            }
        }
        Value::LongInteger(v) => write!(f, "LongInteger({v})"),
        Value::BigInteger(bytes) => write!(f, "BigInteger({})", hex_bytes(bytes)),
        Value::Enumeration(v) => match tag {
            Some(tag) => write!(
                f,
                "Enumeration({})",
                enumeration_text(tag, *v, &Naming::default(), None)
            ),
            None => write!(f, "Enumeration(0x{v:08X})"),
        },
        Value::Boolean(v) => write!(f, "Boolean({v})"),
        Value::TextString(s) => write!(f, "TextString({s:?})"),
        Value::ByteString(bytes) => write!(f, "ByteString({})", hex_bytes(bytes)),
        Value::DateTime(seconds) if (-LAST_DATE..=LAST_DATE).contains(seconds) => {
            write!(f, "DateTime({})", datetime::format(*seconds))
        }
        Value::DateTime(seconds) => write!(f, "DateTime({seconds})"),
        Value::Interval(v) => write!(f, "Interval({v})"),
        Value::DateTimeExtended(v) => write!(f, "DateTimeExtended({v})"),
        Value::Identifier(s) => write!(f, "Identifier({s:?})"),
        Value::Reference(s) => write!(f, "Reference({s:?})"),
        Value::NameReference(s) => write!(f, "NameReference({s:?})"),
    }
}

#[cfg(test)]
mod tests {
    use crate::spec::Tag;
    use crate::ttlv::{Ttlv, Value};
    use crate::vendors::cosmian;

    #[test]
    fn a_tree_reads_with_its_names_and_every_value() {
        let usage = 0x0000_0004 | 0x0000_0008; // Encrypt | Decrypt
        let tree = Ttlv::structure(
            Tag::Attributes,
            vec![
                Ttlv::new(Tag::CryptographicAlgorithm, Value::Enumeration(3)),
                Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(usage)),
                Ttlv::new(Tag::CryptographicLength, Value::Integer(256)),
                Ttlv::new(Tag::ActivationDate, Value::DateTime(1_700_000_000)),
                Ttlv::new(Tag::UniqueIdentifier, Value::TextString("k\"1".into())),
                Ttlv::new(Tag::KeyMaterial, Value::BigInteger(vec![0x80, 0])),
                Ttlv::new(Tag::ActivationDate, Value::DateTime(i64::MAX)),
            ],
        );
        assert_eq!(
            format!("{tree:?}"),
            "Attributes: {CryptographicAlgorithm: Enumeration(AES), \
             CryptographicUsageMask: Integer(Encrypt|Decrypt), \
             CryptographicLength: Integer(256), \
             ActivationDate: DateTime(2023-11-14T22:13:20+00:00), \
             UniqueIdentifier: TextString(\"k\\\"1\"), \
             KeyMaterial: BigInteger(8000), \
             ActivationDate: DateTime(9223372036854775807)}"
        );
        assert_eq!(
            format!("{:?}", Value::Enumeration(3)),
            "Enumeration(0x00000003)"
        );
        // A tag the specification does not have, and a value of no name.
        let tag = cosmian::Tag::CertificateAttributes.id();
        assert_eq!(
            format!("{:?}", Ttlv::new(tag, Value::Enumeration(9))),
            format!("0x{:06X}: Enumeration(0x00000009)", tag.raw())
        );
        let pretty = format!("{:#?}", Ttlv::structure(Tag::KeyBlock, vec![]));
        assert_eq!(pretty, "KeyBlock: {}");
        let nested = Ttlv::structure(
            Tag::KeyBlock,
            vec![Ttlv::new(Tag::KeyMaterial, Value::ByteString(vec![1]))],
        );
        assert_eq!(
            format!("{nested:#?}"),
            "KeyBlock: {\n    KeyMaterial: ByteString(01),\n}"
        );
    }
}
