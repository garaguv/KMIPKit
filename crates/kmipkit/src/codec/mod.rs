//! The XML and JSON encodings of KMIP messages.
//!
//! Both encodings represent exactly the same tree as TTLV ([`crate::ttlv`]);
//! they only change how it is written. The rules come from the KMIP Profiles,
//! identical in 2.0, 2.1 and 3.0 except for the item types 3.0 adds:
//!
//! - XML: Profiles §5.4.1, *XML Encoding*;
//! - JSON: Profiles §5.5.1, *JSON Encoding*.
//!
//! Tags, item types, enumeration values and mask bits are written with the
//! normalized names generated from the specification (`SymmetricKey`,
//! `ActivationDate`; see [`crate::spec::Enumeration::wire_name`]). Tags and
//! values this library does not know are written in hexadecimal, as the
//! Profiles allow, so every tree can be converted and nothing is lost. That
//! includes the items of vendors, unless [`Naming`] says that a product
//! names its own; and [`Naming`] can ask for the hexadecimal form of KMIP's
//! enumeration values too. So is, in a message, a value that only a later version of KMIP
//! defines: it has no name there. A function and a return code of PKCS#11, which KMIP
//! does not list, are written in hexadecimal and read by their names too
//! (`C_Initialize`, `OK`), as the *PKCS#11 Profiles* of KMIP write them.
//!
//! Decoding a document and decoding the TTLV bytes of the same message give
//! equal [`Ttlv`] trees.
//!
//! ```
//! use kmipkit::codec::{json, xml};
//! use kmipkit::spec::Tag;
//! use kmipkit::ttlv::{Ttlv, Value};
//!
//! let item = Ttlv::new(Tag::ObjectType, Value::Enumeration(2));
//! assert_eq!(xml::encode(&item)?, "<ObjectType type=\"Enumeration\" value=\"SymmetricKey\"/>\n");
//! assert_eq!(json::encode(&item)?, r#"{"tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"}"#);
//! assert_eq!(xml::decode(&xml::encode(&item)?)?, item);
//! assert_eq!(json::decode(&json::encode(&item)?)?, item);
//! # Ok::<(), kmipkit::codec::Error>(())
//! ```

mod datetime;
mod debug;
mod describe;
pub mod json;
pub mod xml;

pub(crate) use datetime::format as date_text;
pub(crate) use debug::Hidden;
pub(crate) use describe::{OneLine, on_one_line};
pub use describe::{describe, describe_naming};

use std::fmt;

use crate::spec::{Enumeration, ItemType, Tag, TagValues, ValueNames, pkcs11_names, tag_values};
use crate::ttlv::{EncodeError, Limits, TagId, Ttlv, Value};
use crate::vendors::Vendor;
use crate::{Version, VersionSet, protocol::message::version_of};

/// How a message is written in XML and JSON, and how strictly it is read:
/// the names of KMIP's tags, enumeration values and mask bits, those vendors
/// give to their own items (see [`vendors`](crate::vendors)), and the forms
/// the KMIP Profiles allow two of.
///
/// The default is what the KMIP Profiles say, in the form of their own
/// examples and test cases, and nothing else:
///
/// - tags, enumeration values and mask bits are written by name. The
///   Profiles allow their numbers in hexadecimal too, which every server must
///   read: `hexadecimal_tags`, `hexadecimal_enumerations` and `mask_numbers`
///   write those instead, for a server that does not read every name. In a
///   message, a value or a bit that only a later version than that of its header
///   defines is written in hexadecimal, since it has no name there; a mask with
///   no other bit is a number in JSON, as any Integer;
/// - the Profiles give no name to a vendor's items: they are written in
///   hexadecimal. A product may still write its own by name; to talk to it,
///   the names of every vendor in `vendors` are understood when reading
///   (after those of KMIP and, between vendors, in the order of the list),
///   and their items are written by name only if `vendor_names` is set;
/// - in JSON, numbers are JSON numbers (a Long Integer beyond ±2^52, which
///   a JSON number cannot hold exactly, is a hexadecimal string) and
///   date-times are text; `hexadecimal_numbers` and `hexadecimal_date_times`
///   write the hexadecimal strings the Profiles allow instead;
/// - a structure is written without its type, which the Profiles make
///   optional (`structure_types` writes it), and XML without a namespace
///   (`xml_namespace` puts the root element in [`xml::NAMESPACE`]).
///
/// Reading accepts every form the Profiles define, whatever the fields
/// above say. Unless `strict_reading` is set it also accepts two forms they
/// do not: the name of a tag, an enumeration value or a mask bit that differs
/// from KMIP's only in underscores or in upper and lower case (`SHA256` for
/// `SHA_256`, `CertificateSubjectCn` for `CertificateSubjectCN`), and a
/// hexadecimal number with fewer digits than its width (`0x0000008`, as in
/// the Profiles' own example of a mask).
///
/// It is `#[non_exhaustive]`, so that a form added later is not a breaking
/// change: start from `Naming::default()` and set the fields wanted.
///
/// ```
/// use kmipkit::codec::{Naming, json};
/// use kmipkit::spec::Tag;
/// use kmipkit::ttlv::{Limits, Ttlv, Value};
/// use kmipkit::vendors::cosmian;
///
/// let item = cosmian::Tag::CertificateAttributes.structure(Vec::new());
/// assert_eq!(json::encode(&item)?, r#"{"tag":"0x540001","value":[]}"#);
///
/// let mut names = Naming::default();
/// names.vendors = vec![&cosmian::VENDOR];
/// names.vendor_names = true;
/// let text = json::encode_naming(&item, &names)?;
/// assert_eq!(text, r#"{"tag":"CertificateAttributes","value":[]}"#);
/// assert_eq!(json::decode_naming(&text, &Limits::default(), &names)?, item);
///
/// let item = Ttlv::new(Tag::ObjectType, Value::Enumeration(2));
/// let mut numbers = Naming::default();
/// numbers.hexadecimal_enumerations = true;
/// let text = json::encode_naming(&item, &numbers)?;
/// assert_eq!(text, r#"{"tag":"ObjectType","type":"Enumeration","value":"0x00000002"}"#);
/// assert_eq!(json::decode(&text)?, item);
///
/// let mask = Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(12));
/// assert_eq!(
///     json::encode(&mask)?,
///     r#"{"tag":"CryptographicUsageMask","type":"Integer","value":"Encrypt|Decrypt"}"#
/// );
/// let mut numbers = Naming::default();
/// numbers.mask_numbers = true;
/// assert_eq!(
///     json::encode_naming(&mask, &numbers)?,
///     r#"{"tag":"CryptographicUsageMask","type":"Integer","value":12}"#
/// );
/// # Ok::<(), kmipkit::codec::Error>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Naming {
    /// The vendors whose names are read.
    pub vendors: Vec<&'static Vendor>,
    /// Whether their items are written by name instead of in hexadecimal.
    pub vendor_names: bool,
    /// Whether KMIP's enumeration values are written in hexadecimal
    /// instead of by name.
    pub hexadecimal_enumerations: bool,
    /// Whether KMIP's tags are written in hexadecimal (`"0x420057"`; in
    /// XML, `<TTLV tag="0x420057" ...>`) instead of by name.
    pub hexadecimal_tags: bool,
    /// Whether a mask (*Cryptographic Usage Mask*...) is written as its
    /// number, like any other Integer, instead of the names of its bits
    /// (`Encrypt|Decrypt` in JSON, `Encrypt Decrypt` in XML).
    pub mask_numbers: bool,
    /// JSON only: whether Integer, Long Integer, Interval, Date-Time
    /// Extended and Boolean values are written as hexadecimal strings
    /// (`"0x0000000A"`), the form of the Profiles' own JSON test case,
    /// instead of JSON numbers and booleans. XML Schema gives those types
    /// one form, so XML does not change.
    pub hexadecimal_numbers: bool,
    /// JSON only: whether Date-Time values are written as hexadecimal
    /// strings (`"0x000000003A505520"`) instead of ISO 8601 text. XML has
    /// only the text.
    pub hexadecimal_date_times: bool,
    /// Whether a structure is written with its type (`"type":"Structure"`,
    /// `type="Structure"`), which the Profiles make optional.
    pub structure_types: bool,
    /// XML only: whether the root element is written in KMIP's namespace
    /// ([`xml::NAMESPACE`]).
    pub xml_namespace: bool,
    /// Whether reading accepts only the forms the Profiles define: no name
    /// that differs from KMIP's in underscores or in upper and lower case, no
    /// hexadecimal number shorter than its width.
    pub strict_reading: bool,
}

impl Naming {
    /// The vendor tag with this name.
    fn tag_named(&self, name: &str) -> Option<TagId> {
        let entry = self.vendors.iter().find_map(|v| v.tag_named(name))?;
        TagId::new(entry.value).ok()
    }

    /// The name to write a vendor tag with, if it is written by name.
    fn tag_name(&self, tag: TagId) -> Option<&'static str> {
        let entry = self.vendors.iter().find_map(|v| v.tag(tag))?;
        (self.vendor_names && !entry.wire_name.is_empty()).then_some(entry.wire_name)
    }

    /// The vendor value with this name, of the enumeration `tag` holds.
    fn value_named(&self, tag: TagId, name: &str) -> Option<u32> {
        let entry = self
            .vendors
            .iter()
            .find_map(|v| v.value_of_named(tag, name))?;
        Some(entry.value)
    }

    /// The name to write a vendor value with, if it is written by name.
    fn value_name(&self, tag: TagId, value: u32) -> Option<&'static str> {
        let entry = self.vendors.iter().find_map(|v| v.value_of(tag, value))?;
        (self.vendor_names && !entry.wire_name.is_empty()).then_some(entry.wire_name)
    }
}

/// An XML or JSON document that is not a valid KMIP encoding, or a tree that
/// cannot be written in one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Error {
    /// Where the problem is: the names of the enclosing items, outermost first
    /// (`"RequestMessage/BatchItem/Operation"`). Empty for document-level errors.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl Error {
    /// An error at `path` (empty for the whole document). The struct is
    /// `#[non_exhaustive]`: this is how a test or a [`Transport`] of its
    /// own makes one.
    ///
    /// [`Transport`]: crate::transport::Transport
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Error {
        Error {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

impl std::error::Error for Error {}

/// Which encoding a text value belongs to, where the two differ.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
    Xml,
    Json,
}

impl Syntax {
    /// Separator between the components of a mask (Profiles, *Integer -
    /// Special case for Masks*).
    fn mask_separator(self) -> char {
        match self {
            Syntax::Xml => ' ',
            Syntax::Json => '|',
        }
    }
}

// --- Texts in error messages ----------------------------------------------------

/// The most characters of a value an error message quotes. A Byte String or
/// a Big Integer is never quoted, whatever its length: either can be a key.
/// Nothing that holds a key in hexadecimal fits in this many characters
/// either (twelve bytes), so a key given with the wrong type is not shown.
const SHOWN_VALUE: usize = 24;

/// The most characters of a name (a tag, a type, a member) an error message
/// quotes.
const SHOWN_NAME: usize = 64;

/// A text from a document as an error message shows it: quoted if it has at
/// most `most` characters, and otherwise only its length.
fn quoted_up_to(text: &str, most: usize) -> String {
    let length = text.chars().count();
    if length <= most {
        format!("{text:?}")
    } else {
        format!("of {length} characters (not shown)")
    }
}

/// A value from a document as an error message shows it ([`SHOWN_VALUE`]).
pub(crate) fn quoted_value(text: &str) -> String {
    quoted_up_to(text, SHOWN_VALUE)
}

/// A name from a document as an error message shows it ([`SHOWN_NAME`]).
pub(crate) fn quoted_name(text: &str) -> String {
    quoted_up_to(text, SHOWN_NAME)
}

/// `why` the value of an item with `tag` cannot be read or, if the value
/// may be a secret (its tag's, or that of an item it is `inside` of), only
/// that it cannot: `why` may quote it. What is said of a Byte String or a Big
/// Integer never does.
fn why_not(tag: TagId, item_type: ItemType, inside: bool, why: String) -> String {
    let quotes = !matches!(item_type, ItemType::ByteString | ItemType::BigInteger);
    if quotes && describe::stands_for_secret(tag, inside) {
        format!(
            "invalid {} value (not shown: it may be a secret)",
            item_type.wire_name()
        )
    } else {
        why
    }
}

/// Why `text` is not a Byte String or a Big Integer in hexadecimal, without
/// any of it: its type, its length and the first character that is wrong.
/// `skipped` characters (a `0x` prefix) come before the digits.
fn invalid_hex(item_type: ItemType, text: &str, skipped: usize, strict: bool) -> String {
    let digits = &text[skipped..];
    let wrong = text
        .chars()
        .enumerate()
        .skip(skipped)
        .find(|(_, c)| !c.is_ascii_hexdigit());
    let why = match wrong {
        Some((at, _)) => format!("character {} is not a hexadecimal digit", at + 1),
        None if digits.is_empty() => "it has no digits".to_string(),
        None if !digits.len().is_multiple_of(2) => "it has an odd number of digits".to_string(),
        None if strict => "it is not a multiple of 8 bytes, which strict reading requires".into(),
        None => "it is not valid".to_string(),
    };
    format!(
        "invalid {} value of {} characters (not shown): {why}",
        item_type.wire_name(),
        text.chars().count()
    )
}

// --- Tags and item types ------------------------------------------------------

/// Parses a tag written as `0x` and six hexadecimal digits, as a
/// normalized name or as the name a vendor in `names` gives it.
fn parse_tag(text: &str, names: &Naming) -> Result<TagId, String> {
    if let Some(raw) = parse_hex_number(text, 6, names.strict_reading) {
        let raw = u32::try_from(raw).expect("six hex digits fit in u32");
        return TagId::new(raw).map_err(|e| e.to_string());
    }
    let known = Tag::from_wire_name(text).map(TagId::from);
    let known = known.or_else(|| names.tag_named(text));
    let known = known.or_else(|| tag_like(text, names));
    known.ok_or_else(|| {
        format!(
            "unknown tag {}; tags this library does not know must be written in hexadecimal",
            quoted_name(text)
        )
    })
}

/// Unless reading is strict, the tag of KMIP whose name is almost this one.
fn tag_like(text: &str, names: &Naming) -> Option<TagId> {
    let like = || crate::spec::tag_like(text).map(TagId::from);
    (!names.strict_reading).then(like).flatten()
}

/// Checks the name given beside a tag (JSON's `name` member, the `name`
/// attribute of XML's `<TTLV>`) against the tag `tag_text` names.
///
/// The Profiles make the name optional, and give a vendor's tag in
/// hexadecimal with a name of its own as their example (§5.4.1, §5.5.1:
/// `{"tag": "0x54FFFF", "name":"SomeExtension", ...}`). So:
///
/// - a name that KMIP, or a vendor of `names`, gives to a tag must be this
///   tag's;
/// - a tag that KMIP, or a vendor of `names`, names must be given that
///   name: any other, known or not, contradicts it (but for one that
///   lenient reading takes for it);
/// - a tag that neither names may carry any name: the producer's, which
///   this library cannot check.
fn check_name(tag: TagId, tag_text: &str, name: &str, names: &Naming) -> Result<(), String> {
    let named = Tag::from_wire_name(name)
        .map(TagId::from)
        .or_else(|| names.tag_named(name));
    let known = tag.known().is_some() || names.vendors.iter().any(|v| v.tag(tag).is_some());
    match named {
        Some(named) if named == tag => Ok(()),
        None if !known => Ok(()),
        None if tag_like(name, names) == Some(tag) => Ok(()),
        _ => {
            let tag = if tag_text.chars().count() <= SHOWN_NAME {
                tag_text.to_string()
            } else {
                quoted_name(tag_text)
            };
            Err(format!("tag {tag} and name {} disagree", quoted_name(name)))
        }
    }
}

/// The name to write a tag with: the normalized name of a tag of KMIP,
/// unless `names` says to write those in hexadecimal, or a vendor's, if
/// `names` says to write those. `None`: in hexadecimal.
fn tag_name(tag: TagId, names: &Naming) -> Option<&'static str> {
    match tag.known() {
        Some(known) => (!names.hexadecimal_tags).then(|| known.wire_name()),
        None => names.tag_name(tag),
    }
}

/// Fails if an item has [`TagId::REFUSED`], the only one that is no tag. Apart from
/// the writers, which call themselves: in them it would take stack in each level.
fn tags_of_kmip(item: &Ttlv) -> Result<(), Error> {
    match item.find(TagId::REFUSED) {
        Some(_) => Err(Error::new("", EncodeError::InvalidTag.to_string())),
        None => Ok(()),
    }
}

/// `0x420001`
fn tag_hex(tag: TagId) -> String {
    format!("0x{:06X}", tag.raw())
}

/// How a tag appears in error paths.
fn tag_label(tag: TagId) -> String {
    let known = tag.known().map(Enumeration::wire_name);
    known.map_or_else(|| tag_hex(tag), str::to_string)
}

fn parse_item_type(text: &str) -> Result<ItemType, String> {
    ItemType::from_wire_name(text).ok_or_else(|| format!("unknown item type {}", quoted_name(text)))
}

// --- Hexadecimal --------------------------------------------------------------

/// Parses `0x` followed by `digits` hexadecimal digits or, unless
/// `strict`, at most that many.
///
/// The Profiles require the full width (every leading zero), but their own
/// mask example (`0x0000008`) omits one, so shorter values are accepted
/// unless reading is strict. The encoders always write the full width.
fn parse_hex_number(text: &str, digits: usize, strict: bool) -> Option<u64> {
    let max_digits = digits;
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    if digits.is_empty()
        || digits.len() > max_digits
        || (strict && digits.len() != max_digits)
        || !digits.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// Parses an even number of hexadecimal digits, without prefix.
fn parse_hex_bytes(text: &str) -> Option<Vec<u8>> {
    // Digit by digit: a byte string can be megabytes long.
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    pairs
        .iter()
        .map(|[high, low]| Some(digit(*high)? << 4 | digit(*low)?))
        .collect()
}

/// Uppercase hexadecimal digits, without prefix.
fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        text.push(char::from(DIGITS[usize::from(b >> 4)]));
        text.push(char::from(DIGITS[usize::from(b & 0x0F)]));
    }
    text
}

/// A Big Integer sign-extended to a non-empty multiple of eight bytes, the
/// form TTLV uses and the Profiles require in hexadecimal.
fn sign_extended(bytes: &[u8]) -> Vec<u8> {
    let fill = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        0xFF
    } else {
        0x00
    };
    let pad = if bytes.is_empty() {
        8
    } else {
        (8 - bytes.len() % 8) % 8
    };
    let mut out = vec![fill; pad];
    out.extend_from_slice(bytes);
    out
}

// --- Values as text -------------------------------------------------------------

/// Parses the text form of a value of type `item_type` whose tag is `tag`.
///
/// Used for every XML value and for JSON values given as strings.
fn value_from_text(
    tag: TagId,
    item_type: ItemType,
    text: &str,
    syntax: Syntax,
    vendors: &Naming,
) -> Result<Value, String> {
    let invalid = || {
        format!(
            "invalid {} value {}",
            item_type.wire_name(),
            quoted_value(text)
        )
    };
    let names = tag.known().and_then(tag_values);
    let strict = vendors.strict_reading;
    let hex = |text: &str, digits| parse_hex_number(text, digits, strict);
    // A name of KMIP's, one of a vendor's and, unless reading is strict, one
    // that differs from KMIP's only in underscores or in upper and lower case.
    // In this order: Cosmian's `AaCompromise` is not KMIP 3.0's `AACompromise`.
    let named = |table: &ValueNames, name: &str| {
        (table.value_of)(name)
            .or_else(|| vendors.value_named(tag, name))
            .or_else(|| (!strict).then(|| (table.value_like)(name)).flatten())
    };
    Ok(match item_type {
        ItemType::Structure => return Err("a structure cannot have a value".into()),
        ItemType::Integer => {
            if let Some(bits) = hex(text, 8) {
                Value::Integer(bits as u32 as i32)
            } else if let Ok(v) = text.parse::<i32>() {
                Value::Integer(v)
            } else if let Some(TagValues::Mask(mask)) = names {
                let mut bits = 0u32;
                let mut tokens = text
                    .split(syntax.mask_separator())
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .peekable();
                // No bit is the number 0, not a text without names.
                tokens.peek().ok_or_else(invalid)?;
                for token in tokens {
                    bits |= match hex(token, 8) {
                        Some(v) => v as u32,
                        None => named(&mask, token)
                            .or_else(|| vendors.value_named(tag, token))
                            .ok_or_else(|| format!("unknown mask bit {}", quoted_value(token)))?,
                    };
                }
                Value::Integer(bits as i32)
            } else {
                return Err(invalid());
            }
        }
        ItemType::LongInteger => Value::LongInteger(
            hex(text, 16)
                .map(|bits| bits as i64)
                .or_else(|| text.parse().ok())
                .ok_or_else(invalid)?,
        ),
        ItemType::BigInteger => {
            let digits = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text);
            let bytes = parse_hex_bytes(digits)
                .filter(|b| !b.is_empty())
                // The Profiles: "sign extended to contain a multiple of 8
                // bytes".
                .filter(|b| !strict || b.len().is_multiple_of(8))
                .ok_or_else(|| {
                    let skipped = text.len() - digits.len();
                    invalid_hex(item_type, text, skipped, strict)
                })?;
            Value::BigInteger(sign_extended(&bytes))
        }
        ItemType::Enumeration => {
            if let Some(v) = hex(text, 8) {
                Value::Enumeration(v as u32)
            } else if let Some(TagValues::Enumeration(e)) = names {
                Value::Enumeration(
                    named(&e, text)
                        .ok_or_else(|| format!("unknown value {}", quoted_value(text)))?,
                )
            } else if let Some(value) = vendors.value_named(tag, text) {
                // An enumeration for which KMIP defines no values.
                Value::Enumeration(value)
            } else if let Some(TagValues::Enumeration(e)) = tag.known().and_then(pkcs11_names) {
                Value::Enumeration(
                    named(&e, text)
                        .ok_or_else(|| format!("unknown value {}", quoted_value(text)))?,
                )
            } else {
                return Err(format!(
                    "no enumeration names are known for this tag; write {} in hexadecimal",
                    quoted_value(text)
                ));
            }
        }
        ItemType::Boolean => match text {
            "true" | "1" => Value::Boolean(true),
            "false" | "0" => Value::Boolean(false),
            _ => match hex(text, 16) {
                Some(0) => Value::Boolean(false),
                Some(1) => Value::Boolean(true),
                _ => return Err(invalid()),
            },
        },
        ItemType::TextString => Value::TextString(text.to_string()),
        ItemType::ByteString => Value::ByteString(
            parse_hex_bytes(text).ok_or_else(|| invalid_hex(item_type, text, 0, strict))?,
        ),
        ItemType::DateTime => Value::DateTime(
            hex(text, 16)
                .map(|bits| bits as i64)
                .or_else(|| datetime::parse(text))
                .ok_or_else(invalid)?,
        ),
        ItemType::Interval => Value::Interval(
            hex(text, 8)
                .map(|v| v as u32)
                .or_else(|| text.parse().ok())
                .ok_or_else(invalid)?,
        ),
        ItemType::DateTimeExtended => Value::DateTimeExtended(
            hex(text, 16)
                .map(|bits| bits as i64)
                .or_else(|| text.parse().ok())
                .ok_or_else(invalid)?,
        ),
        ItemType::Identifier => Value::Identifier(text.to_string()),
        ItemType::Reference => Value::Reference(text.to_string()),
        ItemType::NameReference => Value::NameReference(text.to_string()),
    })
}

/// What writes an item in an encoding: where, the item, its depth and the most there may
/// be, the path of what holds it, and the names and the version of the message.
type WriteItem =
    fn(&mut String, &Ttlv, usize, usize, &str, (&Naming, Option<Version>)) -> Result<(), Error>;

/// The text of `item` as `write` writes it.
fn encoded(item: &Ttlv, names: &Naming, write: WriteItem) -> Result<String, Error> {
    tags_of_kmip(item)?;
    let mut out = String::new();
    let max_depth = Limits::default().max_depth;
    write(&mut out, item, 1, max_depth, "", (names, version_of(item)))?;
    Ok(out)
}

/// The text form of a value that is not a structure.
///
/// JSON writes some types as JSON numbers or booleans instead; it uses this
/// function for the rest.
///
/// `version` is that of the message, if it is known: a value that only a later one defines
/// has no name in it.
fn value_text(
    tag: TagId,
    value: &Value,
    syntax: Syntax,
    vendors: &Naming,
    version: Option<Version>,
) -> String {
    match value {
        Value::Structure(_) => unreachable!("structures have no text value"),
        Value::Integer(v) => {
            mask_text(tag, *v, syntax, vendors, version).unwrap_or_else(|| v.to_string())
        }
        Value::LongInteger(v) => v.to_string(),
        Value::BigInteger(bytes) => {
            let digits = hex_bytes(&sign_extended(bytes));
            match syntax {
                Syntax::Xml => digits,
                Syntax::Json => format!("0x{digits}"),
            }
        }
        Value::Enumeration(v) => enumeration_text(tag, *v, vendors, version),
        Value::Boolean(v) => v.to_string(),
        Value::ByteString(bytes) => hex_bytes(bytes),
        Value::DateTime(seconds) => datetime::format(*seconds),
        Value::Interval(v) => v.to_string(),
        Value::DateTimeExtended(v) => v.to_string(),
        Value::TextString(s)
        | Value::Identifier(s)
        | Value::Reference(s)
        | Value::NameReference(s) => s.clone(),
    }
}

/// The name of a value in a message of `version`, or in any if it is not known: none if
/// only a later version defines it.
///
/// The Profiles have two forms for a value (*Enumeration*, *Special case for Masks*): its
/// text as the KMIP Specification defines it, or hexadecimal. The Specification of a
/// version has no text for what a later one adds, so there it is hexadecimal. What a later
/// version took out keeps its name, as in the test cases of OASIS (*Unknown Object Group*,
/// of 2.1, in TC-MD-6-30). Of a tag the Profiles allow the name of a later version (*Tags*).
fn name_in(names: &ValueNames, value: u32, version: Option<Version>) -> Option<&'static str> {
    let known = |version| {
        let since = |all: VersionSet| {
            Version::ALL
                .iter()
                .any(|v| *v <= version && all.contains(*v))
        };
        (names.versions_of)(value).is_some_and(since)
    };
    let named = version.is_none_or(known);
    named.then(|| (names.name_of)(value)).flatten()
}

/// The name of an enumeration value (a vendor's, if `naming` says to write
/// those), or `0x` and eight hexadecimal digits.
fn enumeration_text(tag: TagId, value: u32, naming: &Naming, version: Option<Version>) -> String {
    let hexadecimal = || format!("0x{value:08X}");
    // INTEROP
    // Setting:  `EnumerationNames::Hexadecimal` (`hexadecimal_enumerations`).
    // Profile:  profiles/cosmian-kms/profile.yaml, row `enumeration_names`:
    //           its Date, Server, Change, Reason, Standard and Tested.
    if naming.hexadecimal_enumerations {
        return hexadecimal();
    }
    match tag.known().and_then(tag_values) {
        Some(TagValues::Enumeration(e)) => name_in(&e, value, version),
        _ => None,
    }
    .or_else(|| naming.value_name(tag, value))
    .map_or_else(hexadecimal, str::to_string)
}

/// A mask value as the names of its bits, then any bits without a name in
/// hexadecimal. `None` if the tag is not a mask, the value is zero, or
/// `naming` says to write masks as numbers.
fn mask_text(
    tag: TagId,
    value: i32,
    syntax: Syntax,
    naming: &Naming,
    version: Option<Version>,
) -> Option<String> {
    let Some(TagValues::Mask(mask)) = tag.known().and_then(tag_values) else {
        return None;
    };
    // INTEROP
    // Setting:  `MaskNames::Number` (`mask_numbers`).
    // Profile:  profiles/cosmian-kms/profile.yaml, row `mask_names`: its
    //           Date, Server, Change, Reason, Standard and Tested.
    if naming.mask_numbers {
        return None;
    }
    let bits = value as u32;
    if bits == 0 {
        return None;
    }
    let mut parts = Vec::new();
    let mut unnamed = 0;
    for bit in (0..32).map(|i| 1u32 << i).filter(|b| bits & b != 0) {
        match name_in(&mask, bit, version).or_else(|| naming.value_name(tag, bit)) {
            Some(name) => parts.push(name.to_string()),
            None => unnamed |= bit,
        }
    }
    if unnamed != 0 {
        parts.push(format!("0x{unnamed:08X}"));
    }
    Some(parts.join(&syntax.mask_separator().to_string()))
}

#[cfg(test)]
mod tests;
