//! The JSON encoding (KMIP Profiles §5.5.1).
//!
//! Each item is an object with `tag`, `type` and `value` members; a
//! structure's value is the array of its children:
//!
//! ```json
//! {"tag":"ProtocolVersion","value":[
//!   {"tag":"ProtocolVersionMajor","type":"Integer","value":2},
//!   {"tag":"ProtocolVersionMinor","type":"Integer","value":1}]}
//! ```
//!
//! The decoder accepts every form the Profiles define:
//!
//! - `tag` is the tag's normalized name or `0x` followed by six hexadecimal
//!   digits; an optional `name` member must then agree with it;
//! - `type` may be omitted for a structure, whose `value` may also be `null`
//!   or omitted when it is empty;
//! - numeric values may be JSON integers or `0x` hexadecimal strings, masks
//!   may be bit names joined with `|`, and enumerations may be value names
//!   (with or without the underscores of normalization: servers differ).
//!
//! Other members, fractional numbers and values of the wrong JSON type are
//! errors.
//!
//! The encoder writes compact JSON. Integers, Intervals and Booleans are JSON
//! numbers and booleans; Long Integers and Date Time Extended values are JSON
//! numbers when they are within ±2^52 (the range every JSON parser represents
//! exactly) and hexadecimal strings otherwise; masks are the names of their
//! bits joined with `|`. [`Naming`] chooses the other forms the Profiles
//! allow.

use std::borrow::Cow;
use std::fmt;
use std::io;

use serde_core::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Number;
use zeroize::Zeroizing;

use super::describe::holds_secrets;
use super::{
    Error, Naming, Syntax, check_name, parse_item_type, parse_tag, quoted_name, quoted_value,
    tag_hex, tag_label, tag_name, tags_of_kmip, value_from_text, value_text, why_not,
};
use crate::spec::{Enumeration, ItemType};
use crate::ttlv::{Limits, TagId, Ttlv, Value};

/// Long Integers within ±`EXACT_LIMIT` are written as JSON numbers (Profiles
/// §5.5.1, *Long Integer*).
const EXACT_LIMIT: i64 = 1 << 52;

/// Writes one item (usually a whole message) as a JSON document.
///
/// Fails only if the tree is deeper than [`Limits::default`] allows, or a tag is none.
pub fn encode(item: &Ttlv) -> Result<String, Error> {
    encode_naming(item, &Naming::default())
}

/// Like [`encode`], writing the items of vendors as `names` says.
pub fn encode_naming(item: &Ttlv, names: &Naming) -> Result<String, Error> {
    let mut out = Vec::new();
    encode_to(&mut out, item, names)?;
    Ok(String::from_utf8(out).expect("JSON is UTF-8"))
}

/// Like [`encode_naming`], writing in `out`: what of the text is kept, and
/// whether its memory is erased, is of whoever gives it. A [`Vec`] that grows
/// leaves what it outgrew in memory that is freed and not erased. Nothing of
/// the values of `item` is left in the memory this uses.
///
/// If it fails, `out` may have a part of the text. An error of `out` is one
/// more reason to fail.
pub fn encode_to(out: &mut impl io::Write, item: &Ttlv, names: &Naming) -> Result<(), Error> {
    tags_of_kmip(item)?;
    write_item(out, item, 1, Limits::default().max_depth, "", names)
}

/// Reads a JSON document containing one item (usually a whole message), with
/// the default [`Limits`].
pub fn decode(text: &str) -> Result<Ttlv, Error> {
    decode_with(text, &Limits::default())
}

/// Reads a JSON document containing one item.
///
/// `limits.max_message_size` applies to the length of `text`, in bytes.
pub fn decode_with(text: &str, limits: &Limits) -> Result<Ttlv, Error> {
    decode_naming(text, limits, &Naming::default())
}

/// Like [`decode_with`], also reading the names of the vendors in `names`.
pub fn decode_naming(text: &str, limits: &Limits, names: &Naming) -> Result<Ttlv, Error> {
    if text.len() > limits.size() {
        return Err(Error::new(
            "",
            format!("document is larger than {} bytes", limits.size()),
        ));
    }
    // Each structure is two levels of JSON (its object and the array of its
    // children) and a leaf one, so a tree within the limit never nests
    // deeper than twice it; one more lets `read_item` say which item is too
    // deep. The parser recurses, so the depth is checked first, on the text,
    // and then it is told to have no limit of its own: its fixed limit (128)
    // would refuse trees the limits allow. `Limits::DEEPEST` keeps what it
    // then reads within any thread's stack.
    let max_depth = limits.depth();
    let deepest = max_depth.saturating_mul(2).saturating_add(1);
    if nested_deeper_than(text, deepest) {
        return Err(Error::new(
            "",
            format!("structures are nested deeper than {max_depth} levels"),
        ));
    }
    let mut parser = serde_json::Deserializer::from_str(text);
    parser.disable_recursion_limit();
    let invalid = |e: serde_json::Error| Error::new("", format!("invalid JSON: {e}"));
    let item = Reader {
        depth: 1,
        max_depth,
        names,
        inside: false,
    };
    let read = item.deserialize(&mut parser).map_err(invalid)?;
    parser.end().map_err(invalid)?;
    match read {
        Read::Item(read) => read,
        _ => Err(not_an_object()),
    }
}

/// Whether the arrays and objects of `text` nest deeper than `limit`,
/// counting only brackets outside strings. It reads the bytes once and
/// recurses into nothing, whatever the text.
fn nested_deeper_than(text: &str, limit: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in text.as_bytes() {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > limit {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

// --- Encoding -------------------------------------------------------------------

fn write_item(
    out: &mut impl io::Write,
    item: &Ttlv,
    depth: usize,
    max_depth: usize,
    parent: &str,
    names: &Naming,
) -> Result<(), Error> {
    let path = join(parent, &tag_label(item.tag));
    if depth > max_depth {
        return Err(Error::new(
            &path,
            format!("structures are nested deeper than {max_depth} levels"),
        ));
    }
    let unwritten = |error: io::Error| Error::new(&path, format!("cannot be written: {error}"));
    let tag = tag_name(item.tag, names).map_or_else(|| tag_hex(item.tag), str::to_string);
    out.write_all(b"{\"tag\":").map_err(unwritten)?;
    string(out, &tag).map_err(unwritten)?;
    match &item.value {
        Value::Structure(children) => {
            if names.structure_types {
                out.write_all(b",\"type\":\"Structure\"")
                    .map_err(unwritten)?;
            }
            out.write_all(b",\"value\":[").map_err(unwritten)?;
            for (i, child) in children.iter().enumerate() {
                if i > 0 {
                    out.write_all(b",").map_err(unwritten)?;
                }
                write_item(out, child, depth + 1, max_depth, &path, names)?;
            }
            out.write_all(b"]").map_err(unwritten)?;
        }
        value => {
            out.write_all(b",\"type\":").map_err(unwritten)?;
            string(out, value.item_type().wire_name()).map_err(unwritten)?;
            out.write_all(b",\"value\":").map_err(unwritten)?;
            write_value(out, item.tag, value, names).map_err(unwritten)?;
        }
    }
    out.write_all(b"}").map_err(unwritten)
}

/// Writes the JSON text of a value that is not a structure.
fn write_value(
    out: &mut impl io::Write,
    tag: TagId,
    value: &Value,
    names: &Naming,
) -> io::Result<()> {
    let hexadecimal = names.hexadecimal_numbers;
    match value {
        // A mask is the names of its bits, unless `names` says to write it
        // as the Integer it is.
        Value::Integer(v) => match value_text(tag, value, Syntax::Json, names) {
            text if text.starts_with(|c: char| c.is_ascii_alphabetic()) => string(out, &text),
            _ if hexadecimal => write!(out, "\"0x{:08X}\"", *v as u32),
            _ => write!(out, "{v}"),
        },
        Value::LongInteger(v) | Value::DateTimeExtended(v) => {
            if !hexadecimal && v.unsigned_abs() < EXACT_LIMIT.unsigned_abs() {
                write!(out, "{v}")
            } else {
                write!(out, "\"0x{:016X}\"", *v as u64)
            }
        }
        Value::Boolean(v) if hexadecimal => write!(out, "\"0x{:016X}\"", u64::from(*v)),
        Value::Boolean(v) => write!(out, "{v}"),
        Value::Interval(v) if hexadecimal => write!(out, "\"0x{v:08X}\""),
        Value::Interval(v) => write!(out, "{v}"),
        Value::DateTime(v) if names.hexadecimal_date_times => {
            write!(out, "\"0x{:016X}\"", *v as u64)
        }
        // A key is one of these.
        value => string(
            out,
            &Zeroizing::new(value_text(tag, value, Syntax::Json, names)),
        ),
    }
}

/// Writes `text` as a string of JSON, a piece after another: with no copy.
fn string(out: &mut impl io::Write, text: &str) -> io::Result<()> {
    serde_json::to_writer(out, text).map_err(io::Error::from)
}

// --- Decoding -------------------------------------------------------------------

/// Reads JSON straight into items, with no tree of it in between: what is
/// kept of a text is never more than the items it gives. The message in the
/// text is an object, and so are the children of a structure.
#[derive(Clone, Copy)]
struct Reader<'a> {
    /// The level of the item that is read next.
    depth: usize,
    max_depth: usize,
    names: &'a Naming,
    /// Whether it is inside an item that holds secrets.
    inside: bool,
}

/// What a JSON value is to a message.
enum Read<'de> {
    Null,
    Boolean(bool),
    Number(Number),
    Text(Cow<'de, str>),
    /// An array: the children of a structure.
    Items(Result<Vec<Ttlv>, Error>),
    /// An object: one item.
    Item(Result<Ttlv, Error>),
}

/// The members of the object of an item.
#[derive(Default)]
struct Members<'de> {
    tag: Option<Read<'de>>,
    name: Option<Read<'de>>,
    item_type: Option<Read<'de>>,
    value: Option<Read<'de>>,
    /// The first that no item has, or a second tag.
    unexpected: Option<String>,
}

fn not_an_object() -> Error {
    Error::new("", "an item must be a JSON object")
}

impl<'de> DeserializeSeed<'de> for Reader<'_> {
    type Value = Read<'de>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Read<'de>, D::Error> {
        deserializer.deserialize_any(self)
    }
}

/// An error of the message is a value here, and the rest of the text is read
/// past: that a text is no JSON is said first.
impl<'de> Visitor<'de> for Reader<'_> {
    type Value = Read<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Read<'de>, E> {
        Ok(Read::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Read<'de>, E> {
        Ok(Read::Boolean(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Read<'de>, E> {
        Ok(Read::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Read<'de>, E> {
        Ok(Read::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Read<'de>, E> {
        // JSON writes no number that is not finite.
        Ok(Number::from_f64(value).map_or(Read::Null, Read::Number))
    }

    fn visit_borrowed_str<E>(self, text: &'de str) -> Result<Read<'de>, E> {
        Ok(Read::Text(text.into()))
    }

    fn visit_str<E>(self, text: &str) -> Result<Read<'de>, E> {
        Ok(Read::Text(text.to_owned().into()))
    }

    // Not inlined, nor the next: each level of the message has the stack of both twice if they are.
    #[inline(never)]
    fn visit_seq<A: SeqAccess<'de>>(self, mut array: A) -> Result<Read<'de>, A::Error> {
        let mut items = Vec::new();
        while let Some(read) = array.next_element_seed(self)? {
            match read {
                Read::Item(Ok(item)) => items.push(item),
                other => {
                    drop(items);
                    while array.next_element::<IgnoredAny>()?.is_some() {}
                    return Ok(Read::Items(Err(match other {
                        Read::Item(Err(error)) => error,
                        _ => not_an_object(),
                    })));
                }
            }
        }
        Ok(Read::Items(Ok(items)))
    }

    #[inline(never)]
    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Read<'de>, A::Error> {
        let mut members = Members::default();
        while let Some(key) = object.next_key::<String>()? {
            // A value may come before its tag: it is taken for a secret then.
            let inside = match &members.tag {
                Some(Read::Text(tag)) => {
                    parse_tag(tag, self.names).map_or(true, |tag| holds_secrets(tag, self.inside))
                }
                _ => true,
            };
            let member = match key.as_str() {
                "tag" => &mut members.tag,
                "name" => &mut members.name,
                "type" => &mut members.item_type,
                "value" => &mut members.value,
                _ => {
                    if let Some(number) = object.next_value_seed(Unexpected)? {
                        return Ok(Read::Number(number));
                    }
                    members.unexpected.get_or_insert(key);
                    continue;
                }
            };
            // Another tag would say of a value already read what it is.
            if key == "tag" && member.is_some() {
                members.unexpected.get_or_insert(key);
                object.next_value::<IgnoredAny>()?;
                continue;
            }
            *member = Some(object.next_value_seed(Reader {
                depth: self.depth + 1,
                inside,
                ..self
            })?);
        }
        Ok(Read::Item(self.item(&mut members)))
    }
}

impl Reader<'_> {
    /// The item an object is. The path of its errors starts at the item. It takes
    /// the members itself: given by value, each level would have them twice.
    fn item(self, members: &mut Members<'_>) -> Result<Ttlv, Error> {
        let members = std::mem::take(members);
        let Reader {
            max_depth,
            names,
            inside,
            ..
        } = self;
        let text = |key: &str, member| match member {
            None => Ok(None),
            Some(Read::Text(text)) => Ok(Some(text)),
            Some(_) => Err(format!("{key:?} must be a string")),
        };

        let here = |m: String| Error::new("", m);
        let tag_text = text("tag", members.tag)
            .map_err(here)?
            .ok_or_else(|| here("missing \"tag\"".into()))?;
        let tag = parse_tag(&tag_text, names).map_err(here)?;
        let at = |m: String| Error::new(tag_label(tag), m);
        if self.depth > max_depth {
            return Err(at(format!(
                "structures are nested deeper than {max_depth} levels"
            )));
        }
        if let Some(key) = members.unexpected {
            return Err(at(format!("unexpected member {}", quoted_name(&key))));
        }
        if let Some(name) = text("name", members.name).map_err(at)? {
            check_name(tag, &tag_text, &name, names).map_err(at)?;
        }
        let item_type = match text("type", members.item_type).map_err(at)? {
            Some(text) => parse_item_type(&text).map_err(at)?,
            None => ItemType::Structure,
        };

        if item_type == ItemType::Structure {
            let children = match members.value {
                None | Some(Read::Null) => Vec::new(),
                Some(Read::Items(items)) => {
                    items.map_err(|e| Error::new(join(&tag_label(tag), &e.path), e.message))?
                }
                Some(_) => return Err(at("a structure's value must be an array".into())),
            };
            return Ok(Ttlv::structure(tag, children));
        }

        let hiding = |m: String| at(why_not(tag, item_type, inside, m));
        let value = match members.value {
            None => return Err(at("missing \"value\"".into())),
            Some(Read::Text(text)) => {
                value_from_text(tag, item_type, &text, Syntax::Json, names).map_err(hiding)?
            }
            Some(Read::Number(n)) => number_value(item_type, &n).map_err(hiding)?,
            Some(Read::Boolean(b)) if item_type == ItemType::Boolean => Value::Boolean(b),
            // Not the value itself, which can be a key in the wrong form.
            Some(other) => {
                let kind = match other {
                    Read::Null => "null",
                    Read::Boolean(_) => "a JSON boolean",
                    Read::Items(_) => "a JSON array",
                    _ => "a JSON object",
                };
                return Err(at(format!(
                    "invalid {} value: {kind}",
                    item_type.wire_name()
                )));
            }
        };
        Ok(Ttlv::new(tag, value))
    }
}

/// Reads past the value of a member that no item has. It is a number only when
/// another crate of the program turns the feature `arbitrary_precision` of
/// `serde_json` on: a number of the text comes then as an object whose one member has
/// the digits, in a `String`. No value of the text itself comes so. It never calls
/// [`Reader`], whose stack each level of a message takes.
struct Unexpected;

impl<'de> DeserializeSeed<'de> for Unexpected {
    type Value = Option<Number>;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Option<Number>, D::Error> {
        deserializer.deserialize_ignored_any(self)
    }
}

impl Visitor<'_> for Unexpected {
    type Value = Option<Number>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Option<Number>, E> {
        Ok(None)
    }

    // `visit_string`, which is what is called, comes here by itself.
    fn visit_str<E>(self, digits: &str) -> Result<Option<Number>, E> {
        Ok(digits.parse().ok())
    }
}

/// A value given as a JSON number.
fn number_value(item_type: ItemType, n: &Number) -> Result<Value, String> {
    let invalid = || {
        // A number given for a Big Integer or a Byte String is not shown:
        // either can be a key.
        let shown = match item_type {
            ItemType::BigInteger | ItemType::ByteString => "(a JSON number, not shown)".into(),
            _ => quoted_value(&n.to_string()),
        };
        format!("invalid {} value {shown}", item_type.wire_name())
    };
    let int = n.as_i64().ok_or_else(invalid)?;
    Ok(match item_type {
        ItemType::Integer => Value::Integer(i32::try_from(int).map_err(|_| invalid())?),
        ItemType::LongInteger => Value::LongInteger(int),
        ItemType::BigInteger => Value::BigInteger(super::sign_extended(&int.to_be_bytes())),
        ItemType::Enumeration => Value::Enumeration(u32::try_from(int).map_err(|_| invalid())?),
        ItemType::DateTime => Value::DateTime(int),
        ItemType::Interval => Value::Interval(u32::try_from(int).map_err(|_| invalid())?),
        ItemType::DateTimeExtended => Value::DateTimeExtended(int),
        _ => return Err(invalid()),
    })
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() || name.is_empty() {
        format!("{parent}{name}")
    } else {
        format!("{parent}/{name}")
    }
}
