//! The XML encoding (KMIP Profiles §5.4.1).
//!
//! Each item is an element named after its tag, with `type` and `value`
//! attributes; a structure has no `value` and contains its children:
//!
//! ```xml
//! <ProtocolVersion>
//!   <ProtocolVersionMajor type="Integer" value="2"/>
//!   <ProtocolVersionMinor type="Integer" value="1"/>
//! </ProtocolVersion>
//! ```
//!
//! The decoder accepts every form the Profiles define:
//!
//! - the element name is the tag's normalized name, `x` or `X` followed by its
//!   six hexadecimal digits (`x540001`), or `TTLV` with a `tag` (`0x540001`)
//!   or `name` attribute;
//! - `type` may be omitted for a structure;
//! - elements may be in no namespace or in [`NAMESPACE`];
//! - comments, processing instructions and whitespace between elements are
//!   ignored. Anything else (other attributes, text, a DTD) is an error.
//!
//! The encoder writes one element per line, indented by two spaces, uses names
//! wherever the specification defines them, and writes tags it does not know
//! as `<TTLV tag="0x540001" ...>`. [`Naming`] chooses the other forms the
//! Profiles allow.

use super::describe::holds_secrets;
use super::{
    Error, Naming, Syntax, check_name, parse_item_type, parse_tag, quoted_name, tag_hex, tag_label,
    tag_name, value_from_text, value_text, why_not,
};
use crate::spec::{Enumeration, ItemType, Tag};
use crate::ttlv::{Limits, TagId, Ttlv, Value};

/// The XML namespace of KMIP elements: `urn:oasis:tc:kmip:xmlns`.
pub const NAMESPACE: &str = "urn:oasis:tc:kmip:xmlns";

/// Element name used for items whose tag is given in attributes.
const TTLV_ELEMENT: &str = "TTLV";

/// Writes one item (usually a whole message) as an XML document.
///
/// Fails if the tree is deeper than [`Limits::default`] allows, or a string
/// contains a character XML cannot represent (control characters other than
/// tab, line feed and carriage return).
pub fn encode(item: &Ttlv) -> Result<String, Error> {
    encode_naming(item, &Naming::default())
}

/// Like [`encode`], writing the items of vendors as `names` says.
pub fn encode_naming(item: &Ttlv, names: &Naming) -> Result<String, Error> {
    let mut out = String::new();
    write_item(&mut out, item, 1, Limits::default().max_depth, "", names)?;
    Ok(out)
}

/// Reads an XML document containing one item (usually a whole message), with
/// the default [`Limits`].
pub fn decode(text: &str) -> Result<Ttlv, Error> {
    decode_with(text, &Limits::default())
}

/// Reads an XML document containing one item.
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
    let document = roxmltree::Document::parse(text)
        .map_err(|e| Error::new("", format!("invalid XML: {e}")))?;
    read_item(document.root_element(), 1, limits.depth(), "", names, false)
}

// --- Encoding -------------------------------------------------------------------

fn write_item(
    out: &mut String,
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
    let indent = "  ".repeat(depth - 1);
    let element = tag_name(item.tag, names).unwrap_or(TTLV_ELEMENT);
    out.push_str(&indent);
    out.push('<');
    out.push_str(element);
    if depth == 1 && names.xml_namespace {
        out.push_str(&format!(" xmlns=\"{NAMESPACE}\""));
    }
    if tag_name(item.tag, names).is_none() {
        out.push_str(&format!(" tag=\"{}\"", tag_hex(item.tag)));
    }
    if matches!(item.value, Value::Structure(_)) && names.structure_types {
        out.push_str(" type=\"Structure\"");
    }
    match &item.value {
        Value::Structure(children) if children.is_empty() => out.push_str("/>\n"),
        Value::Structure(children) => {
            out.push_str(">\n");
            for child in children {
                write_item(out, child, depth + 1, max_depth, &path, names)?;
            }
            out.push_str(&format!("{indent}</{element}>\n"));
        }
        value => {
            let text = value_text(item.tag, value, Syntax::Xml, names);
            let text = escape(&text).map_err(|m| Error::new(&path, m))?;
            out.push_str(&format!(
                " type=\"{}\" value=\"{text}\"/>\n",
                value.item_type().wire_name()
            ));
        }
    }
    Ok(())
}

/// Escapes text for an attribute value. Tab, line feed and carriage return
/// become character references so that attribute normalization keeps them.
fn escape(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c if c < ' ' || c == '\u{FFFE}' || c == '\u{FFFF}' => {
                return Err(format!(
                    "character U+{:04X} cannot be written in XML",
                    c as u32
                ));
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

// --- Decoding -------------------------------------------------------------------

fn read_item(
    node: roxmltree::Node<'_, '_>,
    depth: usize,
    max_depth: usize,
    parent: &str,
    names: &Naming,
    inside: bool,
) -> Result<Ttlv, Error> {
    let name = node.tag_name();
    let here = join(parent, name.name());
    if depth > max_depth {
        return Err(Error::new(
            &here,
            format!("structures are nested deeper than {max_depth} levels"),
        ));
    }
    if name.namespace().is_some_and(|ns| ns != NAMESPACE) {
        return Err(Error::new(
            &here,
            format!("element is not in the KMIP namespace {NAMESPACE}"),
        ));
    }

    let mut tag_attr = None;
    let mut name_attr = None;
    let mut type_attr = None;
    let mut value_attr = None;
    for attribute in node.attributes() {
        let slot = match (attribute.namespace(), attribute.name()) {
            (None, "type") => &mut type_attr,
            (None, "value") => &mut value_attr,
            (None, "tag") if name.name() == TTLV_ELEMENT => &mut tag_attr,
            (None, "name") if name.name() == TTLV_ELEMENT => &mut name_attr,
            _ => {
                return Err(Error::new(
                    &here,
                    format!("unexpected attribute {}", quoted_name(attribute.name())),
                ));
            }
        };
        *slot = Some(attribute.value());
    }

    let tag =
        element_tag(name.name(), tag_attr, name_attr, names).map_err(|m| Error::new(&here, m))?;
    let path = join(parent, &tag_label(tag));
    let item_type = match type_attr {
        Some(text) => parse_item_type(text).map_err(|m| Error::new(&path, m))?,
        None => ItemType::Structure,
    };

    if item_type == ItemType::Structure {
        if value_attr.is_some() {
            return Err(Error::new(&path, "a structure cannot have a value"));
        }
        let inside = holds_secrets(tag, inside);
        let mut children = Vec::new();
        for child in node.children() {
            if child.is_element() {
                children.push(read_item(
                    child,
                    depth + 1,
                    max_depth,
                    &path,
                    names,
                    inside,
                )?);
            } else {
                reject_text(child, &path)?;
            }
        }
        return Ok(Ttlv::structure(tag, children));
    }

    for child in node.children() {
        if child.is_element() {
            return Err(Error::new(&path, "only a structure can contain elements"));
        }
        reject_text(child, &path)?;
    }
    let text = value_attr.ok_or_else(|| Error::new(&path, "missing value attribute"))?;
    let value = value_from_text(tag, item_type, text, Syntax::Xml, names)
        .map_err(|m| Error::new(&path, why_not(tag, item_type, inside, m)))?;
    Ok(Ttlv::new(tag, value))
}

/// Resolves the tag of an element from its name or, for `TTLV`, its
/// attributes.
fn element_tag(
    element: &str,
    tag_attr: Option<&str>,
    name_attr: Option<&str>,
    names: &Naming,
) -> Result<TagId, String> {
    if element == TTLV_ELEMENT {
        return match (tag_attr, name_attr) {
            (Some(hex), name) => {
                let tag = parse_tag(hex, names)?;
                if let Some(name) = name {
                    check_name(tag, hex, name, names)?;
                }
                Ok(tag)
            }
            (None, Some(name)) => parse_tag(name, names),
            (None, None) => Err("a TTLV element needs a tag or name attribute".into()),
        };
    }
    if let Some(tag) = Tag::from_wire_name(element) {
        return Ok(tag.into());
    }
    match element.strip_prefix(['x', 'X']) {
        Some(digits) if digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()) => {
            parse_tag(&format!("0x{digits}"), names)
        }
        // An element with the name a vendor gives to one of its tags.
        _ => parse_tag(element, names).map_err(|_| format!("unknown tag {}", quoted_name(element))),
    }
}

/// Accepts comments, processing instructions and whitespace; rejects text.
fn reject_text(node: roxmltree::Node<'_, '_>, path: &str) -> Result<(), Error> {
    match node.text() {
        // Not the text itself, which can be a key in the wrong place.
        Some(text) if node.is_text() && !text.trim().is_empty() => Err(Error::new(
            path,
            format!(
                "unexpected text of {} characters (not shown)",
                text.trim().chars().count()
            ),
        )),
        _ => Ok(()),
    }
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}
