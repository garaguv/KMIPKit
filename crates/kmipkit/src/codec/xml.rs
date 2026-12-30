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
    tag_name, tags_of_kmip, value_from_text, value_text, version_of, why_not,
};
use crate::Version;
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
    tags_of_kmip(item)?;
    let mut out = String::new();
    write_item(
        &mut out,
        item,
        1,
        Limits::default().max_depth,
        "",
        (names, version_of(item)),
    )?;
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
    check_shape(text, limits.depth(), limits.items())?;
    let document = roxmltree::Document::parse(text)
        .map_err(|e| Error::new("", format!("invalid XML: {e}")))?;
    read_item(document.root_element(), 1, limits.depth(), "", names, false)
}

/// The most attributes an element may have, the declarations of namespaces
/// apart: KMIP writes `tag`, `name`, `type` and `value`.
const MAX_ATTRIBUTES: usize = 4;

/// The most declarations of namespaces an element may be in: its own and those
/// of the elements around it. KMIP has one namespace. For each element that
/// declares one the parser copies all it is in.
const MAX_NAMESPACES: usize = 32;

/// Looks at the depth, at the number of items, of attributes and of
/// namespaces of an XML before it is parsed: the parser keeps all of them. What
/// it skips (a comment, a processing instruction) counts as an item.
///
/// It tells elements apart as the parser does, up to where the parser stops:
/// in both, comments, processing instructions and CDATA end at their first
/// mark, a value ends at its quote, and a DTD, which could bring elements in
/// an entity, is refused by the parser. The test
/// `what_is_looked_at_before_is_what_the_parser_reads` compares them.
fn check_shape(text: &str, max_depth: usize, max_items: usize) -> Result<(), Error> {
    const SKIPPED: [(&str, &str); 4] = [
        ("<!--", "-->"),
        ("<![CDATA[", "]]>"),
        ("<?", "?>"),
        ("</", ">"),
    ];
    let wrong = |why: String| Err(Error::new("", why));
    let (mut rest, mut items) = (text, 0_usize);
    // The declarations that hold in each element that is open.
    let mut open: Vec<usize> = Vec::new();
    while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        let skipped = SKIPPED.iter().find(|(start, _)| rest.starts_with(start));
        // The declaration of the document, which the parser takes only at its
        // start, is nothing of the message.
        if !rest.starts_with("</") && !rest.starts_with("<?xml ") {
            items += 1;
            if items > max_items {
                return wrong(format!("document has more than {max_items} items"));
            }
        }
        if let Some((start, end)) = skipped {
            if *start == "</" {
                open.pop();
            }
            // With no end, the parser stops here too.
            let Some((_, after)) = rest[start.len()..].split_once(end) else {
                break;
            };
            rest = after;
            continue;
        }
        // One more, for `read_item` to say which item is too deep.
        if open.len() > max_depth {
            return wrong(format!(
                "structures are nested deeper than {max_depth} levels"
            ));
        }
        let (mut quote, mut attributes, mut last, mut length) = (None, 0, 0, rest.len());
        let mut name = 0;
        let mut namespaces = open.last().copied().unwrap_or(0);
        for (at, byte) in rest.bytes().enumerate() {
            match (quote, byte) {
                (Some(open), _) if byte == open => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(byte),
                (None, b'=') => match rest[name..at].trim_ascii_end() {
                    name if name == "xmlns" || name.starts_with("xmlns:") => namespaces += 1,
                    _ => attributes += 1,
                },
                (None, b'>') => {
                    length = at + 1;
                    break;
                }
                // Where the name of an attribute starts.
                (None, _) if matches!(last, b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'') => {
                    if !byte.is_ascii_whitespace() {
                        name = at;
                    }
                }
                (None, _) => {}
            }
            last = byte;
        }
        if attributes > MAX_ATTRIBUTES {
            return wrong(format!(
                "an element has more than {MAX_ATTRIBUTES} attributes"
            ));
        }
        if namespaces > MAX_NAMESPACES {
            return wrong(format!(
                "an element is in more than {MAX_NAMESPACES} declarations of namespaces"
            ));
        }
        if last != b'/' {
            open.push(namespaces);
        }
        rest = &rest[length..];
    }
    Ok(())
}

// --- Encoding -------------------------------------------------------------------

fn write_item(
    out: &mut String,
    item: &Ttlv,
    depth: usize,
    max_depth: usize,
    parent: &str,
    (names, version): (&Naming, Option<Version>),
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
                write_item(out, child, depth + 1, max_depth, &path, (names, version))?;
            }
            out.push_str(&format!("{indent}</{element}>\n"));
        }
        value => {
            let text = value_text(item.tag, value, Syntax::Xml, names, version);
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

#[cfg(test)]
mod shape_tests {
    use super::{MAX_ATTRIBUTES, MAX_NAMESPACES, check_shape};

    /// Every text of a few pieces that the parser reads: its depth, its
    /// attributes and its namespaces are the same for both, and so are its
    /// items, what is skipped among them.
    #[test]
    fn what_is_looked_at_before_is_what_the_parser_reads() {
        let four: String = (0..MAX_ATTRIBUTES).map(|n| format!(" a{n}='='")).collect();
        let full = format!("<f{four} xmlns:x='=' xmlns = \"xmlns:y='\"\n\txmlns:z\t='z'>");
        let over = format!("<o{four} xmlnsn='n'>");
        let pieces = [
            "<a>",
            "</a>",
            "<b/>",
            "<b />",
            "<c d='/'>",
            "</c>",
            "<c d=\"'>/\" e='\">'/>",
            "<!-- <a> -->",
            "<!-->-->",
            "<!--->",
            "<![CDATA[<a>]]>",
            "<![CDATA[]]]]>",
            "<?p <a>?>",
            "<?p?>",
            "&lt;a&gt;",
            "&#60;a>",
            ">",
            "/>",
            "=\"'",
            "]]",
            "<",
            "<?xml version='1.0'?>",
            "<!DOCTYPE a>",
            &full,
            "</f>",
            &over,
            "</o>",
        ];
        // The next numbers of a fixed sequence: the same texts each time.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % below as u64).unwrap()
        };
        let (mut read, mut deepest) = (0, 0);
        for _ in 0..200_000 {
            // Half of them inside an element, or few would be a document.
            let middle: String = (0..next(7)).map(|_| pieces[next(pieces.len())]).collect();
            let text = match next(2) {
                0 => middle,
                _ => format!("<a>{middle}</a>"),
            };
            let Ok(document) = roxmltree::Document::parse(&text) else {
                continue;
            };
            read += 1;
            let elements = || document.descendants().filter(|node| node.is_element());
            let level = |node: roxmltree::Node<'_, '_>| {
                node.ancestors().filter(|node| node.is_element()).count()
            };
            let depth = elements().map(level).max().unwrap();
            deepest = deepest.max(depth);
            if elements().any(|node| node.tag_name().name() == "o") {
                assert!(
                    check_shape(&text, usize::MAX, usize::MAX).is_err(),
                    "{text}"
                );
                continue;
            }
            // `check_shape` lets one level more pass.
            assert!(check_shape(&text, depth - 1, usize::MAX).is_ok(), "{text}");
            if depth > 1 {
                assert!(check_shape(&text, depth - 2, usize::MAX).is_err(), "{text}");
            }
            // CDATA is text, and no node of its own.
            let nodes = document.descendants().skip(1);
            let nodes = nodes.filter(|node| !node.is_text()).count();
            let marks = nodes + text.matches("<![CDATA[").count();
            assert!(check_shape(&text, usize::MAX, marks).is_ok(), "{text}");
            assert!(check_shape(&text, usize::MAX, nodes - 1).is_err(), "{text}");
        }
        assert!(read > 10_000 && deepest >= 3, "{read} read, {deepest} deep");
    }

    #[test]
    fn the_namespaces_an_element_is_in_are_few() {
        let checked = |text: &str| check_shape(text, usize::MAX, usize::MAX);
        let declared = |from: usize, count: usize| -> String {
            let one = |n| format!(" xmlns:n{n}='u'");
            (from..from + count).map(one).collect()
        };
        let half = MAX_NAMESPACES / 2;
        let outer = format!("<a{}><b{}>", declared(0, half), declared(half, half - 1));
        let within = format!("{outer}<c xmlns='u'/><c xmlns='u'/></b></a>");
        assert!(checked(&within).is_ok());
        let document = roxmltree::Document::parse(&within).unwrap();
        let most = document.descendants().map(|node| node.namespaces().count());
        assert_eq!(most.max(), Some(MAX_NAMESPACES));
        let beyond = format!("{outer}<c xmlns='u' xmlns:m='u'/></b></a>");
        assert!(checked(&beyond).is_err());
        // One that is closed no longer counts: each element may say its own.
        let each = "<c xmlns='u'><d/></c>".repeat(MAX_NAMESPACES * 2);
        assert!(checked(&format!("<a>{each}</a>")).is_ok());
    }
}
