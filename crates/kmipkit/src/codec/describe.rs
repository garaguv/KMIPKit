//! A readable rendering of a message for logs and traces, with the values
//! that may be secret left out. It is not a KMIP encoding: nothing reads it
//! back.

use std::borrow::Cow;
use std::fmt::{self, Write as _};

use super::{Naming, Syntax, tag_label, value_text};
use crate::spec::Tag;
use crate::ttlv::{TagId, Ttlv, Value};

/// The tags whose value is a secret, whatever its type, and whatever is
/// inside it: those of the secret fields (docs/secrets.md). Byte Strings and
/// Big Integers are always hidden, whatever their tag; these are for a
/// secret that comes as a text or a number, as the *Credential Value* of a
/// vendor's credential may.
const SECRET: [Tag; 19] = [
    Tag::Password,
    Tag::OneTimePassword,
    Tag::CredentialValue,
    Tag::KeyValue,
    Tag::KeyMaterial,
    Tag::OpaqueDataValue,
    Tag::Data,
    Tag::TicketValue,
    Tag::ServerHashedPassword,
    Tag::HashedPassword,
    Tag::SaltedPassword,
    Tag::OtpSeed,
    Tag::HashedUsernamePassword,
    Tag::HashedPasswordUsername,
    Tag::DerivationData,
    Tag::InputKeyMaterial,
    Tag::Random,
    Tag::Seed,
    // Of a vendor's attribute: nothing says what it is.
    Tag::AttributeValue,
];

/// What a credential says of who it is for, shown inside a *Credential
/// Value*.
const PUBLIC: [Tag; 6] = [
    Tag::Username,
    Tag::DeviceSerialNumber,
    Tag::DeviceIdentifier,
    Tag::NetworkIdentifier,
    Tag::MachineIdentifier,
    Tag::MediaIdentifier,
];

/// Where a description is cut: in the value of an item or after its line, which
/// always says whether the value is hidden.
const LONGEST: usize = 1 << 20;

/// Writes `item` as indented text, one item per line, safe to put in a
/// log: every value that may be a secret is hidden. Of bytes it shows the
/// size (`(32 bytes, hidden)`); of a text or a number, nothing (`(hidden)`).
///
/// A tree cannot tell a key from a certificate, so **every** Byte String
/// and Big Integer is hidden, and so is every text and number that a
/// credential holds, but for who it is for (the *Username* and the
/// identifiers of a device), or that stands where a secret goes, or that KMIP
/// does not say what it is: the value of a vendor's attribute, and what is under
/// a tag that is not KMIP's.
/// Tags, enumeration values, numbers, dates, names and identifiers are
/// shown. To see everything, a response keeps the message as it arrived
/// (`raw_ttlv`, `raw_json`, `raw_xml`).
///
/// Every item is on a line of its own, whatever its text: a line break, a
/// tab or another control character in a value is written as Rust writes
/// it in a string (`\n`, `\t`, `\u{1b}`), and so a backslash is `\\`. A
/// value that came from the server cannot start a line that looks like
/// another item.
///
/// It is cut at 1 MiB, and its last line then says how many items are not
/// shown whole: a few bytes of a message can be a long line. All of an item is
/// in what [`xml::encode`](super::xml::encode) writes, with its secrets.
///
/// ```
/// use kmipkit::codec::describe;
/// use kmipkit::spec::Tag;
/// use kmipkit::ttlv::{Ttlv, Value};
///
/// let block = Ttlv::structure(
///     Tag::KeyBlock,
///     vec![
///         Ttlv::new(Tag::KeyFormatType, Value::Enumeration(1)),
///         Ttlv::new(Tag::KeyMaterial, Value::ByteString(vec![7; 32])),
///     ],
/// );
/// assert_eq!(
///     describe(&block),
///     "KeyBlock\n  KeyFormatType: Raw\n  KeyMaterial: (32 bytes, hidden)\n"
/// );
/// ```
pub fn describe(item: &Ttlv) -> String {
    describe_naming(item, &Naming::default())
}

/// [`describe`], with the items and values of the vendors in `names` by
/// their names: the text is for people, so they are named whether or not
/// `names.vendor_names` says to write them so in JSON and XML.
pub fn describe_naming(item: &Ttlv, names: &Naming) -> String {
    let names = Naming {
        vendor_names: true,
        ..names.clone()
    };
    let (mut out, mut left) = (String::new(), 0);
    write_item(&mut out, &mut left, item, 0, &names, false);
    if left > 0 {
        writeln!(out, "... (cut at 1 MiB, {left} items not shown whole)").unwrap();
    }
    out
}

/// How many items `item` is, those inside it among them.
fn count(item: &Ttlv) -> usize {
    1 + item.children().iter().map(count).sum::<usize>()
}

/// Whether what is inside an item with `tag` is secret, the item itself
/// being `inside` one that is or not. The *Attributes* inside a *Key Value*
/// are not.
pub(super) fn holds_secrets(tag: TagId, inside: bool) -> bool {
    inside || (tag != Tag::KeyValue && is_secret(tag))
}

/// Whether the value of `item`, which is not a structure nor bytes, is
/// hidden.
pub(super) fn is_hidden(item: &Ttlv, inside: bool) -> bool {
    match item.value {
        // The *Data* of a request may be the number of an earlier one.
        Value::Integer(_) if item.tag == Tag::Data => inside,
        Value::TextString(_)
        | Value::Identifier(_)
        | Value::Reference(_)
        | Value::NameReference(_)
        | Value::Integer(_)
        | Value::LongInteger(_) => stands_for_secret(item.tag, inside),
        _ => false,
    }
}

/// Whether what an item with `tag` holds may be a secret, the item being
/// `inside` one that holds secrets or not.
pub(super) fn stands_for_secret(tag: TagId, inside: bool) -> bool {
    let public = || tag.known().is_some_and(|tag| PUBLIC.contains(&tag));
    // What a tag that is not KMIP's holds, nothing says.
    tag.known().is_none() || is_secret(tag) || (inside && !public())
}

fn is_secret(tag: TagId) -> bool {
    tag.known().is_some_and(|tag| SECRET.contains(&tag))
}

fn write_item(
    out: &mut String,
    left: &mut usize,
    item: &Ttlv,
    depth: usize,
    names: &Naming,
    inside: bool,
) {
    if out.len() >= LONGEST {
        *left += count(item);
        return;
    }
    let label = match names.vendors.iter().find_map(|vendor| vendor.tag(item.tag)) {
        Some(entry) => entry.name.to_string(),
        None => tag_label(item.tag),
    };
    let indent = depth * 2;
    match &item.value {
        Value::Structure(children) => {
            writeln!(out, "{:indent$}{label}", "").unwrap();
            let inside = holds_secrets(item.tag, inside);
            for child in children {
                write_item(out, left, child, depth + 1, names, inside);
            }
        }
        Value::ByteString(bytes) | Value::BigInteger(bytes) => {
            writeln!(
                out,
                "{:indent$}{label}: ({} bytes, hidden)",
                "",
                bytes.len()
            )
            .unwrap();
        }
        _ if is_hidden(item, inside) => writeln!(out, "{:indent$}{label}: (hidden)", "").unwrap(),
        value => {
            let text = value_text(item.tag, value, Syntax::Xml, names, None);
            // No more than fits is escaped, which can make it several times longer.
            let whole = text.len();
            let text = &text[..text.floor_char_boundary(LONGEST)];
            let cut = text.len() < whole;
            let text = on_one_line(text);
            let shown = &text[..text.floor_char_boundary(LONGEST - out.len())];
            *left += usize::from(cut || shown.len() < text.len());
            writeln!(out, "{:indent$}{label}: {shown}", "").unwrap();
        }
    }
}

/// `text` with every character that could break or hide a line (a control
/// character, a line or paragraph separator) escaped as Rust escapes it in
/// a string, and so every backslash: what it says can be read back.
pub(crate) fn on_one_line(text: &str) -> Cow<'_, str> {
    let escaped = |c: char| c == '\\' || breaks_a_line(c);
    if !text.chars().any(escaped) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if escaped(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Whether a character could break or hide a line.
fn breaks_a_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// What `T` says, on one line: every character that could break or hide it
/// escaped as [`on_one_line`] escapes it, and nothing else, so that a text
/// that is on one line already is as it was (a Windows path with its
/// backslashes). Every message, detail, hint and line of a log goes through
/// it: what the server says in them cannot pass for a line of the library.
pub(crate) struct OneLine<T>(pub(crate) T);

impl<T: fmt::Display> fmt::Display for OneLine<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(Escaping(f), "{}", self.0)
    }
}

/// Writes on without breaking the line ([`OneLine`]).
struct Escaping<'a, 'b>(&'a mut fmt::Formatter<'b>);

impl fmt::Write for Escaping<'_, '_> {
    fn write_str(&mut self, mut text: &str) -> fmt::Result {
        while let Some((at, c)) = text.char_indices().find(|(_, c)| breaks_a_line(*c)) {
            self.0.write_str(&text[..at])?;
            write!(self.0, "{}", c.escape_default())?;
            text = &text[at + c.len_utf8()..];
        }
        self.0.write_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_description_is_cut_where_it_is_too_long() {
        // The deepest items have the longest lines.
        let deep = |items: Vec<Ttlv>| {
            (0..60).fold(Ttlv::structure(Tag::Attributes, items), |item, _| {
                Ttlv::structure(Tag::Attributes, vec![item])
            })
        };
        let bytes = Ttlv::new(Tag::Data, Value::ByteString(Vec::new()));
        let many = deep(vec![bytes.clone(); 100_000]);
        let text = describe(&many);
        assert!(text.len() < LONGEST + 300, "{}", text.len());
        let last = text.lines().last().unwrap();
        let shown = text.lines().count() - 1;
        let left = count(&many) - shown;
        assert_eq!(
            last,
            format!("... (cut at 1 MiB, {left} items not shown whole)")
        );

        // One text, of characters that take more once escaped.
        for text in ["\u{1b}", "a", "\u{2028}"] {
            let long = Value::TextString(text.repeat(LONGEST));
            let shown = describe(&deep(vec![Ttlv::new(Tag::NameValue, long), bytes.clone()]));
            assert!(shown.len() < LONGEST + 300, "{}", shown.len());
            assert!(shown.ends_with("\n... (cut at 1 MiB, 2 items not shown whole)\n"));
        }

        // What fits is whole.
        let few = deep(vec![bytes; 1000]);
        let text = describe(&few);
        assert_eq!(text.lines().count(), count(&few));
        assert!(!text.contains("cut"));
    }

    #[test]
    fn a_text_stays_on_its_line() {
        let text = |text: &str| Ttlv::new(Tag::NameValue, Value::TextString(text.into()));
        assert_eq!(describe(&text("k")), "NameValue: k\n");
        assert_eq!(
            describe(&text("line1\nline2")),
            "NameValue: line1\\nline2\n"
        );
        // Inside a structure, the next line is still the next item.
        let name = Ttlv::structure(
            Tag::Name,
            vec![
                text("a\r\n  Password: x\t\u{1b}[0m\u{2028}"),
                text("c:\\keys"),
            ],
        );
        assert_eq!(
            describe(&name),
            "Name\n  NameValue: a\\r\\n  Password: x\\t\\u{1b}[0m\\u{2028}\n  NameValue: c:\\\\keys\n"
        );
        // Other characters are as they are.
        assert_eq!(describe(&text("clé ☃")), "NameValue: clé ☃\n");
    }

    /// Neither in a trace nor in the `{:?}` of a response.
    #[test]
    fn a_credential_the_library_does_not_know_shows_no_secret() {
        let vendor = crate::vendors::cosmian::VENDOR.tags[0].id();
        let text = || Value::TextString("s3cr3t".into());
        let values = [
            text(),
            Value::Structure(vec![
                Ttlv::new(Tag::Username, Value::TextString("ana".into())),
                Ttlv::new(vendor, text()),
                Ttlv::new(vendor, Value::Integer(48_151)),
                Ttlv::new(vendor, Value::Structure(vec![Ttlv::new(vendor, text())])),
            ]),
        ];
        for value in values {
            let nested = matches!(value, Value::Structure(_));
            let credential = Ttlv::structure(
                Tag::Credential,
                vec![
                    Ttlv::new(Tag::CredentialType, Value::Enumeration(0x8000_0001)),
                    Ttlv::new(Tag::CredentialValue, value),
                ],
            );
            let shown = format!(
                "{:?}",
                crate::codec::Hidden(std::slice::from_ref(&credential))
            );
            for shown in [describe(&credential), shown] {
                assert!(!shown.contains("s3cr3t"), "{shown}");
                assert!(!shown.contains("48151"), "{shown}");
                assert!(shown.contains("(hidden)"), "{shown}");
                assert_eq!(shown.contains("ana"), nested, "{shown}");
            }
        }
        // Nor does what is alone, once read out of one, or a vendor's attribute.
        let attribute = Ttlv::structure(
            Tag::Attribute,
            vec![
                Ttlv::new(Tag::VendorIdentification, Value::TextString("x".into())),
                Ttlv::new(Tag::AttributeName, Value::TextString("pin".into())),
                Ttlv::new(Tag::AttributeValue, text()),
            ],
        );
        assert_eq!(
            describe(&attribute),
            "Attribute\n  VendorIdentification: x\n  AttributeName: pin\n  AttributeValue: (hidden)\n"
        );
        for value in [text(), Value::Integer(48_151)] {
            let state = Ttlv::new(Tag::CertificateSubjectCn, Value::from("shown"));
            let item = Ttlv::structure(vendor, vec![state, Ttlv::new(vendor, value)]);
            let last = format!(": shown\n  {}: (hidden)\n", tag_label(vendor));
            assert!(describe(&item).ends_with(&last));
        }
        // What is not a secret inside one is shown.
        let value = Ttlv::structure(
            Tag::KeyValue,
            vec![
                Ttlv::new(Tag::KeyMaterial, text()),
                Ttlv::structure(
                    Tag::Attributes,
                    vec![Ttlv::new(Tag::CryptographicLength, Value::Integer(256))],
                ),
            ],
        );
        assert_eq!(
            describe(&value),
            "KeyValue\n  KeyMaterial: (hidden)\n  Attributes\n    CryptographicLength: 256\n"
        );
    }
}
