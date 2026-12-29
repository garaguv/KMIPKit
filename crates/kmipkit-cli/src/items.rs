//! The attributes and the items of KMIP as a command line writes them:
//! `NAME=VALUE`, or an item in JSON, XML or TTLV; and how those of the server
//! are shown.

use std::io::Read;

use kmipkit::codec::{Naming, json, xml};
use kmipkit::protocol::attributes::{Attribute, Link, Name, RotateName, VendorAttribute};
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::spec::{self, Entry, Enumeration, LinkType, Tag};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::{self, Limits, Ttlv};
use kmipkit::{Secret, Version};
use serde_json::{Map, Value, json};

use crate::args::Args;
use crate::{Failure, one_line};

/// How the arguments that [`attributes`] reads are written, for the errors.
const FORMS: &str = "NAME=VALUE, VENDOR:NAME=VALUE, or @FILE, an item of KMIP in JSON, XML or TTLV";

/// A name without case, spaces, hyphens and the rest: `pre-active` is
/// *Pre-Active*.
fn plain(text: &str) -> String {
    text.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The value of an enumeration by its name, as a person writes it: `aes`,
/// `pre-active`, `ML-DSA-65`.
pub fn find<T: Enumeration>(text: &str) -> Option<T> {
    let same = |entry: &&Entry<T>| plain(entry.name) == plain(text);
    T::ENTRIES.iter().find(same).map(|entry| entry.item)
}

/// The bytes of a file, or of the standard input if it is `-`.
pub fn bytes(path: &str) -> Result<Secret<Vec<u8>>, Failure> {
    let read = match path {
        "-" => {
            // With room, so that it does not leave copies as it grows.
            let mut all = Vec::with_capacity(64 * 1024);
            let read = std::io::stdin().lock().read_to_end(&mut all);
            let all = Secret::new(all);
            read.map(|_| all)
        }
        path => std::fs::read(path).map(Secret::new),
    };
    read.map_err(|error| Failure::Other(format!("{path}: {error}"), None))
}

/// An item of KMIP, and the encoding it was in, which its first byte says:
/// `{` is JSON, `<` is XML, and the rest TTLV. Why it is none is in one line.
pub fn item(text: &[u8], names: &Naming) -> Result<(Ttlv, Encoding), String> {
    let first = text.iter().find(|byte| !byte.is_ascii_whitespace());
    let encoding = match first {
        None => return Err("it is empty".into()),
        Some(b'{') => Encoding::Json,
        Some(b'<') => Encoding::Xml,
        Some(_) => Encoding::Ttlv,
    };
    let limits = Limits::default();
    let decode = match encoding {
        Encoding::Json => json::decode_naming,
        Encoding::Xml => xml::decode_naming,
        _ => {
            let item = ttlv::decode(text).map_err(|error| format!("not TTLV: {error}"))?;
            return Ok((item, encoding));
        }
    };
    let text = std::str::from_utf8(text).map_err(|error| format!("not UTF-8: {error}"))?;
    let item = decode(text, &limits, names).map_err(|error| one_line(&error.to_string()))?;
    Ok((item, encoding))
}

/// An item in the encoding asked for. In JSON and XML with a line end.
pub fn write(item: &Ttlv, encoding: Encoding, names: &Naming) -> Result<Secret<Vec<u8>>, Failure> {
    let failed = |error: String| Failure::Other(error, None);
    let text = match encoding {
        Encoding::Json => json::encode_naming(item, names),
        Encoding::Xml => xml::encode_naming(item, names),
        _ => {
            let bytes = ttlv::encode(item).map_err(|error| failed(error.to_string()))?;
            return Ok(Secret::new(bytes));
        }
    };
    let mut text = text.map_err(|error| failed(error.to_string()))?;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Ok(Secret::new(text.into_bytes()))
}

/// A date as `2027-01-31`, `2027-01-31T12:00:00Z` or `now`, in seconds since
/// 1970.
pub fn date(what: &str, text: &str) -> Result<i64, Failure> {
    let wrong = || {
        Failure::Usage(format!(
            "{what} {text}: a date is 2027-01-31, 2027-01-31T12:00:00Z or now"
        ))
    };
    if text == "now" {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        return Ok(now.map_or(0, |since| since.as_secs() as i64));
    }
    match typed(Tag::ActivationDate, "DateTime", &whole_date(text)).map(|item| item.value) {
        Some(ttlv::Value::DateTime(seconds)) => Ok(seconds),
        _ => Err(wrong()),
    }
}

fn whole_date(text: &str) -> String {
    let day = text.len() == 10 && text.as_bytes()[4] == b'-';
    if day {
        format!("{text}T00:00:00Z")
    } else {
        text.into()
    }
}

/// An item with a value of this type, as the JSON of KMIP reads it: the names
/// of an enumeration and of the bits of a mask, a date.
fn typed(tag: Tag, kind: &str, value: &str) -> Option<Ttlv> {
    let text = json!({"tag": tag.wire_name(), "type": kind, "value": value}).to_string();
    json::decode(&text).ok()
}

/// The attributes of the option `--{flag}`, which may be given several times.
pub fn attributes(
    args: &Args,
    flag: &str,
    version: Version,
    names: &Naming,
) -> Result<Vec<Attribute>, Failure> {
    let mut all = Vec::new();
    for text in args.every(flag) {
        all.extend(attribute(text, version, names)?);
    }
    Ok(all)
}

/// The attribute that one argument says: `NAME=VALUE` with a name of KMIP or
/// of a link, `VENDOR:NAME=VALUE`, or `@FILE` with an attribute, or with an
/// *Attributes* that has several.
pub fn attribute(text: &str, version: Version, names: &Naming) -> Result<Vec<Attribute>, Failure> {
    let wrong = |why: String| Failure::Usage(format!("{text}: {why}"));
    if let Some(path) = text.strip_prefix('@') {
        let (item, _) = item(&bytes(path)?, names).map_err(wrong)?;
        let read = |item: &Ttlv| {
            Attribute::decode(item, version).map_err(|error| wrong(error.to_string()))
        };
        return if item.tag == Tag::Attributes {
            item.children().iter().map(read).collect()
        } else {
            Ok(vec![read(&item)?])
        };
    }
    let (name, value) = text
        .split_once('=')
        .ok_or_else(|| wrong(format!("an attribute is {FORMS}")))?;
    if let Some((vendor, name)) = name.split_once(':') {
        return Ok(vec![VendorAttribute::new((vendor, name), value).into()]);
    }
    if let Some(link) = find::<LinkType>(name) {
        let link = Link::new(link, value).to_attribute(version);
        return Ok(vec![link.map_err(|error| wrong(error.to_string()))?]);
    }
    let tag = find::<Tag>(name).ok_or_else(|| {
        wrong(format!(
            "KMIP has no attribute {name}; one of a vendor is VENDOR:NAME=VALUE"
        ))
    })?;
    match tag {
        Tag::Name => return Ok(vec![Attribute::Name(Name::new(value))]),
        Tag::RotateName => return Ok(vec![Attribute::RotateName(RotateName::new(value))]),
        _ => {}
    }
    for item in candidates(tag, value) {
        if let Ok(attribute) = Attribute::decode(&item, version)
            && !matches!(attribute, Attribute::Other(_))
            && attribute.encode(version).is_ok()
        {
            return Ok(vec![attribute]);
        }
    }
    Err(wrong(why_not(tag, value, version)))
}

/// The items that `value` may be for `tag`, one for each type that can hold it.
fn candidates(tag: Tag, value: &str) -> Vec<Ttlv> {
    use ttlv::Value as V;
    let joined: String = value
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .map(|c| if c == ',' { '|' } else { c })
        .collect();
    let mut all: Vec<Ttlv> = Vec::new();
    all.extend(typed(tag, "Enumeration", &joined));
    if spec::holds_mask(tag) {
        all.extend(typed(tag, "Integer", &joined));
    }
    let mut add = |value: V| all.push(Ttlv::new(tag, value));
    if let Ok(number) = value.parse::<i64>() {
        i32::try_from(number)
            .into_iter()
            .for_each(|n| add(V::Integer(n)));
        u32::try_from(number)
            .into_iter()
            .for_each(|n| add(V::Interval(n)));
        add(V::LongInteger(number));
    }
    match value {
        "true" => add(V::Boolean(true)),
        "false" => add(V::Boolean(false)),
        _ => {}
    }
    add(V::TextString(value.into()));
    // KMIP 3.0 has a type for what names an object.
    add(V::Identifier(value.into()));
    add(V::Reference(value.into()));
    all.extend(typed(tag, "DateTime", &whole_date(value)));
    if let Some(hexadecimal) = value.strip_prefix("0x") {
        all.extend(typed(tag, "ByteString", hexadecimal));
    }
    all
}

/// Why `value` is none of what the attribute takes.
fn why_not(tag: Tag, value: &str, version: Version) -> String {
    let name = tag.name();
    if !tag.is_defined_in(version) {
        return format!("KMIP {version} has no {name}");
    }
    // What a whole structure needs is in a file.
    if value.is_empty() || spec::value_name(tag, 1).is_none() {
        return format!(
            "{value:?} is not a value of {name}; one with several fields goes in a file: {FORMS}"
        );
    }
    let values: Vec<&str> = (0..=64).filter_map(|n| spec::value_name(tag, n)).collect();
    format!(
        "{value:?} is not a value of {name} in KMIP {version}; some are: {}",
        values.join(", ")
    )
}

/// The attribute that one argument names: `NAME`, that of a link, or
/// `VENDOR:NAME`.
pub fn reference(text: &str, version: Version) -> Result<AttributeReference, Failure> {
    if let Some((vendor, name)) = text.split_once(':') {
        return Ok(AttributeReference::Vendor {
            vendor_identification: vendor.into(),
            attribute_name: name.into(),
        });
    }
    let link = find::<LinkType>(text).and_then(|link| Link::reference(link, version));
    link.or_else(|| find::<Tag>(text).map(AttributeReference::from))
        .ok_or_else(|| {
            Failure::Usage(format!(
                "{text}: KMIP has no such attribute; one of a vendor is VENDOR:NAME"
            ))
        })
}

/// The name of an attribute that is named and not given, as [`shown`] says it.
pub fn name_of(reference: &AttributeReference, names: &Naming) -> String {
    match reference {
        AttributeReference::Vendor {
            vendor_identification,
            attribute_name,
        } => format!("{vendor_identification}:{attribute_name}"),
        AttributeReference::Standard(tag) => {
            shown_tag(&Ttlv::new(*tag, ttlv::Value::Boolean(true)), names)
        }
    }
}

/// The name and the value of an attribute, as `--json` gives them: `{"name",
/// "value"}`. The value is a number, a text, a Boolean, the names of an
/// enumeration or of the bits of a mask, a date as `2027-01-31T12:00:00+00:00`,
/// bytes in hexadecimal; and of a structure, an object with its fields by
/// their names.
pub fn shown(
    attribute: &Attribute,
    version: Version,
    names: &Naming,
) -> Result<(String, Value), Failure> {
    if let Attribute::Vendor(of) = attribute {
        let name = format!("{}:{}", of.vendor_identification, of.attribute_name);
        let value = of.attribute_value.clone().map_or(Value::Null, |value| {
            shown_value(&Ttlv::new(Tag::AttributeValue, value), names)
        });
        return Ok((name, value));
    }
    if let Attribute::Name(name) = attribute {
        return Ok(("Name".into(), json!(name.value)));
    }
    let item = attribute
        .encode(version)
        .map_err(|error| Failure::Other(error.to_string(), None))?;
    Ok((shown_tag(&item, names), shown_value(&item, names)))
}

/// The name of an item: that of KMIP, that of a vendor, or its number.
fn shown_tag(item: &Ttlv, names: &Naming) -> String {
    match item.tag.known() {
        Some(tag) => tag.name().into(),
        None => {
            let own = names.vendors.iter().find_map(|vendor| vendor.tag(item.tag));
            own.map_or_else(|| item.tag.to_string(), |entry| entry.name.into())
        }
    }
}

/// The value of an item for [`shown`].
pub fn shown_value(item: &Ttlv, names: &Naming) -> Value {
    use ttlv::Value as V;
    let named = |bits: u32| item.tag.known().and_then(|tag| spec::value_name(tag, bits));
    match &item.value {
        V::Structure(fields) => {
            let mut object = Map::new();
            for field in fields {
                let value = shown_value(field, names);
                match object.entry(shown_tag(field, names)) {
                    serde_json::map::Entry::Vacant(place) => {
                        place.insert(value);
                    }
                    // A field that is several times is a list.
                    serde_json::map::Entry::Occupied(mut place) => match place.get_mut() {
                        Value::Array(all) => all.push(value),
                        first => *first = json!([first.take(), value]),
                    },
                }
            }
            Value::Object(object)
        }
        V::Integer(bits) if item.tag.known().is_some_and(spec::holds_mask) => {
            let bits = *bits as u32;
            let set = (0..32)
                .map(|shift| 1u32 << shift)
                .filter(|bit| bits & bit != 0);
            let all: Vec<String> = set
                .map(|bit| named(bit).map_or_else(|| format!("{bit:#x}"), Into::into))
                .collect();
            json!(all)
        }
        V::Integer(number) => json!(number),
        V::LongInteger(number) => json!(number),
        V::Interval(number) => json!(number),
        V::Boolean(on) => json!(on),
        V::Enumeration(number) => {
            json!(named(*number).map_or_else(|| format!("{number:#x}"), Into::into))
        }
        V::TextString(text) | V::Identifier(text) | V::Reference(text) | V::NameReference(text) => {
            json!(text)
        }
        // The rest as the JSON of KMIP writes it.
        _ => json::encode_naming(item, names)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .map_or(Value::Null, |mut item| item["value"].take()),
    }
}

/// A value of [`shown`] for people, in one line.
pub fn in_a_line(value: &Value) -> String {
    match value {
        Value::Null => "-".into(),
        Value::String(text) => one_line(text),
        Value::Array(all) if all.iter().all(Value::is_string) => {
            let all: Vec<&str> = all.iter().filter_map(Value::as_str).collect();
            one_line(&all.join(", "))
        }
        other => one_line(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str, version: Version) -> Attribute {
        match attribute(text, version, &Naming::default()) {
            Ok(mut read) if read.len() == 1 => read.remove(0),
            Ok(read) => panic!("{text}: {read:?}"),
            Err(Failure::Usage(why) | Failure::Other(why, _)) => panic!("{why}"),
            Err(Failure::Kmip(error)) => panic!("{error}"),
        }
    }

    /// Each is read and shown again as it was written.
    #[test]
    fn an_attribute_is_read_and_shown() {
        for (text, name, value) in [
            ("name=web", "Name", json!("web")),
            (
                "cryptographic length=256",
                "Cryptographic Length",
                json!(256),
            ),
            (
                "Cryptographic Algorithm=chacha20-poly1305",
                "Cryptographic Algorithm",
                json!("ChaCha20Poly1305"),
            ),
            (
                "CryptographicUsageMask=encrypt,wrap key",
                "Cryptographic Usage Mask",
                json!(["Encrypt", "Wrap Key"]),
            ),
            ("extractable=false", "Extractable", json!(false)),
            ("Comment=42", "Comment", json!("42")),
            ("Comment=a=b", "Comment", json!("a=b")),
            (
                "deactivation-date=2027-01-31",
                "Deactivation Date",
                json!("2027-01-31T00:00:00+00:00"),
            ),
            ("Rotate Interval=86400", "Rotate Interval", json!(86400)),
            ("example:tier=gold", "example:tier", json!("gold")),
        ] {
            for version in [Version::V2_1, Version::V3_0] {
                let read = one(text, version);
                let shown = shown(&read, version, &Naming::default());
                let (of, is) = shown.unwrap_or_else(|_| panic!("{text}"));
                assert_eq!((of.as_str(), &is), (name, &value), "{text} in {version}");
            }
        }
    }

    #[test]
    fn a_link_is_the_one_of_its_version() {
        let text = "replacement object link=7d41be";
        assert!(matches!(one(text, Version::V2_1), Attribute::Link(_)));
        let three = one(text, Version::V3_0);
        assert!(matches!(three, Attribute::ReplacementObjectLink(_)));
    }

    #[test]
    fn what_is_no_attribute_says_why() {
        for (text, why) in [
            ("web", "NAME=VALUE"),
            ("Colour=red", "no attribute Colour"),
            ("Cryptographic Algorithm=rot13", "AES"),
            ("Object Group=g", "KMIP 3.0 has no Object Group"),
        ] {
            match attribute(text, Version::V3_0, &Naming::default()) {
                Err(Failure::Usage(said)) => assert!(said.contains(why), "{said}"),
                _ => panic!("{text}"),
            }
        }
    }

    #[test]
    fn a_date_is_a_day_or_a_moment() {
        assert_eq!(date("--since", "1970-01-02").ok(), Some(86_400));
        assert_eq!(date("--since", "1970-01-01T00:01:00Z").ok(), Some(60));
        assert!(date("--since", "yesterday").is_err());
    }
}
