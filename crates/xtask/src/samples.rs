//! A value of every structure of KMIP the C ABI has as a type (`TYPES` of
//! `ffi.rs`), for the tests of every language: one with every field and one
//! with the required ones alone. Written as Rust, which builds each as a
//! program does and says the bytes of its item, in `src/samples.rs` of
//! `kmipkit-ffi`; its test keeps `tests/types.txt`, the list the tests of the
//! bindings read: the fields of each, one to a line, and those bytes.

use std::fmt::Write as _;

use crate::attributes::{Attribute, Kind};
use crate::codegen::Spec;
use crate::ffi::{self, Field, Type};
use crate::ident;

/// A field with a value: as the list says it, and as Rust does.
struct Value {
    kind: &'static str,
    text: String,
    rust: String,
}

/// What no table says of a field: a value that the type of the field alone
/// would get wrong. The type, the field, the kind, the value and its Rust.
const CHOSEN: [(&str, &str, &str, &str, &str); 9] = [
    // Any text is not one: letters, digits, underscores and periods.
    (
        "",
        "vendor_identification",
        "text",
        "x.vendor_1",
        "\"x.vendor_1\".to_string()",
    ),
    // A type of TTLV, which the tables do not have as an enumeration.
    (
        "",
        "extension_type",
        "number",
        "2",
        "Some(Enumerated::from_value(2))",
    ),
    (
        "",
        "opaque_data_type",
        "number",
        "2147483649",
        "0x8000_0001",
    ),
    ("", "key_wrapping_data", "", "", "None"),
    (
        "KeyBlock",
        "key_format_type",
        "number",
        "1",
        "Enumerated::from_value(1)",
    ),
    ("KeyBlock", "key_material_structure", "", "", "None"),
    ("KeyBlock", "wrapped_key_value", "", "", "None"),
    (
        "VendorAttribute",
        "attribute_value",
        "item",
        "42000B08000000080A0B0C0D0E0F1011",
        "Some(item(\"42000B08000000080A0B0C0D0E0F1011\"))",
    ),
    (
        "RngParameters",
        "rng_algorithm",
        "number",
        "1",
        "Enumerated::from_value(1)",
    ),
];

/// An item of a vendor's tag, and an attribute (*Cryptographic Length* 256).
const VENDOR_ITEM: &str = "54000102000000040000000700000000";
const ATTRIBUTE: &str = "42002A02000000040000010000000000";

/// The samples of the key block that is not bytes in the clear: `extra`
/// lines of the list and the fields of Rust.
const KEY_BLOCKS: [(&str, &str, &str); 2] = [
    (
        "structure",
        "key_format_type number 7\n\
         key_material_structure item 42004301000000104200\
         3F08000000080102030405060708\n",
        "key_format_type: Enumerated::from_value(7), key_compression_type: None, \
         key_material: None, \
         key_material_structure: Some(item(\"420043010000001042003F08000000080102030405060708\")), \
         attributes: Vec::new(), wrapped_key_value: None, cryptographic_algorithm: None, \
         cryptographic_length: None, key_wrapping_data: None",
    ),
    (
        "wrapped",
        "key_format_type number 1\n\
         wrapped_key_value bytes 0102030405060708\n\
         cryptographic_algorithm number 3\n\
         cryptographic_length number 128\n\
         key_wrapping_data nested KeyWrappingData full\n",
        "key_format_type: Enumerated::from_value(1), key_compression_type: None, \
         key_material: None, key_material_structure: None, attributes: Vec::new(), \
         wrapped_key_value: Some(Secret::from([1u8, 2, 3, 4, 5, 6, 7, 8])), \
         cryptographic_algorithm: Some(Enumerated::from_value(3)), \
         cryptographic_length: Some(128), \
         key_wrapping_data: Some(key_wrapping_data_full())",
    ),
];

/// The first value of an enumeration that every version has, or the first.
fn enumeration(spec: &Spec, name: &str) -> Result<u32, String> {
    for (table, entries) in &spec.enumerations {
        if ident::camel("Enumeration", table)? == name {
            let everywhere = |entry: &&crate::codegen::MergedEntry| (0..3).all(|v| entry.is_in(v));
            let all = &entries.entries;
            let found = all.iter().find(|(_, entry)| everywhere(entry));
            let found = found.or_else(|| all.iter().next());
            return found
                .map(|(value, _)| *value)
                .ok_or_else(|| format!("{name} has no values"));
        }
    }
    Err(format!("spec: no enumeration `{name}`"))
}

/// The number of a tag, by its name in Rust.
fn number(spec: &Spec, name: &str) -> Result<u32, String> {
    for (value, entry) in &spec.tags.entries {
        if ident::camel("Tag", &entry.name)? == name {
            return Ok(*value);
        }
    }
    Err(format!("spec: no tag `{name}`"))
}

/// The value of a field, or none if it is left out: with `full`, every field
/// has one; without, the required ones. `at` makes the values different.
fn value(
    spec: &Spec,
    types: &[Type],
    owner: &str,
    field: &Field,
    at: usize,
    full: bool,
) -> Result<Option<Value>, String> {
    let rust_type = field.rust_type.as_str();
    let optional = rust_type.starts_with("Option<");
    let given = match optional {
        true => ffi::element(rust_type),
        false => rust_type,
    };
    let many = given.starts_with("Vec<") && given != "Vec<u8>";
    // One of two fields is required, which their types do not say.
    let needed = owner == "CredentialPassword" && field.name == "password";
    if !full && optional && !needed {
        return Ok(None);
    }
    for (of, name, kind, text, rust) in CHOSEN {
        if (of.is_empty() || of == owner) && name == field.name {
            // The wrapping of a key is of the wrapped one.
            return Ok((!kind.is_empty()).then(|| Value {
                kind,
                text: text.to_string(),
                rust: rust.to_string(),
            }));
        }
    }
    let one = |inner: &str, at: usize| -> Result<Value, String> {
        let bytes: Vec<u8> = (0..8).map(|n| (at * 16 + n + 1) as u8 & 0x7f).collect();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
        let text = format!("{} \u{e9} {at}", field.name);
        let made = |kind, text: String, rust: String| Ok(Value { kind, text, rust });
        match inner {
            "String" => made("text", text.clone(), format!("{text:?}.to_string()")),
            "Secret<String>" => made("text", text.clone(), format!("Secret::from({text:?})")),
            "Vec<u8>" => made("bytes", hex, format!("vec!{bytes:?}")),
            "Secret<Vec<u8>>" => made("bytes", hex, format!("Secret::from(vec!{bytes:?})")),
            "bool" => made("boolean", "true".into(), "true".into()),
            "i32" | "i64" | "u32" => made("number", at.to_string(), at.to_string()),
            "Identifier" => made(
                "id",
                format!("id-{at}"),
                format!("Identifier::from(\"id-{at}\")"),
            ),
            "Ttlv" => made("item", VENDOR_ITEM.into(), format!("item({VENDOR_ITEM:?})")),
            "Attribute" => made(
                "item",
                ATTRIBUTE.into(),
                format!("attribute({ATTRIBUTE:?})"),
            ),
            _ => {
                if let Some(name) = inner.strip_prefix("Enumerated<") {
                    let number = enumeration(spec, name.trim_end_matches('>'))?;
                    let rust = format!("Enumerated::from_value({number})");
                    return made("number", number.to_string(), rust);
                }
                if !types.iter().any(|each| each.payload.name == inner) {
                    return Err(format!("no sample of a `{inner}`"));
                }
                let variant = if full { "full" } else { "minimal" };
                // One that says its tag, which is not the first of its type's.
                if let Some(tag) = ffi::other_tag(field) {
                    let rust = format!("{}_minimal()", ffi::snake(inner));
                    return made("nested", format!("{inner} {tag}"), rust);
                }
                made(
                    "nested",
                    format!("{inner} {variant}"),
                    format!("{}_{variant}().try_into().unwrap()", ffi::snake(inner)),
                )
            }
        }
    };
    if !many {
        let mut value = one(given, at)?;
        if optional {
            value.rust = format!("Some({})", value.rust);
        }
        return Ok(Some(value));
    }
    if !full {
        return Ok(None);
    }
    let inner = ffi::element(given);
    let values = [one(inner, at)?, one(inner, at + 1)?];
    // One attribute twice is not a list of attributes.
    let count = if inner == "Attribute" { 1 } else { 2 };
    let values = &values[..count];
    let kind = match values[0].kind {
        "text" => "texts",
        "bytes" => "bytes_list",
        "number" => "numbers",
        "id" => "ids",
        "nested" => "nested_list",
        _ if inner == "Attribute" => "attributes",
        _ => "items",
    };
    let texts: Vec<&str> = values.iter().map(|value| value.text.as_str()).collect();
    let rusts: Vec<&str> = values.iter().map(|value| value.rust.as_str()).collect();
    let rust = format!("vec![{}]", rusts.join(", "));
    Ok(Some(Value {
        kind,
        text: texts.join("|"),
        rust: match optional {
            true => format!("Some({rust})"),
            false => rust,
        },
    }))
}

/// A line of `attributes()` for each attribute.
fn attribute_samples(attributes: &[Attribute], spec: &Spec) -> Result<String, String> {
    let mut out = String::new();
    for (index, each) in attributes.iter().enumerate() {
        let number = (index + 1).to_string();
        let plain = |kind: &'static str| (kind, number.clone(), number.clone());
        let text = format!("{} \u{e9}", each.snake);
        let id = format!("id-{number}");
        let (kind, value, rust) = match &each.kind {
            Kind::Text => ("text", text.clone(), format!("{text:?}.into()")),
            Kind::Identifier => ("text", id.clone(), format!("Identifier::Id({id:?}.into())")),
            Kind::Reference => (
                "text",
                id.clone(),
                format!("Identifier::Reference({id:?}.into())"),
            ),
            Kind::DateTime => plain("date"),
            Kind::Integer => plain("integer"),
            Kind::LongInteger => plain("long"),
            Kind::Interval => plain("interval"),
            Kind::Number => plain("number"),
            Kind::Boolean => ("boolean", "true".into(), "true".into()),
            Kind::Bytes => ("bytes", "0102FF".into(), "vec![1, 2, 255]".into()),
            // Two bits.
            Kind::Mask(name) => (
                "mask",
                "3".into(),
                format!("<kmipkit::spec::{name} as kmipkit::spec::Mask>::from_bits(3)"),
            ),
            Kind::Enumeration(name) => {
                let value = enumeration(spec, name)?.to_string();
                let rust = format!("Enumerated::from_value({value})");
                ("number", value, rust)
            }
            Kind::Structure(name) => (
                "structure",
                format!("{name} full"),
                format!("{}_full().try_into().unwrap()", ffi::snake(name)),
            ),
        };
        let name = &each.name;
        let line = format!("{name}\t{}\t{kind}\t{value}", each.snake);
        let _ = writeln!(out, "({line:?}, Attribute::{name}({rust})),");
    }
    Ok(out)
}

/// `src/samples.rs` of `kmipkit-ffi`.
pub fn rust(
    types: &[Type],
    attributes: &[Attribute],
    spec: &Spec,
    notice: &str,
) -> Result<String, String> {
    let mut out = format!(
        "// {notice}\n\n\
         //! A value of every structure of `types.rs`, built as a program does,\n\
         //! with its fields as `tests/types.txt` lists them.\n\n\
         #![allow(clippy::useless_conversion)]\n\n\
         use kmipkit::Secret;\n\
         use kmipkit::protocol::attributes::Attribute;\n\
         use kmipkit::protocol::{{Enumerated, Identifier}};\n\n\
         use crate::generated::types;\n\
         use crate::types::tests::{{Sample, attribute, item, sample}};\n\n"
    );
    let mut all = String::new();
    let mut line = |each: &Type, variant: &str, rust: &str, lines: &str| {
        let module = if each.payload.name == ffi::BY_HAND {
            "crate::structures"
        } else {
            "types"
        };
        let _ = writeln!(
            all,
            "sample::<{module}::kmip_{}>(\"{} {variant}\", {lines:?}, &{}_{rust}()),",
            each.snake,
            each.payload.name,
            ffi::snake(&each.payload.name)
        );
    };
    let add = |out: &mut String, each: &Type, variant: &str, fields: &str| {
        let snake = ffi::snake(&each.payload.name);
        let _ = writeln!(
            out,
            "fn {snake}_{variant}() -> {path} {{\n{path} {{ {fields} }}\n}}\n",
            path = each.path
        );
    };
    for each in types {
        for full in [true, false] {
            let (mut lines, mut fields) = (String::new(), String::new());
            let fields_of_rust = each.payload.fields.iter();
            let fields_of_rust = fields_of_rust.filter(|field| field.name != ffi::TAG_FIELD);
            for (index, field) in fields_of_rust.enumerate() {
                let value = value(spec, types, &each.payload.name, field, index + 1, full)?;
                let absent = if field.rust_type.starts_with("Vec<") {
                    "Vec::new()"
                } else {
                    "None"
                };
                let rust = value.as_ref().map_or(absent, |value| value.rust.as_str());
                let _ = write!(fields, "{}: {rust}, ", field.name);
                if let Some(value) = &value {
                    let _ = writeln!(lines, "{} {} {}", field.name, value.kind, value.text);
                }
            }
            let variant = if full { "full" } else { "minimal" };
            add(&mut out, each, variant, &fields);
            line(each, variant, variant, &lines);
            // With each of the other tags its item may have.
            for tag in each.tags.iter().skip(1).filter(|_| !full) {
                let lines = format!("{lines}{} number {}\n", ffi::TAG_FIELD, number(spec, tag)?);
                line(each, tag, variant, &lines);
            }
        }
        if each.payload.name == "KeyBlock" {
            for (variant, lines, fields) in KEY_BLOCKS {
                add(&mut out, each, variant, fields);
                line(each, variant, variant, lines);
            }
        }
    }
    let _ = writeln!(
        out,
        "/// Every sample, one a structure has inside before it.\n\
         pub(crate) fn all() -> Vec<Sample> {{\nvec![\n{all}]\n}}\n\n\
         /// A value of every attribute, and the start of its line in `tests/attributes.txt`:\n\
         /// its name, that name in small letters, the kind of its value and that value.\n\
         pub(crate) fn attributes() -> Vec<(&'static str, Attribute)> \
         {{\nvec![\n{}]\n}}",
        attribute_samples(attributes, spec)?
    );
    Ok(out)
}
