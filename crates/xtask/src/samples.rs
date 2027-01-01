//! A value of every structure of KMIP the C ABI has as a type (`TYPES` of
//! `ffi.rs`), for the tests of every language: one with every field and one
//! with the required ones alone. Written as Rust, which builds each as a
//! program does and says the bytes of its item, in `src/samples.rs` of
//! `kmipkit-ffi`; its test keeps `tests/types.txt`, the list the tests of the
//! bindings read: the fields of each, one to a line, and those bytes.

use std::fmt::Write as _;

use crate::attributes::{Attribute, Kind};
use crate::codegen::Spec;
use crate::ffi::{self, Field, Operation, Payload, Type};
use crate::ident;
use crate::starts;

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
    enumeration_at(spec, name, 0)
}

/// The value of an enumeration in the place `at` of those that every version
/// has, which starts again after the last; of all of them, if there are none.
fn enumeration_at(spec: &Spec, name: &str, at: usize) -> Result<u32, String> {
    for (table, entries) in &spec.enumerations {
        if ident::camel("Enumeration", table)? == name {
            let everywhere = |entry: &crate::codegen::MergedEntry| (0..3).all(|v| entry.is_in(v));
            let all = entries.entries.iter();
            let mut values: Vec<u32> = all
                .clone()
                .filter(|(_, entry)| everywhere(entry))
                .map(|(value, _)| *value)
                .collect();
            if values.is_empty() {
                values = all.map(|(value, _)| *value).collect();
            }
            return (values.get(at % values.len().max(1)).copied())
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
    let needed = matches!(
        (owner, field.name.as_str()),
        ("CredentialPassword", "password") | ("SeedPrivateKey", "seed")
    );
    if !full && optional && !needed {
        return Ok(None);
    }
    // One operation, also in a minimal message. Two copies of the full
    // request would repeat its Unique Batch Item ID.
    let chosen = |kind, text: String, rust: &str| {
        Ok(Some(Value {
            kind,
            text,
            rust: rust.into(),
        }))
    };
    match rust_type {
        "Version" => return chosen("number", (2 * 256 + 1).to_string(), "Version::V2_1"),
        "Vec<Credential>" if full => {
            // The credential of message_with_its_header.
            return chosen(
                "items",
                "4200230100000038420024050000000400000001000000004200250100000020\
                 4200990700000003616E6100000000004200A10700000006612D776F72640000"
                    .into(),
                "vec![kmipkit::protocol::credential::Credential::username_and_password(\
                 \"ana\", Some(Secret::from(\"a-word\")))]",
            );
        }
        "Option<EphemeralSetting>" => {
            let tag = number(spec, "Ephemeral")?;
            return chosen(
                "item",
                format!("{tag:06X}06000000080000000000000001"),
                "Some(kmipkit::protocol::message::EphemeralSetting::Flag(true))",
            );
        }
        "Option<Vec<Ttlv>>" => {
            let tag = number(spec, "ResponsePayload")?;
            return chosen(
                "item",
                format!("{tag:06X}0100000020{VENDOR_ITEM}{VENDOR_ITEM}"),
                &format!("Some(vec![item({VENDOR_ITEM:?}), item({VENDOR_ITEM:?})])"),
            );
        }
        _ => {}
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
            "Vec<u8>" => made("bytes", hex, format!("eight({})", bytes[0])),
            "Secret<Vec<u8>>" => made("bytes", hex, format!("Secret::from(eight({}))", bytes[0])),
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
    let batch = field.name == "batch_items";
    if !full && !batch {
        return Ok(None);
    }
    let inner = ffi::element(given);
    let values = [one(inner, at)?, one(inner, at + 1)?];
    // One attribute twice is not a list of attributes.
    let count = if inner == "Attribute" || batch { 1 } else { 2 };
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
    operations: &[Operation],
    types: &[Type],
    attributes: &[Attribute],
    spec: &Spec,
    notice: &str,
) -> Result<String, String> {
    let mut out = format!(
        "// {notice}\n\n\
         //! A value of every structure of `types.rs`, built as a program does,\n\
         //! with its fields as `tests/types.txt` lists them; and of every request\n\
         //! and response, as `tests/operations.txt` does.\n\n\
         #![allow(clippy::useless_conversion, clippy::unnecessary_lazy_evaluations)]\n\n\
         use kmipkit::Secret;\n\
         use kmipkit::protocol::attributes::Attribute;\n\
         use kmipkit::protocol::objects::ManagedObject;\n\
         use kmipkit::protocol::operations::{{self, AdjustmentValue, AttributeReference, Data, LeaseTime}};\n\
         use kmipkit::protocol::{{Enumerated, Identifier}};\n\
         use kmipkit::spec::{{self, Mask, Tag}};\n\
         use kmipkit::Version;\n\n\
         use crate::generated::{{self, types}};\n\
         use crate::operation_samples::{{Given, OperationSample, eight, fields_given, fitted, operation, password, vendor_field}};\n\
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
    let add = |out: &mut String, each: &Type, variant: &str, made: &str| {
        let snake = ffi::snake(&each.payload.name);
        let _ = writeln!(
            out,
            "pub(crate) fn {snake}_{variant}() -> {path} {{\n{made}\n}}\n",
            path = each.path
        );
    };
    for each in types {
        for full in [true, false] {
            let (mut lines, mut fields) = (String::new(), Vec::new());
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
                fields.push((field.name.clone(), rust.to_string()));
                if let Some(value) = &value {
                    let _ = writeln!(lines, "{} {} {}", field.name, value.kind, value.text);
                }
            }
            let variant = if full { "full" } else { "minimal" };
            add(
                &mut out,
                each,
                variant,
                &ffi::made(&each.path, &each.payload, &fields),
            );
            line(each, variant, variant, &lines);
            // With each of the other tags its item may have.
            for tag in each.tags.iter().skip(1).filter(|_| !full) {
                let lines = format!("{lines}{} number {}\n", ffi::TAG_FIELD, number(spec, tag)?);
                line(each, tag, variant, &lines);
            }
        }
        if each.payload.name == "KeyBlock" {
            for (variant, lines, fields) in KEY_BLOCKS {
                add(
                    &mut out,
                    each,
                    variant,
                    &format!("{} {{ {fields} }}", each.path),
                );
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
    out.push_str(&operation_samples(operations, types, spec)?);
    Ok(out)
}

/// What the type of a field of a payload does not say, as [`CHOSEN`].
const CHOSEN_IN_PAYLOADS: [(&str, &str, &str, &str, &str); 7] = [
    // What a shortcut fills by itself, or takes one of (`starts.rs`).
    (
        "CreateSplitKeyRequest",
        "object_type",
        "number",
        "5",
        "Enumerated::from_value(5)",
    ),
    (
        "PutRequest",
        "put_function",
        "number",
        "1",
        "Enumerated::from_value(1)",
    ),
    (
        "DeriveKeyRequest",
        "unique_identifiers",
        "ids",
        "a-key",
        "vec![Identifier::from(\"a-key\")]",
    ),
    // That of the object beside it, a Symmetric Key.
    (
        "",
        "object_type",
        "number",
        "2",
        "Enumerated::from_value(2)",
    ),
    (
        "CreateCredentialRequest",
        "credential",
        "object",
        "",
        "password()",
    ),
    // The calls of some languages take the first two on their own.
    (
        "CreateKeyPairRequest",
        "common_attributes",
        "attributes",
        "",
        "vec![Attribute::CryptographicAlgorithm(Enumerated::from_value(4)), \
         Attribute::CryptographicLength(2048), Attribute::Name(\"common\".into())]",
    ),
    // The payload of the operation polled.
    (
        "PollResponse",
        "fields",
        "items",
        "42009407000000026964000000000000",
        "vec![item(\"42009407000000026964000000000000\")]",
    ),
];

/// The structures that payloads have in every version, and that have fields of
/// a later one: `operation_samples.rs` has each without those, and not empty.
const WITHOUT_THE_NEW: [&str; 4] = [
    "CryptographicParameters",
    "DerivationParameters",
    "Rights",
    "CapabilityInformation",
];

/// The value of a field of a payload. The text is empty if it depends on the
/// version: what has the bytes of the payload finds it there, by its tag.
/// Those of one type are not the same: two that change places are seen.
fn payload_value(
    spec: &Spec,
    types: &[Type],
    owner: &str,
    field: &Field,
    at: usize,
) -> Result<Value, String> {
    let made = |kind, text: String, rust: String| Value { kind, text, rust };
    let whole = field.rust_type.as_str();
    let optional = whole.starts_with("Option<");
    for (of, name, kind, text, rust) in CHOSEN_IN_PAYLOADS {
        if (of.is_empty() || of == owner) && name == field.name && !whole.starts_with("Vec<Enum") {
            return Ok(match optional {
                true => made(kind, text.into(), format!("Some({rust})")),
                false => made(kind, text.into(), rust.into()),
            });
        }
    }
    let given = match optional {
        true => ffi::element(whole),
        false => whole,
    };
    let tag = field.tag.as_deref().unwrap_or("Attributes");
    let bytes = |at: usize| -> (String, String) {
        let bytes: Vec<u8> = (0..8).map(|n| (at * 16 + n + 1) as u8 & 0x7f).collect();
        let hex = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
        (hex, format!("eight({})", bytes[0]))
    };
    let one = |inner: &str, at: usize| -> Result<Value, String> {
        let text = format!("{} \u{e9} {at}", field.name);
        let id = format!("{}-{at}", field.name.replace('_', "-"));
        // An answer is about the object its request named, in whatever place.
        let id = match field.name.as_str() {
            "unique_identifier" => "a-key".to_string(),
            _ => id,
        };
        let (hex, vec) = bytes(at);
        // Over 32 bits, for what is read as less.
        let long = (5_000_000_000 + at as u64).to_string();
        Ok(match inner {
            "String" => made("text", text.clone(), format!("{text:?}.to_string()")),
            "Vec<u8>" => made("bytes", hex, vec),
            "Secret<Vec<u8>>" => made("bytes", hex, format!("Secret::from({vec})")),
            "bool" => made(
                "boolean",
                at.is_multiple_of(2).to_string(),
                at.is_multiple_of(2).to_string(),
            ),
            "i32" | "u32" => made("number", at.to_string(), at.to_string()),
            "i64" => made("number", long.clone(), long),
            "Identifier" => made("id", id.clone(), format!("Identifier::from({id:?})")),
            "Data" => made("data", hex, format!("Data::Bytes(Secret::from({vec}))")),
            // Wrapped if, and only if, it says how.
            "ManagedObject" if owner == "ImportRequest" => made(
                "object",
                String::new(),
                "crate::operation_samples::imported(given)".into(),
            ),
            "ManagedObject" => made(
                "object",
                String::new(),
                "ManagedObject::SymmetricKey(symmetric_key_full().key_block.try_into().unwrap())"
                    .into(),
            ),
            "Attribute" => made(
                "attribute",
                String::new(),
                format!("Attribute::CryptographicLength({at})"),
            ),
            "Vec<Attribute>" => made(
                "attributes",
                String::new(),
                format!(
                    "vec![Attribute::CryptographicLength({at}), Attribute::Name({id:?}.into())]"
                ),
            ),
            "AttributeReference" => made(
                "item",
                String::new(),
                match at % 2 {
                    0 => format!("AttributeReference::from((\"x.vendor\", {id:?}))"),
                    _ => "AttributeReference::from(Tag::CryptographicLength)".to_string(),
                },
            ),
            "AdjustmentValue" => made(
                "item",
                String::new(),
                format!("AdjustmentValue::Integer({at})"),
            ),
            "LeaseTime" => made("item", String::new(), format!("LeaseTime::Interval({at})")),
            _ if inner.starts_with("Enumerated<") => {
                let number = enumeration_at(spec, ffi::element_of("Enumerated", inner), at)?;
                made(
                    "number",
                    number.to_string(),
                    format!("Enumerated::from_value({number})"),
                )
            }
            _ if inner.ends_with("Mask") => made(
                "number",
                at.to_string(),
                format!("spec::{inner}::from_bits({at})"),
            ),
            _ if types.iter().any(|each| each.payload.name == inner) => {
                let name = ffi::snake(inner);
                made(
                    "item",
                    String::new(),
                    format!(
                        "fitted!(version, {tag}, {name}_full, {})",
                        match WITHOUT_THE_NEW.contains(&inner) {
                            true => format!("crate::operation_samples::{name}_of_2"),
                            false => format!("{name}_minimal"),
                        }
                    ),
                )
            }
            _ => return Err(format!("no sample of a `{inner}` ({owner}.{})", field.name)),
        })
    };
    let many = given.starts_with("Vec<") && !matches!(given, "Vec<u8>" | "Vec<Attribute>");
    let mut value = if many {
        let inner = ffi::element(given);
        let values = [one(inner, at)?, one(inner, at + 1)?];
        let kind = match values[0].kind {
            "text" => "texts",
            "bytes" => "bytes_list",
            "number" => "numbers",
            "id" => "ids",
            _ => "items",
        };
        let text = match values[0].text.as_str() {
            "" => String::new(),
            first => format!("{first}|{}", values[1].text),
        };
        made(
            kind,
            text,
            format!("vec![{}, {}]", values[0].rust, values[1].rust),
        )
    } else {
        one(given, at)?
    };
    if optional {
        value.rust = format!("Some({})", value.rust);
    }
    Ok(value)
}

/// The function that makes a request or a response with the fields it is
/// told, and the list of them.
fn payload_sample(
    out: &mut String,
    spec: &Spec,
    types: &[Type],
    payload: &Payload,
) -> Result<String, String> {
    let name = &payload.name;
    let (mut needed, mut rest, mut list) = (Vec::new(), String::new(), String::new());
    for (index, field) in payload.fields.iter().enumerate() {
        let value = payload_value(spec, types, name, field, index + 1)?;
        let optional = field.rust_type.starts_with("Option<")
            || field.rust_type.starts_with("Vec<") && field.rust_type != "Vec<u8>";
        let some = value.rust.strip_prefix("Some(");
        let line = match some.and_then(|rust| rust.strip_suffix(')')) {
            Some(rust) => format!("        {}? {rust},\n", field.name),
            None if optional => format!("        {}* {},\n", field.name, value.rust),
            None => {
                needed.push((field.name.clone(), value.rust.clone()));
                String::new()
            }
        };
        rest.push_str(&line);
        let tag = match (&field.tag, value.kind) {
            (Some(tag), _) => format!("Some(Tag::{tag})"),
            (None, "attributes") => "Some(Tag::Attributes)".to_string(),
            (None, _) => "None".to_string(),
        };
        let _ = writeln!(
            list,
            "({:?}, {:?}, {:?}, {tag}, {optional}),",
            field.name, value.kind, value.text
        );
    }
    let extensions = match name.ends_with("Response") {
        true => "made.extensions = vec![vendor_field()];\n",
        false => "",
    };
    let _ = writeln!(
        out,
        "#[allow(unused_variables, unused_mut)]\n\
         fn {}(version: Version, given: Given<'_>) -> operations::{name} {{\n\
         let mut made = {};\n\
         fields_given! {{\n        made given\n{rest}    }}\n{extensions}made\n}}\n",
        ffi::snake(name),
        ffi::made(
            &format!("kmipkit::protocol::operations::{name}"),
            payload,
            &needed
        )
    );
    Ok(list)
}

/// `operations()`: a request and a response of every operation.
fn operation_samples(
    operations: &[Operation],
    types: &[Type],
    spec: &Spec,
) -> Result<String, String> {
    let (mut out, mut all) = (String::from("\n"), String::new());
    for each in operations {
        let request = payload_sample(&mut out, spec, types, &each.request)?;
        let response = payload_sample(&mut out, spec, types, &each.response)?;
        let snake = &each.snake;
        let _ = writeln!(
            all,
            "operation::<generated::{snake}::kmip_{snake}_request, \
             generated::{snake}::kmip_{snake}_response>({:?}, \
             ({}, &[{request}]), ({}, &[{response}])),",
            each.variant,
            ffi::snake(&each.request.name),
            ffi::snake(&each.response.name),
        );
    }
    let _ = writeln!(
        out,
        "/// A request and a response of every operation, with every field that each version has.\n\
         pub(crate) fn operations() -> Vec<OperationSample> {{\nvec![\n{all}]\n}}"
    );
    Ok(out)
}

/// What the test of C needs to go over the operations: the fields of each
/// structure, with their types and places, and its functions.
pub fn c(operations: &[Operation], spec: &Spec) -> Result<String, String> {
    let (mut out, mut all) = (String::new(), String::new());
    for each in operations {
        let snake = &each.snake;
        for (what, payload) in [("request", &each.request), ("response", &each.response)] {
            let structure = format!("kmip_{snake}_{what}");
            let _ = writeln!(out, "static const struct field {snake}_{what}[] = {{");
            for field in &payload.fields {
                let c = ffi::crossing(&field.rust_type).c;
                let (name, member) = (&field.name, field.c_name());
                let _ = writeln!(
                    out,
                    "    {{\"{name}\", \"{c}\", offsetof({structure}, {member})}},"
                );
            }
            out.push_str("    {NULL, NULL, 0},\n};\n");
        }
        let _ = writeln!(
            all,
            "    OPERATION({}, {snake}, {}),",
            each.variant,
            ffi::operation_constant(spec, each)?
        );
        let _ = writeln!(out, "FUNCTIONS({snake})\n");
    }
    let _ = write!(
        out,
        "static const struct operation operations[] = {{\n{all}}};\n"
    );
    Ok(out)
}

/// What the test of C needs to go over the structures: the fields of each,
/// with their types and places, and its functions.
pub fn types_of_c(types: &[Type]) -> String {
    let (mut out, mut all) = (String::new(), String::new());
    for each in types {
        let snake = &each.snake;
        let _ = writeln!(out, "static const struct field {snake}_fields[] = {{");
        for field in &each.payload.fields {
            let c = ffi::type_crossing(&field.rust_type).c;
            let (name, member) = (&field.name, field.c_name());
            let _ = writeln!(out, "    FIELD({name:?}, kmip_{snake}, {member}, {c}),");
        }
        let screaming = ffi::screaming(snake);
        let _ = writeln!(
            out,
            "    {{NULL, NULL, 0}},\n}};\nFUNCTIONS({snake}, {screaming})\n"
        );
        let name = &each.payload.name;
        let _ = writeln!(all, "    TYPE({name}, {snake}),");
    }
    let _ = write!(out, "static const struct type types[] = {{\n{all}}};\n");
    out
}

/// Each shortcut of Rust that `starts.rs` has, called with the values of a
/// request that has every field, for `crates/kmipkit/tests/operations.rs`.
pub fn starts_of_rust(operations: &[Operation], notice: &str) -> Result<String, String> {
    let (mut impls, mut all) = (String::new(), String::new());
    for each in operations {
        let Some(start) = starts::of(&each.snake)? else {
            continue;
        };
        let mut given = Vec::new();
        for name in start.takes {
            let field = each.request.fields.iter().find(|field| field.name == *name);
            let field = field.ok_or_else(|| format!("{}: no field {name}", each.snake))?;
            let value = format!("self.{name}.clone()");
            let whole = field.rust_type.as_str();
            given.push(if (each.snake.as_str(), *name) == starts::ONE {
                format!("self.{name}[0].clone()")
            } else if whole.starts_with("Vec<Enumerated<") {
                format!("self.{name}.iter().map(|each| each.known().unwrap())")
            } else if whole.starts_with("Enumerated<") {
                format!("self.{name}.known().unwrap()")
            } else if whole.starts_with("Option<") && !OPTIONS_TAKEN.contains(name) {
                format!("{value}.unwrap()")
            } else if matches!(whole, "i32" | "i64" | "u32") {
                format!("self.{name}")
            } else {
                value
            });
        }
        let (name, snake) = (&each.request.name, &each.snake);
        let fields = start.takes.len() + usize::from(start.fills.is_some());
        let _ = writeln!(
            impls,
            "impl Started for operations::{name} {{\n\
             const FIELDS: usize = {fields};\n\
             fn started(&self, client: &mut Client) -> Self {{\n\
             client.{snake}({}).into_request()\n}}\n}}\n",
            given.join(", ")
        );
        let _ = writeln!(all, "each.start::<operations::{name}>();");
    }
    Ok(format!(
        "// {notice}\n\n\
         //! The shortcuts of the operations, called with the values of a request.\n\n\
         use kmipkit::Client;\n\
         use kmipkit::protocol::operations::{{self, Operation}};\n\n\
         /// A request that a shortcut makes from the values of this one.\n\
         pub trait Started: Operation {{\n\
         /// How many fields it has at least.\n\
         const FIELDS: usize;\n\
         fn started(&self, client: &mut Client) -> Self;\n}}\n\n\
         /// What is done with each of them.\n\
         pub trait Each {{\nfn start<O: Started>(&mut self);\n}}\n\n\
         {impls}\n\
         pub fn all(each: &mut impl Each) {{\n{all}}}\n"
    ))
}

/// The fields that the calls of Rust take as they are, with none to clear them.
const OPTIONS_TAKEN: [&str; 2] = ["defaults_information", "constraints"];
