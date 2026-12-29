//! What says how a `vendor.yaml` is written, all of it from the one table of its
//! keys (`KEYS` in `crates/kmipkit/src/vendors/format.rs`), by `cargo xtask
//! codegen`:
//!
//! - `docs/schemas/kmip-vendor.schema.json`, for editors, with the names of the
//!   enumerations and masks KMIP leaves room in, and the free bits of each;
//! - `vendors/example.yaml`, from [`EXAMPLE`], with what the table says of each
//!   key above the first line that has it;
//! - the tables of `vendors/README.md` and those of `docs/vendors.md`, with the
//!   products of `vendors/`.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::codegen::Spec;
use crate::operation_pages::replaced;
use crate::profiles::json;
use crate::vendors::format::{self, Form, KEYS, Key, Place, Room, Standard, key};

pub const SCHEMA: &str = "docs/schemas/kmip-vendor.schema.json";
pub const EXAMPLE_FILE: &str = "vendors/example.yaml";
const README: &str = "vendors/README.md";
const PAGE: &str = "docs/vendors.md";

/// All a vendor needs for one tag.
pub const MINIMAL: &str = "\
format: 1
product: Acme KMS
tags:
  rows:
    - { value: \"54A001\", name: Rack Position, type: Integer }
";

/// The example to fill in: every block, every type and every key. `#> key` is
/// where what the table says of that key goes, for the mapping it is in.
const EXAMPLE: &str = include_str!("vendor-example.yaml");

/// The files to write: path and text.
pub fn generate(root: &Path, spec: &Spec) -> Result<Vec<(String, String)>, String> {
    let read = |file: &str| fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"));
    let minimal = format!("```yaml\n{MINIMAL}```");
    let mut readme = read(README)?;
    for (name, part) in [
        ("minimal", minimal.clone()),
        ("keys of the file", table(&[Place::File])),
        (
            "keys of a table",
            table(&[
                Place::Tags,
                Place::Enumeration,
                Place::Mask,
                Place::Attributes,
            ]),
        ),
        (
            "keys of a row",
            table(&[Place::Tag, Place::Value, Place::Bit, Place::Attribute]),
        ),
        ("forms", forms()),
    ] {
        readme = replaced(&readme, name, &part).map_err(|e| format!("{README}: {e}"))?;
    }
    let mut page = read(PAGE)?;
    for (name, part) in [
        ("minimal", minimal),
        ("names", names()?),
        ("included", crate::vendors::included(root, spec)?),
    ] {
        page = replaced(&page, name, &part).map_err(|e| format!("{PAGE}: {e}"))?;
    }
    Ok(vec![
        (SCHEMA.into(), schema(spec)),
        (EXAMPLE_FILE.into(), example()?),
        (README.into(), readme),
        (PAGE.into(), page),
    ])
}

// ---------------------------------------------------------------------------
// The example
// ---------------------------------------------------------------------------

/// `text` in lines of at most 88 columns that begin with `first`, and with
/// `rest` after the first.
fn wrapped(text: &str, first: &str, rest: &str) -> String {
    let mut out = String::new();
    let mut line = first.to_string();
    for word in text.split(' ') {
        if line.len() + 1 + word.len() > 88 {
            out.push_str(&line);
            out.push('\n');
            line = rest.to_string();
        }
        line.push(' ');
        line.push_str(word);
    }
    out + &line + "\n"
}

/// [`EXAMPLE`] with the comments of each key.
pub fn example() -> Result<String, String> {
    let mut out = String::new();
    let mut place = Place::File;
    for line in EXAMPLE.lines() {
        // Which mapping the lines that follow are of.
        match line {
            "tags:" => place = Place::Tags,
            "enumerations:" => place = Place::Enumeration,
            "masks:" => place = Place::Mask,
            "attributes:" => place = Place::Attributes,
            _ if line.trim_start().starts_with("rows:") => {
                place = match place {
                    Place::Tags => Place::Tag,
                    Place::Enumeration => Place::Value,
                    Place::Mask => Place::Bit,
                    Place::Attributes => Place::Attribute,
                    other => other,
                }
            }
            _ => {}
        }
        let Some((indent, name)) = line.split_once("#> ") else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        // The keys of the file come before its tables, which are keys of it.
        let known = key(place, name).or_else(|| key(Place::File, name));
        let one = known.ok_or_else(|| format!("the example has {name:?}, which is no key"))?;
        let mut say =
            |text: &str| out.push_str(&wrapped(text, &format!("{indent}#"), &format!("{indent}#")));
        say(one.what);
        match one.required {
            true => say("Required."),
            false => say(&format!("If left out: {}", lower(one.left_out))),
        }
        say(&format!("Common mistake: {}", lower(one.mistake)));
    }
    Ok(out)
}

/// The text with its first letter as in the middle of a sentence.
fn lower(text: &str) -> String {
    let mut chars = text.chars();
    let first = chars.next().map(|c| c.to_ascii_lowercase());
    first.into_iter().chain(chars).collect()
}

// ---------------------------------------------------------------------------
// The tables of the pages
// ---------------------------------------------------------------------------

/// The keys of these mappings.
fn table(places: &[Place]) -> String {
    let mut out = String::from(match places {
        [_] => "| Key | What it is | If it is left out | Example |\n|---|---|---|---|\n",
        _ => "| Key | Where | What it is | If it is left out | Example |\n|---|---|---|---|---|\n",
    });
    for key in KEYS {
        let here: Vec<&Place> = places.iter().filter(|p| key.places.contains(p)).collect();
        if here.is_empty() {
            continue;
        }
        let place = match places.len() {
            1 => String::new(),
            all if here.len() == all => " Any |".into(),
            _ => {
                let here: Vec<&str> = here.iter().map(|place| place.text()).collect();
                let mut text = here.join(", ");
                text[..1].make_ascii_uppercase();
                format!(" {text} |")
            }
        };
        let left_out = match key.required {
            true => "**Required**",
            false => key.left_out,
        };
        let _ = writeln!(
            out,
            "| `{}` |{place} {} | {left_out} | `{}` |",
            key.name, key.what, key.example
        );
    }
    out
}

/// What the value of each key may be.
fn forms() -> String {
    let mut out = String::from("| Key | Its value |\n|---|---|\n");
    let mut said: Vec<Form> = Vec::new();
    for key in KEYS {
        if said.contains(&key.form) || matches!(key.form, Form::Rows | Form::Block | Form::Tables) {
            continue;
        }
        said.push(key.form);
        let mut names: Vec<String> = Vec::new();
        for same in KEYS.iter().filter(|other| other.form == key.form) {
            let mut name = format!("`{}`", same.name);
            // `value` is of three forms.
            if same.name == "value" {
                let _ = write!(name, " of {}", same.places[0].text());
            }
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let mut text = key.form.expected().replace('|', "\\|");
        text[..1].make_ascii_uppercase();
        let _ = writeln!(out, "| {} | {text} |", names.join(", "));
    }
    out
}

/// What each block becomes in each language, with the names of the example.
fn names() -> Result<String, String> {
    let rows: [(&str, &str, &str); 6] = [
        ("`tags`", "Tag", "Rack Position"),
        ("`enumerations`, of KMIP", "Object Type", "Token Vault"),
        ("`enumerations`, an operation", "Operation", "Tokenize"),
        ("`enumerations`, of your own", "Rack Color", "Dark Red"),
        ("`masks`", "Cryptographic Usage Mask", "Tokenize"),
        ("`attributes`", "Attribute", "Rack Room"),
    ];
    let mut out = String::from(
        "| Block | Rust and C++ | C | C# | Java, Python and Node.js | Go |\n|---|---|---|---|---|---|\n",
    );
    for (block, table, name) in rows {
        let (camel, pascal) = (format::camel(name), format::pascal(name));
        // C++ writes the acronyms as they are: none of these has one.
        if camel != pascal || format::camel(table) != format::pascal(table) {
            return Err(format!("{name}: a name that C++ and Rust write the same"));
        }
        let (class, screaming) = (format::camel(table), format::screaming(name));
        let _ = writeln!(
            out,
            "| {block} | `acme::{class}::{camel}` | `KMIP_ACME_{}_{screaming}` | `Acme.{class}.{camel}` | \
             `Acme.{class}.{screaming}` | `acme.{class}{pascal}` |",
            format::screaming(table)
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The schema
// ---------------------------------------------------------------------------

/// The JSON Schema of the format, for editors. The reader is stricter than any
/// schema: it sees two rows with one name, a name of KMIP, a field that is no tag.
fn schema(spec: &Spec) -> String {
    let (mut enumerations, mut masks) = (Vec::new(), Vec::new());
    for table in spec.tables() {
        match spec.room(table) {
            Some(Room::Bits(free)) => masks.push(of_bits(table, free)),
            _ => enumerations.push(format!(
                "{}: {{ \"$ref\": \"#/$defs/enumeration\" }}",
                json(table)
            )),
        }
    }
    let special = |name: &str| match name {
        "enumerations" => Some(format!(
            "\"type\": \"object\", \"minProperties\": 1, \"properties\": {{ {} }}, \"additionalProperties\": {{ \"$ref\": \"#/$defs/enumeration\" }}",
            enumerations.join(", ")
        )),
        "masks" => Some(format!(
            "\"type\": \"object\", \"minProperties\": 1, \"properties\": {{ {} }}, \"additionalProperties\": false",
            masks.join(", ")
        )),
        _ => None,
    };
    format!(
        r#"{{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$comment": "@generated by `cargo xtask codegen` from crates/kmipkit/src/vendors/format.rs. Do not edit. The format is vendors/README.md; the library's reader is what decides (kmipkit vendor check).",
  "$id": "https://garaguv.github.io/KMIPKit/docs/schemas/kmip-vendor.schema.json",
  "title": "KMIPKit vendor file, format {format}",
  "description": "What a vendor's product adds to KMIP: vendors/README.md.",
{file},
  "$defs": {{
    "tags": {{
{tags}
    }},
    "enumeration": {{
{enumeration}
    }},
    "mask": {{
{mask}
    }},
    "attributes": {{
{attributes}
    }},
    "tag": {{
{tag}
    }},
    "value": {{
{value}
    }},
    "bit": {{
{bit}
    }},
    "attribute": {{
{attribute}
    }}
  }}
}}
"#,
        format = format::FORMAT,
        file = object(Place::File, "  ", &special),
        tags = object(Place::Tags, "      ", &special),
        enumeration = object(Place::Enumeration, "      ", &special),
        mask = object(Place::Mask, "      ", &special),
        attributes = object(Place::Attributes, "      ", &special),
        tag = object(Place::Tag, "      ", &special),
        value = object(Place::Value, "      ", &special),
        bit = object(Place::Bit, "      ", &special),
        attribute = object(Place::Attribute, "      ", &special),
    )
}

/// The table of a mask, whose rows have one of its free bits.
fn of_bits(table: &str, free: u32) -> String {
    let bits = (0..32).map(|place| 1_u32 << place);
    let bits: Vec<String> = bits
        .filter(|bit| bit & free != 0)
        .map(|bit| format!("\"{bit:08X}\""))
        .collect();
    format!(
        "{}: {{ \"$ref\": \"#/$defs/mask\", \"properties\": {{ \"rows\": {{ \"items\": {{ \"properties\": {{ \"value\": {{ \"enum\": [{}] }} }} }} }} }} }}",
        json(table),
        bits.join(", ")
    )
}

/// The keywords of the mapping `place`.
fn object(place: Place, indent: &str, special: &dyn Fn(&str) -> Option<String>) -> String {
    let keys: Vec<&Key> = (KEYS.iter())
        .filter(|key| key.places.contains(&place))
        .collect();
    let required: Vec<String> = (keys.iter())
        .filter(|key| key.required)
        .map(|key| json(key.name))
        .collect();
    let properties: Vec<String> = (keys.iter())
        .map(|key| {
            let form = special(key.name).unwrap_or_else(|| keywords(key, place));
            let left_out = match key.required {
                true => "Required.".to_string(),
                false => format!("If left out: {}", lower(key.left_out)),
            };
            let description = format!("{} {left_out} Example: {}", key.what, key.example);
            format!(
                "{indent}  {}: {{ \"description\": {}, {form} }}",
                json(key.name),
                json(&description)
            )
        })
        .collect();
    format!(
        "{indent}\"type\": \"object\",\n{indent}\"additionalProperties\": false,\n\
         {indent}\"required\": [{}],\n{indent}\"properties\": {{\n{}\n{indent}}}",
        required.join(", "),
        properties.join(",\n")
    )
}

/// What JSON Schema says of the value of a key.
fn keywords(key: &Key, place: Place) -> String {
    let row = match place {
        Place::Tags => "tag",
        Place::Enumeration => "value",
        Place::Mask => "bit",
        _ => "attribute",
    };
    match key.form {
        // YAML reads an unquoted 1 as a number; the reader takes every value as a text.
        Form::Format => format!("\"enum\": [{0}, \"{0}\"]", format::FORMAT),
        Form::Block => format!("\"$ref\": \"#/$defs/{}\"", key.name),
        Form::Rows => format!(
            "\"type\": \"array\", \"maxItems\": {}, \"items\": {{ \"$ref\": \"#/$defs/{row}\" }}",
            crate::profiles::format::MAX_ROWS
        ),
        Form::Fields => {
            "\"type\": \"array\", \"uniqueItems\": true, \"items\": { \"type\": \"string\", \"minLength\": 1 }"
                .into()
        }
        form if !form.choices().is_empty() => {
            let choices: Vec<String> = form.choices().iter().map(|choice| json(choice)).collect();
            format!("\"enum\": [{}]", choices.join(", "))
        }
        form => format!("\"type\": \"string\", \"pattern\": {}", json(form.pattern())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The example has every block, every type of value and every key, each
    /// explained, and the reader takes it; and so the least there can be.
    #[test]
    fn the_example_has_all_there_is() {
        let spec = Spec::load(&root().join("spec")).unwrap();
        for text in [&example().unwrap(), MINIMAL] {
            let checked = format::check(text, &spec, &[]);
            assert!(checked.is_ok(), "{:?}", checked.unwrap_err());
        }
        let file = format::check(&example().unwrap(), &spec, &[]).unwrap();
        for one in KEYS {
            let mark = format!("#> {}", one.name);
            assert!(EXAMPLE.contains(&mark), "{} is not explained", one.name);
        }
        // Each `value` is explained: that of a tag, of a value and of a bit.
        // By lines: a checkout on Windows ends them with a carriage return too.
        let values = EXAMPLE.lines().filter(|line| line.ends_with("#> value"));
        assert_eq!(values.count(), 3);
        for name in format::ITEM_TYPES {
            assert!(file.tags.iter().any(|tag| tag.item_type == *name), "{name}");
        }
        assert!(file.tags.iter().any(|tag| !tag.fields.is_empty()));
        assert!(file.attributes.iter().any(|one| one.client_sets));
        assert!(file.attributes.iter().any(|one| !one.client_sets));
        assert_eq!(MINIMAL.lines().count(), 5);
    }

    /// The right value that the format gives for each key is right, and what the
    /// schema and the reader say of a text is the same.
    #[test]
    fn the_schema_and_the_reader_take_the_same_texts() {
        let forms = |form: Form| regex::Regex::new(form.pattern()).unwrap();
        let mut texts: Vec<String> = [
            "",
            "a",
            "A",
            "1",
            "acme",
            "acme_kms",
            "acme__kms",
            "acme_",
            "Acme KMS",
            "3D KMS",
            "a b",
            "a-b",
            "a.b",
            "a\"b",
            "a'b",
            "a\\b",
            "a<b",
            "a>b",
            "a[b",
            "a]b",
            "a{b",
            "a}b",
            "a*b",
            "a&b",
            "a@b",
            "a`b",
            "a|b",
            "a/b",
            "a#b",
            "a(b)",
            "a+b",
            "a^b",
            "a,b:c",
            "a;b",
            "a%b",
            "a$b",
            "a!b",
            "a?b",
            "a=b",
            "a~b",
            "a\u{e9}",
            "a\nb",
            "2.1.0",
            "2.1",
            "v2.1.0",
            "1.2.3.4",
            "54A001",
            "54a001",
            "540000",
            "53FFFF",
            "0x54A001",
            "54A00",
            "8000A001",
            "8FFFFFFF",
            "90000000",
            "01000000",
            "0100000",
            "https://example.com/a?b=c&d#e",
            "http://a",
            "https://",
            "ftp://a",
            "https://a b",
            "https://a<b>",
        ]
        .map(String::from)
        .to_vec();
        for one in KEYS {
            let value = one.example.split_once(": ").map(|(_, value)| value);
            if let Some(value) = value.filter(|value| !value.starts_with('[')) {
                let value = value.trim_matches('"').to_string();
                assert!(one.form.accepts(&value), "{}: {value}", one.name);
                texts.push(value);
            }
        }
        for one in KEYS.iter().filter(|one| !one.form.pattern().is_empty()) {
            let pattern = forms(one.form);
            for text in &texts {
                let (reader, schema) = (one.form.accepts(text), pattern.is_match(text));
                assert_eq!(reader, schema, "{}: {text:?}", one.name);
            }
        }
        // What only the reader sees.
        for (form, text) in [
            (Form::ShortName, "class"),
            (Form::ShortName, "acme_test"),
            (Form::Name, "Self"),
            (Form::WireName, "TTLV"),
            (Form::WireName, "x540001"),
            (Form::Version, "70000.1.0"),
        ] {
            assert!(forms(form).is_match(text) && !form.accepts(text), "{text}");
        }
    }

    /// The names of the page are those of the code: Rust's module and the header
    /// of C are made from the same functions, and this is what they write.
    #[test]
    fn the_names_of_the_page_are_those_of_the_example() {
        let names = names().unwrap();
        for name in [
            "`acme::Tag::RackPosition`",
            "`KMIP_ACME_OPERATION_TOKENIZE`",
            "`Acme.RackColor.DarkRed`",
            "`Acme.CryptographicUsageMask.TOKENIZE`",
            "`acme.AttributeRackRoom`",
        ] {
            assert!(names.contains(name), "{name}");
        }
    }
}
