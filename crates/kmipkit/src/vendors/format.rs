//! The format of `vendor.yaml`: what a vendor's product adds to KMIP, as
//! `vendors/README.md` specifies it.
//!
//! This module reads and checks a file, and nothing else. What the
//! specification has is asked of a [`Standard`], so that `cargo xtask
//! codegen` uses the same module (by `#[path]`) for the vendors built into the
//! library, and a file loaded at run time and a built-in one are checked by
//! the same code. The YAML is read with the reader of the server profiles
//! (`profiles/format.rs`), as strictly.
//!
//! Every row has the version of the product it exists since, its own or the
//! one said once for its table or for the file. A row may leave `wire_name`
//! out: the item is then always written in hexadecimal (for a name that KMIP
//! gives to something else). A file is refused, instead of guessing, on a key
//! the format does not have, a row without that version, a number outside
//! what KMIP leaves to vendors, a name the specification already uses, or two
//! rows that would collide.
#![allow(dead_code)] // the library and the generator use different parts

use std::collections::BTreeMap;

use crate::profiles::format::{self, Fields, Need, Node, Position, Problem, problem};

/// The file of a vendor, in its directory of `vendors/`.
pub const FILE_NAME: &str = "vendor.yaml";

/// The deepest nesting: the document, its enumerations, one of them, its
/// rows, a row.
const MAX_DEPTH: usize = 5;

/// The enumeration values for extensions (every *Enumeration* table of the
/// specification ends with the row `Extensions 8XXXXXXX`).
const EXTENSION_VALUES: std::ops::RangeInclusive<u32> = 0x8000_0000..=0x8FFF_FFFF;

/// The item types a tag or a vendor attribute can have, as the *Item Type*
/// table names them.
const ITEM_TYPES: [&str; 11] = [
    "Structure",
    "Integer",
    "Long Integer",
    "Big Integer",
    "Enumeration",
    "Boolean",
    "Text String",
    "Byte String",
    "Date Time",
    "Interval",
    "Date Time Extended",
];

/// What the specification has, for the checks.
pub trait Standard {
    /// Whether KMIP leaves the tag to vendors.
    fn is_extension_tag(&self, tag: u32) -> bool;
    /// Whether a reader of JSON or XML takes `wire_name` for a tag of KMIP.
    fn has_tag_named(&self, wire_name: &str) -> bool;
    /// What KMIP leaves to vendors of the enumeration or the mask `table`;
    /// `None` if it has no such table.
    fn room(&self, table: &str) -> Option<Room>;
    /// Whether a reader of JSON or XML takes `wire_name` for a value of
    /// `table`.
    fn has_value_named(&self, table: &str, wire_name: &str) -> bool;
}

/// What KMIP leaves to vendors of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// The values `8XXXXXXX` of an enumeration.
    Values,
    /// These bits of a mask.
    Bits(u32),
}

/// A `vendor.yaml`, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub product: String,
    pub source: String,
    /// Its tags, sorted by number.
    pub tags: Vec<Tag>,
    /// Its values of enumerations and its bits of masks, sorted by number, by
    /// the name of the table.
    pub tables: BTreeMap<String, Vec<Value>>,
    /// The *Vendor Identification* of the attributes; empty without any.
    pub vendor_identification: String,
    pub attributes: Vec<Attribute>,
}

/// When a row exists: its `since`, `until` and `since_is`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Life {
    pub since: format::Version,
    pub until: Option<format::Version>,
    pub introduced: bool,
}

/// A row of `tags`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub value: u32,
    pub name: String,
    pub wire_name: String,
    /// One of [`ITEM_TYPES`].
    pub item_type: String,
    pub life: Life,
    pub source: String,
}

/// A row of `enumerations` or of `masks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub value: u32,
    pub name: String,
    pub wire_name: String,
    pub life: Life,
    pub source: String,
}

/// A row of `attributes`: KMIP has the structure *Vendor Attribute*, the
/// vendor gives the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub attribute_name: String,
    pub name: String,
    /// One of [`ITEM_TYPES`].
    pub item_type: String,
    /// Whether a client may set it, or only read it.
    pub client_sets: bool,
    pub life: Life,
    pub source: String,
    pub note: String,
}

impl Life {
    pub fn parse(since: &str, until: &str, since_is: &str) -> Result<Life, String> {
        let version = |key: &str, text: &str| {
            format::version(text).ok_or(format!(
                "`{key}` must be a version of the product like 5.30.0, not {text:?}"
            ))
        };
        if since.is_empty() {
            return Err(
                "every row says since which version of the product it exists (`since`)".into(),
            );
        }
        let since = version("since", since)?;
        let until = (!until.is_empty())
            .then(|| version("until", until))
            .transpose()?;
        if until.is_some_and(|until| until < since) {
            return Err("`until` is before `since`".into());
        }
        let introduced = match since_is {
            "introduced" => true,
            "verified" => false,
            other => {
                return Err(format!(
                    "`since_is` is `introduced` or `verified`, not {other:?}"
                ));
            }
        };
        Ok(Life {
            since,
            until,
            introduced,
        })
    }
}

/// Reads and checks the tables in `text`.
pub fn parse(text: &str, standard: &impl Standard) -> Result<File, Problem> {
    let mut file = mapping("", format::document(text, MAX_DEPTH)?)?;
    let product = required(&mut file, "product")?;
    let source = required(&mut file, "source")?;
    // The rows of a table say where they come from: `source` here is of the
    // whole file.
    let defaults = Defaults::default().under(&mut file)?;

    let mut tags = Vec::new();
    if let Some((_, node)) = file.take("tags") {
        let mut table = mapping("tags", node)?;
        let defaults = defaults.under(&mut table)?;
        let mut rows = Rows::new(rows("tags", &mut table)?);
        while let Some(mut row) = rows.next() {
            tags.push(tag(&mut row, &mut rows.seen, &defaults, standard)?);
            finish(row)?;
        }
        finish(table)?;
    }
    tags.sort_by_key(|tag: &Tag| tag.value);

    let mut tables = BTreeMap::new();
    for kind in ["enumerations", "masks"] {
        let Some((_, node)) = file.take(kind) else {
            continue;
        };
        for (name, at, node) in mapping(kind, node)?.entries {
            let key = format!("{kind}.{name}");
            let room = match standard.room(&name) {
                Some(Room::Values) if kind == "enumerations" => Room::Values,
                Some(Room::Bits(free)) if kind == "masks" => Room::Bits(free),
                _ => {
                    let what = match kind {
                        "masks" => "a mask",
                        _ => "an enumeration",
                    };
                    return Err(problem(at, &key, format!("{name:?} is not {what} of KMIP")));
                }
            };
            let mut table = mapping(&key, node)?;
            let defaults = defaults.under(&mut table)?;
            let mut rows = Rows::new(rows(&key, &mut table)?);
            let mut values = Vec::new();
            while let Some(mut row) = rows.next() {
                let read = value(&mut row, &mut rows.seen, &defaults, standard, &name, room)?;
                values.push(read);
                finish(row)?;
            }
            finish(table)?;
            values.sort_by_key(|value: &Value| value.value);
            tables.insert(name, values);
        }
    }

    let mut vendor_identification = String::new();
    let mut attributes = Vec::new();
    if let Some((_, node)) = file.take("attributes") {
        let mut table = mapping("attributes", node)?;
        let at = table.at;
        vendor_identification = required(&mut table, "vendor_identification")?;
        // KMIP 2.1 §4.62: letters, digits, underscores and periods.
        if !(vendor_identification.chars())
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return Err(problem(
                at,
                "attributes.vendor_identification",
                format!("must be letters, digits, `_` and `.`, not {vendor_identification:?}"),
            ));
        }
        let defaults = defaults.under(&mut table)?;
        let mut rows = Rows::new(rows("attributes", &mut table)?);
        while let Some(mut row) = rows.next() {
            attributes.push(attribute(&mut row, &mut rows.seen, &defaults)?);
            finish(row)?;
        }
        finish(table)?;
    }
    finish(file)?;
    Ok(File {
        product,
        source,
        tags,
        tables,
        vendor_identification,
        attributes,
    })
}

fn tag(
    row: &mut Fields,
    seen: &mut Seen,
    defaults: &Defaults,
    standard: &impl Standard,
) -> Result<Tag, Problem> {
    let (written, at) = placed(row, "value")?;
    let value = parse_hex(&written, 6)
        .ok_or_else(|| problem(at, row_key(row), "`value` is 6 hexadecimal digits"))?;
    if !standard.is_extension_tag(value) {
        return Err(problem(
            at,
            row_key(row),
            format!("{written} is not in the range of extension tags (540000 to 54FFFF)"),
        ));
    }
    seen.once(row, "value", &written.to_ascii_uppercase())?;
    let (name, wire_name) = names(row, seen)?;
    if !wire_name.is_empty() && standard.has_tag_named(&wire_name) {
        return Err(problem(
            row.at,
            row_key(row),
            format!("{wire_name:?} is the name of a tag of KMIP"),
        ));
    }
    let item_type = item_type(row)?;
    let (life, source, note) = defaults.of_row(row)?;
    Ok(Tag {
        value,
        name,
        wire_name,
        item_type,
        life,
        source: with_note(source, &note),
    })
}

fn value(
    row: &mut Fields,
    seen: &mut Seen,
    defaults: &Defaults,
    standard: &impl Standard,
    table: &str,
    room: Room,
) -> Result<Value, Problem> {
    let (written, at) = placed(row, "value")?;
    let value = parse_hex(&written, 8)
        .ok_or_else(|| problem(at, row_key(row), "`value` is 8 hexadecimal digits"))?;
    let why = match room {
        Room::Values if !EXTENSION_VALUES.contains(&value) => {
            Some("not in the range of extension values (8XXXXXXX)".to_string())
        }
        Room::Bits(free) if !value.is_power_of_two() || value & free == 0 => Some(format!(
            "not one of the bits KMIP leaves to vendors ({free:08X})"
        )),
        _ => None,
    };
    if let Some(why) = why {
        return Err(problem(at, row_key(row), format!("{written} is {why}")));
    }
    seen.once(row, "value", &written.to_ascii_uppercase())?;
    let (name, wire_name) = names(row, seen)?;
    if !wire_name.is_empty() && standard.has_value_named(table, &wire_name) {
        return Err(problem(
            row.at,
            row_key(row),
            format!("{wire_name:?} is the name of a value of KMIP"),
        ));
    }
    let (life, source, note) = defaults.of_row(row)?;
    Ok(Value {
        value,
        name,
        wire_name,
        life,
        source: with_note(source, &note),
    })
}

fn attribute(row: &mut Fields, seen: &mut Seen, defaults: &Defaults) -> Result<Attribute, Problem> {
    let (attribute_name, at) = placed(row, "attribute_name")?;
    // It is written between quotes in eight languages.
    if !(attribute_name.chars()).all(|c| c.is_ascii_graphic() && !"\"'\\".contains(c)) {
        return Err(problem(
            at,
            row_key(row),
            "`attribute_name` must be visible ASCII, without quotes or `\\`",
        ));
    }
    seen.once(row, "attribute_name", &attribute_name)?;
    let name = required(row, "name")?;
    seen.once(row, "name", &name)?;
    let item_type = item_type(row)?;
    let (client, at) = placed(row, "client")?;
    let client_sets = match client.as_str() {
        "sets" => true,
        "reads" => false,
        other => {
            return Err(problem(
                at,
                row_key(row),
                format!("`client` is `sets` or `reads`, not {other:?}"),
            ));
        }
    };
    let (life, source, note) = defaults.of_row(row)?;
    Ok(Attribute {
        attribute_name,
        name,
        item_type,
        client_sets,
        life,
        source,
        note,
    })
}

fn with_note(source: String, note: &str) -> String {
    match note {
        "" => source,
        note => format!("{source}; {note}"),
    }
}

/// The `name` and the `wire_name` of a row.
fn names(row: &mut Fields, seen: &mut Seen) -> Result<(String, String), Problem> {
    let name = required(row, "name")?;
    seen.once(row, "name", &name)?;
    let wire_name = optional(row, "wire_name")?;
    check_wire_name(&wire_name).map_err(|why| problem(row.at, row_key(row), why))?;
    if !wire_name.is_empty() {
        seen.once(row, "wire_name", &wire_name)?;
    }
    Ok((name, wire_name))
}

fn item_type(row: &mut Fields) -> Result<String, Problem> {
    let (written, at) = placed(row, "type")?;
    if !ITEM_TYPES.contains(&written.as_str()) {
        return Err(problem(
            at,
            row_key(row),
            format!(
                "unknown item type {written:?}; it is one of {}",
                ITEM_TYPES.join(", ")
            ),
        ));
    }
    Ok(written)
}

/// The rows of a table, and what those before said.
struct Rows {
    left: std::vec::IntoIter<Fields>,
    seen: Seen,
}

impl Rows {
    fn new(rows: Vec<Fields>) -> Rows {
        Rows {
            left: rows.into_iter(),
            seen: Seen::default(),
        }
    }

    fn next(&mut self) -> Option<Fields> {
        self.left.next()
    }
}

/// What must differ between the rows of a table: a key and its text.
#[derive(Default)]
struct Seen(Vec<(&'static str, String)>);

impl Seen {
    fn once(&mut self, row: &Fields, key: &'static str, text: &str) -> Result<(), Problem> {
        if self.0.iter().any(|(k, known)| *k == key && known == text) {
            return Err(problem(
                row.at,
                row_key(row),
                format!("the `{key}` {text:?} appears twice"),
            ));
        }
        self.0.push((key, text.to_string()));
        Ok(())
    }
}

/// `tags[0]`, for the row whose keys are `tags[0].value`...
fn row_key(row: &Fields) -> &str {
    row.prefix.trim_end_matches('.')
}

fn placed(fields: &mut Fields, key: &str) -> Result<(String, Position), Problem> {
    let text = fields.line(key, Need::Required)?;
    Ok(text.unwrap_or_default())
}

fn parse_hex(text: &str, digits: usize) -> Option<u32> {
    (text.len() == digits && text.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| u32::from_str_radix(text, 16).ok())
        .flatten()
}

/// What a table, or the whole file, says once for its rows.
#[derive(Default)]
struct Defaults {
    since: String,
    since_is: String,
    source: String,
}

impl Defaults {
    /// These, with what `fields` says instead.
    fn under(&self, fields: &mut Fields) -> Result<Defaults, Problem> {
        let mut own = |key: &str, default: &str| {
            let text = fields.line(key, Need::Optional)?;
            Ok(text.map_or_else(|| default.to_string(), |(text, _)| text))
        };
        Ok(Defaults {
            since: own("since", &self.since)?,
            since_is: own("since_is", &self.since_is)?,
            source: own("source", &self.source)?,
        })
    }

    /// The life, the source and the note of one row.
    fn of_row(&self, row: &mut Fields) -> Result<(Life, String, String), Problem> {
        let Defaults {
            since,
            since_is,
            source,
        } = self.under(row)?;
        let until = optional(row, "until")?;
        let life = Life::parse(&since, &until, &since_is)
            .map_err(|why| problem(row.at, row_key(row), why))?;
        if source.is_empty() {
            return Err(problem(
                row.at,
                row_key(row),
                "every row says where it comes from (`source`)",
            ));
        }
        Ok((life, source, optional(row, "note")?))
    }
}

fn mapping(key: &str, node: Node) -> Result<Fields, Problem> {
    let prefix = if key.is_empty() {
        String::new()
    } else {
        format!("{key}.")
    };
    match node {
        Node::Map(entries, at) => Ok(Fields::new(entries, at, &prefix)),
        other => Err(problem(other.position(), key, "a mapping of keys")),
    }
}

/// The mappings of the list `rows` of a table.
fn rows(key: &str, table: &mut Fields) -> Result<Vec<Fields>, Problem> {
    match table.require("rows")? {
        Node::List(rows, _) => (rows.into_iter().enumerate())
            .map(|(index, row)| mapping(&format!("{key}[{index}]"), row))
            .collect(),
        other => Err(problem(other.position(), key, "a list of rows")),
    }
}

fn required(fields: &mut Fields, key: &str) -> Result<String, Problem> {
    let text = fields.line(key, Need::Required)?;
    Ok(text.unwrap_or_default().0)
}

fn optional(fields: &mut Fields, key: &str) -> Result<String, Problem> {
    let text = fields.line(key, Need::Optional)?;
    Ok(text.unwrap_or_default().0)
}

/// Fails on a key no one took.
fn finish(fields: Fields) -> Result<(), Problem> {
    match fields.entries.first() {
        None => Ok(()),
        Some((key, at, _)) => Err(problem(
            *at,
            &format!("{}{key}", fields.prefix),
            "the format has no such key (vendors/README.md)",
        )),
    }
}

/// Whether a reader takes one name for the other: unless reading is strict,
/// those that differ only in underscores are the same.
pub fn alike(one: &str, other: &str) -> bool {
    one.replace('_', "") == other.replace('_', "")
}

/// A name that can be an XML element and cannot be taken for a number, nor
/// for the element `TTLV`; or none, for an item that is always written in
/// hexadecimal.
pub fn check_wire_name(name: &str) -> Result<(), String> {
    let valid = name.is_empty()
        || name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    // `x540001` is how XML may write the tag 540001.
    let number = name.len() == 7
        && name.starts_with(['x', 'X'])
        && name[1..].chars().all(|c| c.is_ascii_hexdigit());
    if number || name == "TTLV" {
        Err(format!(
            "`wire_name` {name:?} is how XML writes an item without a name"
        ))
    } else if valid {
        Ok(())
    } else {
        Err(format!(
            "`wire_name` {name:?} must be letters, digits and `_`, starting with a letter"
        ))
    }
}
