//! The attributes of KMIP, from the `attributes!` table of `kmipkit`: a
//! function (a method, a property) of its own for each in every language, to
//! add it to a list and to read it. Each is one line over what adds or reads
//! an item of its type. Decided in docs/decisions/0065.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::codegen::Spec;
use crate::{ffi, ident};

const SOURCE: &str = "crates/kmipkit/src/protocol/attributes/mod.rs";

/// What the value of an attribute is.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Kind {
    Text,
    /// An identifier, a text in KMIP 2.x (*Unique Identifier*).
    Identifier,
    /// An identifier in an attribute only KMIP 3.0 has, a Reference (the
    /// links).
    Reference,
    /// Seconds since 1970.
    DateTime,
    Boolean,
    Integer,
    LongInteger,
    /// Seconds.
    Interval,
    Bytes,
    /// A number that no enumeration of the specification lists.
    Number,
    /// The bits of this mask.
    Mask(String),
    /// A value of this enumeration.
    Enumeration(String),
    /// One of the types of [`ffi::load_types`].
    Structure(String),
}

/// An attribute of KMIP.
pub(crate) struct Attribute {
    pub(crate) docs: Vec<String>,
    /// `ActivationDate`: its variant in Rust, and its tag.
    pub(crate) name: String,
    /// `activation_date`: its method in Rust.
    pub(crate) snake: String,
    pub(crate) kind: Kind,
    /// `ACTIVATION_DATE`: its tag where constants are in capitals, which is its
    /// name in the specification (`X_509_CERTIFICATE_ISSUER`).
    pub(crate) constant: String,
}

impl Attribute {
    /// `activationDate`.
    pub(crate) fn lower(&self) -> String {
        self.name[..1].to_ascii_lowercase() + &self.name[1..]
    }

    /// Whether the item of its structure has another tag (*RNG Parameters*, of
    /// a *Random Number Generator*): it is then made again with its own.
    fn retagged(&self) -> bool {
        matches!(&self.kind, Kind::Structure(name) if *name != self.name)
    }

    /// Its documentation, and what its value is when its type does not say.
    pub(crate) fn docs_with(&self, reader: bool) -> Vec<String> {
        let mut docs = self.docs.clone();
        docs.extend(match &self.kind {
            Kind::DateTime => Some("In seconds since 1970.".to_string()),
            Kind::Interval => Some("In seconds.".to_string()),
            Kind::Reference => Some("The unique identifier of the object.".to_string()),
            Kind::Enumeration(name) => Some(format!("Values of `{name}`.")),
            Kind::Mask(name) => Some(format!("Bits of `{name}`.")),
            _ => None,
        });
        if reader {
            docs.push("The first one, if there are several.".into());
        }
        docs
    }
}

/// Every attribute, in the order of the table.
pub(crate) fn load(root: &Path) -> Result<Vec<Attribute>, String> {
    let path = root.join(SOURCE);
    // Windows checkouts have CRLF.
    let source = fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .replace("\r\n", "\n");
    let table = source
        .split_once("\nattributes! {\n")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .ok_or_else(|| format!("{SOURCE}: no `attributes!` table"))?
        .0;
    let mut constants = BTreeMap::new();
    for entry in Spec::load(&root.join("spec"))?.tags.entries.values() {
        constants.insert(
            ident::camel("Tag", &entry.name)?,
            ffi::screaming(&entry.name),
        );
    }
    let mut found: Vec<Attribute> = Vec::new();
    let mut docs = Vec::new();
    for line in table.lines().map(str::trim) {
        if let Some(doc) = line.strip_prefix("///") {
            docs.push(doc.trim_start().to_string());
        } else if !line.is_empty() && !line.starts_with("//") {
            found.push(
                row(line, std::mem::take(&mut docs))
                    .ok_or_else(|| format!("{SOURCE}: not an attribute: {line}"))?,
            );
        }
    }
    for each in &mut found {
        each.constant = constants
            .remove(&each.name)
            .ok_or_else(|| format!("{SOURCE}: no tag of {}", each.name))?;
    }
    Ok(found)
}

/// `Name(Type) = Encoding => method,`.
fn row(line: &str, docs: Vec<String>) -> Option<Attribute> {
    let (name, rest) = line.strip_suffix(',')?.split_once('(')?;
    let (encoding, snake) = rest.split_once(") = ")?.1.split_once(" => ")?;
    let inner = |of: &str| {
        let inner = encoding.strip_prefix(of)?.strip_suffix('>')?;
        Some(inner.strip_prefix("spec::").unwrap_or(inner).to_string())
    };
    let kind = match encoding {
        "TextString" => Kind::Text,
        "Typed<Identifier>" => Kind::Identifier,
        "Pointer" => Kind::Reference,
        "DateTime" => Kind::DateTime,
        "Boolean" => Kind::Boolean,
        "Integer" => Kind::Integer,
        "LongInteger" => Kind::LongInteger,
        "Interval" => Kind::Interval,
        "ByteString" => Kind::Bytes,
        "ExtensionEnumeration" => Kind::Number,
        _ => (inner("BitMask<").map(Kind::Mask))
            .or_else(|| inner("Enumerate<").map(Kind::Enumeration))
            .or_else(|| inner("Typed<").map(Kind::Structure))?,
    };
    Some(Attribute {
        docs,
        name: name.into(),
        snake: snake.into(),
        kind,
        constant: String::new(),
    })
}

/// The functions of `kmipkit_operations.h`: `kmip_attributes_add_<name>`, and
/// `kmip_attributes_get_<name>` or, for what is a text the caller frees,
/// `kmip_attributes_copy_<name>`.
pub(crate) fn c(attributes: &[Attribute]) -> String {
    let mut out = String::from(
        "/* ---- the attributes ------------------------------------------------------ */\n\n\
         /*\n \
         * Each attribute of KMIP by its name: kmip_attributes_add_<name> adds it,\n \
         * and kmip_attributes_get_<name> reads the first one: false if the list\n \
         * has none, or has it as another type (kmip_attributes_get gives its\n \
         * item). A text is copied by kmip_attributes_copy_<name>, for the caller\n \
         * to free with kmip_string_free. What cannot be added leaves the list as\n \
         * it was, and a request is sent without it: look at the answer, as\n \
         * kmip_attributes_add_integer says. Of a structure, the error says why.\n \
         */\n\n",
    );
    for each in attributes {
        // Both are functions of the library.
        if each.name == "Name" {
            continue;
        }
        let (snake, tag) = (&each.snake, format!("KMIP_TAG_{}", each.constant));
        let mut function = |docs: &[String], signature: &str, body: &str| {
            ffi::c_comment(&mut out, "", docs);
            let _ = writeln!(out, "static inline {signature}\n{{\n{body}}}\n");
        };
        if let Kind::Structure(name) = &each.kind {
            let c = format!("kmip_{}", ffi::type_snake(name));
            let retag = match each.retagged() {
                true => format!(
                    "    if (status == KMIP_STATUS_OK) {{\n        \
                     /* The same fields, with the tag of the attribute. */\n        \
                     kmip_item *own = kmip_item_structure({tag});\n        \
                     size_t index;\n        \
                     for (index = 0; index < kmip_item_count(item); index++) {{\n            \
                     (void)kmip_item_add(own, kmip_item_clone(kmip_item_at(item, index)));\n        }}\n        \
                     kmip_item_free(item);\n        item = own;\n    }}\n"
                ),
                false => String::new(),
            };
            function(
                &each.docs_with(false),
                &format!(
                    "kmip_status kmip_attributes_add_{snake}(\n    \
                     kmip_attributes *attributes, const {c} *value, kmip_error **error)"
                ),
                &format!(
                    "    kmip_item *item = NULL;\n    \
                     /* Without a list it is not made, and the error says it. */\n    \
                     kmip_status status = {c}_to_item(value, attributes == NULL ? NULL : &item, error);\n{retag}    \
                     if (status == KMIP_STATUS_OK && !kmip_attributes_add_item(attributes, item)) {{\n        \
                     status = KMIP_STATUS_INVALID_ARGUMENT;\n    }}\n    return status;\n"
                ),
            );
            let mut docs = each.docs_with(true);
            docs.push(format!(
                "`found` says whether there is one; `value` is then to be freed with \
                 `{c}_free`."
            ));
            function(
                &docs,
                &format!(
                    "kmip_status kmip_attributes_get_{snake}(\n    \
                     const kmip_attributes *attributes, {c} *value, bool *found, \
                     kmip_error **error)"
                ),
                &format!(
                    "    const kmip_item *item = kmip_attributes_get(attributes, {tag});\n    \
                     if (found != NULL) {{\n        *found = false;\n    }}\n    \
                     if (item == NULL && value != NULL && found != NULL) {{\n        \
                     return KMIP_STATUS_OK;\n    }}\n    \
                     /* Without a place for the answer it is refused, and says so. */\n    \
                     kmip_status status =\n        \
                     {c}_from_item(item, found == NULL ? NULL : value, error);\n    \
                     if (found != NULL) {{\n        *found = status == KMIP_STATUS_OK;\n    }}\n    \
                     return status;\n"
                ),
            );
            continue;
        }
        let (given, add, read, get) = match each.kind {
            Kind::Text | Kind::Identifier | Kind::Reference => {
                ("const char *text", "text", "", "copy_text")
            }
            Kind::DateTime => ("int64_t seconds", "date_time", "int64_t", "date_time"),
            Kind::Boolean => ("bool value", "boolean", "bool", "boolean"),
            Kind::Integer => ("int32_t value", "integer", "int32_t", "integer"),
            Kind::LongInteger => ("int64_t value", "long_integer", "int64_t", "long_integer"),
            Kind::Interval => ("uint32_t seconds", "interval", "uint32_t", "interval"),
            Kind::Bytes => ("const uint8_t *data, size_t len", "bytes", "", "get_bytes"),
            Kind::Mask(_) => ("uint32_t bits", "mask", "uint32_t", "integer"),
            _ => ("uint32_t value", "enumeration", "uint32_t", "enumeration"),
        };
        let value = match each.kind {
            Kind::Bytes => "data, len",
            _ => given.rsplit([' ', '*']).next().unwrap_or(given),
        };
        let body = match each.kind {
            Kind::Reference => format!(
                "    return kmip_attributes_add_item(attributes, kmip_item_reference({tag}, text));\n"
            ),
            _ => format!("    return kmip_attributes_add_{add}(attributes, {tag}, {value});\n"),
        };
        function(
            &each.docs_with(false),
            &format!("bool kmip_attributes_add_{snake}(kmip_attributes *attributes, {given})"),
            &body,
        );
        let item = format!("kmip_attributes_get(attributes, {tag})");
        let docs = each.docs_with(true);
        match each.kind {
            Kind::Bytes => function(
                &docs,
                &format!(
                    "kmip_bytes kmip_attributes_get_{snake}(const kmip_attributes *attributes)"
                ),
                &format!("    return kmip_item_{get}({item});\n"),
            ),
            _ if read.is_empty() => function(
                &docs,
                &format!("char *kmip_attributes_copy_{snake}(const kmip_attributes *attributes)"),
                &format!("    return kmip_item_{get}({item});\n"),
            ),
            Kind::Mask(_) => function(
                &docs,
                &format!(
                    "bool kmip_attributes_get_{snake}(const kmip_attributes *attributes, uint32_t *out)"
                ),
                &format!(
                    "    int32_t bits = 0;\n    bool found = kmip_item_get_integer({item}, &bits);\n    \
                     if (found) {{\n        *out = (uint32_t)bits;\n    }}\n    return found;\n"
                ),
            ),
            _ => function(
                &docs,
                &format!(
                    "bool kmip_attributes_get_{snake}(const kmip_attributes *attributes, {read} *out)"
                ),
                &format!("    return kmip_item_get_{get}({item}, out);\n"),
            ),
        }
    }
    out.push_str(VENDOR_ATTRIBUTES_C);
    out
}

/// The functions of C for an attribute that a vendor names.
const VENDOR_ATTRIBUTES_C: &str = r#"
/*
 * The Attribute Reference of a vendor attribute, by its Vendor Identification
 * and its Attribute Name: what kmip_get_attributes and kmip_delete_attribute
 * take to ask for one or to delete it. For the caller to free with
 * kmip_item_free. Null if either is null or not UTF-8.
 */
static inline kmip_item *kmip_item_vendor_attribute_reference(
    const char *vendor_identification,
    const char *attribute_name)
{
    kmip_item *reference = kmip_item_structure(KMIP_TAG_ATTRIBUTE_REFERENCE);
    bool ok = kmip_item_add(
        reference, kmip_item_text(KMIP_TAG_VENDOR_IDENTIFICATION, vendor_identification));
    ok &= kmip_item_add(reference, kmip_item_text(KMIP_TAG_ATTRIBUTE_NAME, attribute_name));
    if (!ok) {
        kmip_item_free(reference);
        return NULL;
    }
    return reference;
}

/*
 * A vendor attribute, by its Vendor Identification, its Attribute Name and
 * its value, for kmip_add_attribute, kmip_set_attribute and the like:
 *
 *   kmip_item_vendor_attribute("example", "tier",
 *                              kmip_item_text(KMIP_TAG_ATTRIBUTE_VALUE, "gold"))
 *
 * `value` is an item with the tag KMIP_TAG_ATTRIBUTE_VALUE, of any type. The
 * attribute becomes its owner, whatever the result. For the caller to free with
 * kmip_item_free. Null if something is null or not UTF-8, or the tag of `value`
 * is another.
 */
static inline kmip_item *kmip_item_vendor_attribute(
    const char *vendor_identification,
    const char *attribute_name,
    kmip_item *value)
{
    kmip_item *attribute = kmip_item_structure(KMIP_TAG_ATTRIBUTE);
    bool ok = value != NULL && kmip_item_tag(value) == KMIP_TAG_ATTRIBUTE_VALUE;
    ok &= kmip_item_add(
        attribute, kmip_item_text(KMIP_TAG_VENDOR_IDENTIFICATION, vendor_identification));
    ok &= kmip_item_add(attribute, kmip_item_text(KMIP_TAG_ATTRIBUTE_NAME, attribute_name));
    ok &= kmip_item_add(attribute, value);
    if (!ok) {
        kmip_item_free(attribute);
        return NULL;
    }
    return attribute;
}

/*
 * Adds a vendor attribute (kmip_item_vendor_attribute). The list becomes the
 * owner of `value`, whatever the result.
 */
static inline bool kmip_attributes_add_vendor_attribute(
    kmip_attributes *attributes,
    const char *vendor_identification,
    const char *attribute_name,
    kmip_item *value)
{
    return kmip_attributes_add_item(
        attributes, kmip_item_vendor_attribute(vendor_identification, attribute_name, value));
}

/*
 * The value of the first vendor attribute with this Vendor Identification and
 * this Attribute Name, both compared exactly, that has one: an item that belongs
 * to the list, read with the kmip_item_get_* functions. Null if none has.
 */
static inline const kmip_item *kmip_attributes_get_vendor_attribute(
    const kmip_attributes *attributes,
    const char *vendor_identification,
    const char *attribute_name)
{
    size_t index;
    if (vendor_identification == NULL || attribute_name == NULL) {
        return NULL;
    }
    for (index = 0; index < kmip_attributes_count(attributes); index++) {
        const kmip_item *item = kmip_attributes_at(attributes, index);
        const kmip_item *value = kmip_item_child(item, KMIP_TAG_ATTRIBUTE_VALUE);
        const kmip_bytes vendor =
            kmip_item_get_text(kmip_item_child(item, KMIP_TAG_VENDOR_IDENTIFICATION));
        const kmip_bytes name = kmip_item_get_text(kmip_item_child(item, KMIP_TAG_ATTRIBUTE_NAME));
        if (kmip_item_tag(item) == KMIP_TAG_ATTRIBUTE && value != NULL && vendor.data != NULL
            && name.data != NULL && vendor.len == strlen(vendor_identification)
            && name.len == strlen(attribute_name)
            && memcmp(vendor.data, vendor_identification, vendor.len) == 0
            && memcmp(name.data, attribute_name, name.len) == 0) {
            return value;
        }
    }
    return NULL;
}

"#;

/// The methods of a language: for each kind of value, what the program gives
/// (its type), the method that adds it, what it reads and the method of an
/// item that gives it.
struct Words {
    given: String,
    add: &'static str,
    read: String,
    get: &'static str,
}

fn words(
    given: impl Into<String>,
    add: &'static str,
    read: impl Into<String>,
    get: &'static str,
) -> Words {
    let (given, read) = (given.into(), read.into());
    Words {
        given,
        add,
        read,
        get,
    }
}

/// `StandardAttributes.java`, what `Attributes` extends.
pub(crate) fn java(
    attributes: &[Attribute],
    method_doc: impl Fn(&mut String, &[String], Option<&str>, &str),
) -> String {
    let mut out = String::from(
        "import java.util.function.Function;\n\n\
         import io.github.kmipkit.spec.Tag;\n\
         import io.github.kmipkit.types.*;\n\n\
         /**\n \
         * The attributes of KMIP by their names, for {@link Attributes}: a method adds each and\n \
         * another of the same name reads it. One that reads gives null if the list has no such\n \
         * attribute, or has it as another type: {@link Attributes#first} gives its item.\n \
         */\n\
         public abstract sealed class StandardAttributes permits Attributes {\n    \
         StandardAttributes() {}\n\n    \
         private Attributes list() {\n        return (Attributes) this;\n    }\n\n    \
         private <T> T read(int tag, Function<Item, T> get) {\n        \
         Item item = list().first(tag);\n        \
         return item == null ? null : get.apply(item);\n    }\n",
    );
    for each in attributes.iter().filter(|each| each.name != "Name") {
        let words = match &each.kind {
            Kind::Text | Kind::Identifier | Kind::Reference => {
                words("String", "addText", "String", "textValue")
            }
            Kind::DateTime => words("long", "addDateTime", "Long", "dateTimeValue"),
            Kind::Boolean => words("boolean", "addBoolean", "Boolean", "booleanValue"),
            Kind::Integer => words("int", "addInteger", "Integer", "integerValue"),
            Kind::LongInteger => words("long", "addLongInteger", "Long", "longValue"),
            Kind::Interval => words("int", "addInterval", "Integer", "intervalValue"),
            Kind::Bytes => words("byte[]", "addBytes", "byte[]", "bytesValue"),
            Kind::Mask(_) => words("int", "addMask", "Integer", "integerValue"),
            Kind::Number | Kind::Enumeration(_) => {
                words("int", "addEnumeration", "Integer", "enumerationValue")
            }
            Kind::Structure(name) => words(name, "addItem", name, "of"),
        };
        let (name, tag) = (&each.name, format!("Tag.{}", each.constant));
        let (given, get) = match &each.kind {
            Kind::Structure(name) if each.retagged() => (
                format!("Item.structure({tag}, value.item().children())"),
                format!("{name}::of"),
            ),
            Kind::Structure(name) => ("value.item()".to_string(), format!("{name}::of")),
            _ => (format!("{tag}, value"), format!("Item::{}", words.get)),
        };
        let add = match each.kind {
            Kind::Reference => format!("addItem(Item.reference({given}))"),
            _ => format!("{}({given})", words.add),
        };
        out.push('\n');
        method_doc(
            &mut out,
            &each.docs_with(false),
            Some("value the value"),
            "this list",
        );
        let _ = writeln!(
            out,
            "    public Attributes add{name}({} value) {{\n        return list().{add};\n    }}\n",
            words.given
        );
        let returns = "the value, or null if the list has none";
        method_doc(&mut out, &each.docs_with(true), None, returns);
        let _ = writeln!(
            out,
            "    public {} {}() {{\n        return read({tag}, {get});\n    }}",
            words.read,
            each.lower()
        );
    }
    out.push_str("}\n");
    out
}

/// The part of the C# class `Attributes` with a pair of methods for each.
pub(crate) fn csharp(
    attributes: &[Attribute],
    summary: impl Fn(&mut String, &str, &[String]),
) -> String {
    let mut out = String::from(
        "#nullable enable\n\n\
         using KmipKit.Spec;\n\n\
         namespace KmipKit;\n\n\
         // The attributes of KMIP by their names: one method adds each and another reads it. One that\n\
         // reads gives null if the list has no such attribute, or has it as another type.\n\
         public sealed partial class Attributes\n{",
    );
    for each in attributes.iter().filter(|each| each.name != "Name") {
        let words = match &each.kind {
            Kind::Text | Kind::Identifier | Kind::Reference => {
                words("string", "AddText", "string", "TextValue")
            }
            Kind::DateTime => words("long", "AddDateTime", "long", "DateTimeValue"),
            Kind::Boolean => words("bool", "AddBoolean", "bool", "BooleanValue"),
            Kind::Integer => words("int", "AddInteger", "int", "IntegerValue"),
            Kind::LongInteger => words("long", "AddLongInteger", "long", "LongValue"),
            Kind::Interval => words("uint", "AddInterval", "uint", "IntervalValue"),
            Kind::Bytes => words("byte[]", "AddBytes", "byte[]", "BytesValue"),
            Kind::Mask(_) => words("uint", "AddMask", "uint", "IntegerValue"),
            Kind::Number | Kind::Enumeration(_) => {
                words("uint", "AddEnumeration", "uint", "EnumerationValue")
            }
            // One was written by hand, before there was a namespace for them.
            Kind::Structure(name) if name == ffi::BY_HAND => {
                words(format!("KmipKit.{name}"), "", format!("KmipKit.{name}"), "")
            }
            Kind::Structure(name) => {
                words(format!("Types.{name}"), "", format!("Types.{name}"), "")
            }
        };
        let (name, tag) = (&each.name, format!("Tag.{}", each.name));
        let (add, get) = match each.kind {
            Kind::Structure(_) => (
                match each.retagged() {
                    true => format!("AddItem(Item.Structure({tag}, value.ToItem().Children))"),
                    false => "AddItem(value.ToItem())".into(),
                },
                format!(
                    "First({tag}) is {{ }} item ? {}.Of(item) : null",
                    words.read
                ),
            ),
            Kind::Reference => (
                format!("AddItem(Item.Reference({tag}, value))"),
                format!("First({tag})?.{}", words.get),
            ),
            Kind::Mask(_) => (
                format!("AddMask({tag}, value)"),
                format!("(uint?)First({tag})?.{}", words.get),
            ),
            _ => (
                format!("{}({tag}, value)", words.add),
                format!("First({tag})?.{}", words.get),
            ),
        };
        out.push('\n');
        summary(&mut out, "    ", &each.docs_with(false));
        let _ = writeln!(
            out,
            "    public Attributes Add{name}({} value) => {add};\n",
            words.given
        );
        let mut docs = each.docs_with(true);
        docs.push("Null if the list has none.".into());
        summary(&mut out, "    ", &docs);
        let _ = writeln!(out, "    public {}? {name}() => {get};", words.read);
    }
    out.push_str("}\n");
    out
}

/// `head(inside)tail`, as `ruff format` writes it: in three lines if it does
/// not fit in one.
fn python_line(indent: &str, head: &str, inside: &str, tail: &str) -> String {
    let line = format!("{indent}{head}({inside}){tail}");
    match line.len() > 100 {
        true => format!("{indent}{head}(\n{indent}    {inside}\n{indent}){tail}\n"),
        false => line + "\n",
    }
}

/// `_attributes.py`: what the class `Attributes` inherits.
pub(crate) fn python(
    attributes: &[Attribute],
    docstring: impl Fn(&mut String, &str, &[String]),
) -> String {
    let structures: Vec<&str> = attributes
        .iter()
        .filter_map(|each| match &each.kind {
            Kind::Structure(name) if name != "Name" => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let mut names = structures.clone();
    names.sort_unstable();
    let mut out = format!(
        "\"\"\"The attributes of KMIP by their names, for `kmipkit.Attributes`: a method\n\
         adds each, and a property reads it.\"\"\"\n\n\
         from __future__ import annotations\n\n\
         from collections.abc import Callable\n\
         from typing import TYPE_CHECKING, Any, TypeVar\n\n\
         from .constants import Tag\n\
         from .item import Item\n\
\n\
         if TYPE_CHECKING:\n    from .attributes import Attributes\n    \
         from .structures import (\n        {},\n    )\n\n\
         _T = TypeVar(\"_T\")\n\n\n\
         def _item_of(value: Any, structure: type[Any]) -> Item:\n    \
         if not isinstance(value, structure):\n        \
         raise TypeError(f\"expected {{structure.__name__}}, not {{type(value).__name__}}\")\n    \
         item: Item = value.to_item()\n    \
         return item\n\n\n\
         def _mask(item: Item) -> int | None:\n    \
         bits = item.get_integer()\n    \
         return None if bits is None else bits & 0xFFFFFFFF\n\n\n\
         class StandardAttributes:\n    \
         \"\"\"The attributes of KMIP by their names. A property is `None` if the list\n    \
         has no such attribute, or has it as another type (`get` gives its item);\n    \
         one that is a structure raises what its `from_item` does.\"\"\"\n\n    \
         __slots__ = ()\n\n    \
         def _list(self) -> Attributes:\n        raise NotImplementedError\n\n    \
         def _read(self, tag: int, read: Callable[[Item], _T | None]) -> _T | None:\n        \
         item = self._list().get(tag)\n        \
         return None if item is None else read(item)\n",
        names.join(",\n        ")
    );
    for each in attributes.iter().filter(|each| each.name != "Name") {
        let words = match &each.kind {
            Kind::Text | Kind::Identifier | Kind::Reference => {
                words("str", "add_text", "str", "get_text")
            }
            Kind::DateTime => words("int", "add_date_time", "int", "get_date_time"),
            Kind::Boolean => words("bool", "add_boolean", "bool", "get_boolean"),
            Kind::Integer => words("int", "add_integer", "int", "get_integer"),
            Kind::LongInteger => words("int", "add_long_integer", "int", "get_long_integer"),
            Kind::Interval => words("int", "add_interval", "int", "get_interval"),
            Kind::Bytes => words(
                "bytes | bytearray | memoryview",
                "add_bytes",
                "bytes",
                "get_bytes",
            ),
            Kind::Mask(_) => words("int", "add_mask", "int", "get_integer"),
            Kind::Number | Kind::Enumeration(_) => {
                words("int", "add_enumeration", "int", "get_enumeration")
            }
            Kind::Structure(name) => words(name, "add_item", name, ""),
        };
        let (snake, tag) = (&each.snake, format!("Tag.{}", each.constant));
        let (add, get) = match &each.kind {
            Kind::Structure(name) => (
                match each.retagged() {
                    // As `ruff format` writes it.
                    true => format!(
                        "add_item(\n            Item.structure({tag}, *_item_of(value, {name}))\n        )"
                    ),
                    false => format!("add_item(_item_of(value, {name}))"),
                },
                format!("{name}.from_item"),
            ),
            Kind::Reference => (
                format!("add_item(Item.reference({tag}, value))"),
                format!("Item.{}", words.get),
            ),
            Kind::Mask(_) => (format!("add_mask({tag}, value)"), "_mask".into()),
            _ => (
                format!("{}({tag}, value)", words.add),
                format!("Item.{}", words.get),
            ),
        };
        out.push('\n');
        out.push_str(&python_line(
            "    ",
            &format!("def add_{snake}"),
            &format!("self, value: {}", words.given),
            " -> Attributes:",
        ));
        docstring(&mut out, "        ", &each.docs_with(false));
        // `structures` imports the module that has this one.
        let import = match &each.kind {
            Kind::Structure(name) => format!("        from .structures import {name}\n\n"),
            _ => String::new(),
        };
        out.push_str(&import);
        let _ = writeln!(
            out,
            "        return self._list().{add}\n\n    @property\n    \
             def {snake}(self) -> {} | None:",
            words.read
        );
        docstring(&mut out, "        ", &each.docs_with(true));
        out.push_str(&import);
        let inside = format!("{tag}, {get}");
        out.push_str(&python_line("        ", "return self._read", &inside, ""));
    }
    out
}

/// `standard_attributes.ts`: what the class `Attributes` extends.
pub(crate) fn node(
    attributes: &[Attribute],
    comment: impl Fn(&mut String, &str, &[String]),
) -> String {
    let mut constants = Vec::new();
    let mut structures = Vec::new();
    for each in attributes.iter().filter(|each| each.name != "Name") {
        match &each.kind {
            Kind::Mask(name) | Kind::Enumeration(name) => constants.push(name.as_str()),
            Kind::Structure(name) => structures.push(name.as_str()),
            _ => {}
        }
    }
    constants.sort_unstable();
    structures.sort_unstable();
    let lower = |name: &str| name[..1].to_ascii_lowercase() + &name[1..];
    let values: Vec<String> = structures.iter().map(|name| lower(name)).collect();
    let mut out = format!(
        "// The attributes of KMIP by their names, for `Attributes`: a method adds each and a property\n\
         // reads it.\n\n\
         import {{ Tag }} from './constants.ts';\n\
         import type {{\n  {},\n}} from './constants.ts';\n\
         import {{ Item }} from './item.ts';\n\
         import type {{ Given }} from './structure.ts';\n\
         import {{\n  {},\n}} from './types.ts';\n\
         import type {{\n  {},\n}} from './types.ts';\n\n\
         const maskOf = (item: Item): number | null => {{\n  \
         const bits = item.getInteger();\n  \
         return bits === null ? null : bits >>> 0;\n}};\n\n\
         /** The attributes of KMIP by their names. A property is null if the list has no such attribute,\n \
         * or has it as another type (`get` gives its item); one that is a structure throws what its\n \
         * `fromItem` does. */\n\
         export abstract class StandardAttributes {{\n  \
         /** @internal */\n  \
         abstract addInteger(tag: number, value: number): this;\n  \
         /** @internal */\n  \
         abstract addMask(tag: number, bits: number): this;\n  \
         /** @internal */\n  \
         abstract addLongInteger(tag: number, value: number | bigint): this;\n  \
         /** @internal */\n  \
         abstract addEnumeration(tag: number, value: number): this;\n  \
         /** @internal */\n  \
         abstract addBoolean(tag: number, value: boolean): this;\n  \
         /** @internal */\n  \
         abstract addText(tag: number, value: string): this;\n  \
         /** @internal */\n  \
         abstract addBytes(tag: number, value: Uint8Array): this;\n  \
         /** @internal */\n  \
         abstract addDateTime(tag: number, seconds: number | bigint): this;\n  \
         /** @internal */\n  \
         abstract addInterval(tag: number, seconds: number): this;\n  \
         /** @internal */\n  \
         abstract addItem(item: Item): this;\n  \
         /** @internal */\n  \
         abstract get(tag: number): Item | null;\n\n  \
         #add(item: Item): this {{\n    \
         try {{\n      return this.addItem(item);\n    }} finally {{\n      item.dispose();\n    }}\n  }}\n\n  \
         #read<T>(tag: number, read: (item: Item) => T | null): T | null {{\n    \
         const item = this.get(tag);\n    \
         try {{\n      return item && read(item);\n    }} finally {{\n      item?.dispose();\n    }}\n  }}\n",
        constants.join(",\n  "),
        values.join(",\n  "),
        structures.join(",\n  "),
    );
    for each in attributes.iter().filter(|each| each.name != "Name") {
        let words = match &each.kind {
            Kind::Text | Kind::Identifier | Kind::Reference => {
                words("string", "addText", "string", "getText")
            }
            Kind::DateTime => words("number | bigint", "addDateTime", "bigint", "getDateTime"),
            Kind::Boolean => words("boolean", "addBoolean", "boolean", "getBoolean"),
            Kind::Integer => words("number", "addInteger", "number", "getInteger"),
            Kind::LongInteger => words(
                "number | bigint",
                "addLongInteger",
                "bigint",
                "getLongInteger",
            ),
            Kind::Interval => words("number", "addInterval", "number", "getInterval"),
            Kind::Bytes => words("Uint8Array", "addBytes", "Buffer", "getBytes"),
            Kind::Mask(name) => words(name, "addMask", name, "getInteger"),
            Kind::Enumeration(name) => words(name, "addEnumeration", name, "getEnumeration"),
            Kind::Number => words("number", "addEnumeration", "number", "getEnumeration"),
            Kind::Structure(name) => words(format!("Given<{name}>"), "", name, ""),
        };
        let (name, tag) = (&each.name, format!("Tag.{}", each.constant));
        let (add, get) = match &each.kind {
            Kind::Structure(name) => (
                match each.retagged() {
                    true => format!(
                        "#add(Item.structure({tag}, ...{}.toItem(value)))",
                        lower(name)
                    ),
                    false => format!("#add({}.toItem(value))", lower(name)),
                },
                format!("{}.fromItem(item)", lower(name)),
            ),
            Kind::Reference => (
                format!("#add(Item.reference({tag}, value))"),
                format!("item.{}()", words.get),
            ),
            Kind::Mask(_) => (format!("addMask({tag}, value)"), "maskOf(item)".into()),
            _ => (
                format!("{}({tag}, value)", words.add),
                format!("item.{}()", words.get),
            ),
        };
        out.push('\n');
        comment(&mut out, "  ", &each.docs_with(false));
        let _ = writeln!(
            out,
            "  add{name}(value: {}): this {{\n    return this.{add};\n  }}\n",
            words.given
        );
        comment(&mut out, "  ", &each.docs_with(true));
        let mut read = format!("    return this.#read({tag}, (item) => {get});");
        // As prettier writes it.
        if read.len() > 100 {
            read = format!("    return this.#read({tag}, (item) =>\n      {get},\n    );");
        }
        let _ = writeln!(
            out,
            "  get {}(): {} | null {{\n{read}\n  }}",
            each.lower(),
            words.read
        );
    }
    out.push_str("}\n");
    out
}

/// `attributes_gen.go`. `tag` is the Go name of a tag, and `value` that of an
/// enumeration, a mask or a structure.
pub(crate) fn go(
    attributes: &[Attribute],
    comment: impl Fn(&mut String, &str, &[String]),
    tag: impl Fn(&str) -> String,
    value: impl Fn(&Kind) -> String,
) -> String {
    let mut out = String::from(
        "//go:build cgo\n\n\
         package kmipkit\n\n\
         import \"time\"\n\n\
         // The attributes of KMIP by their names: one method adds each and another\n\
         // reads it. One that reads says false if the list has no such attribute, or\n\
         // has it as another type (Get gives its item); one whose attribute is a\n\
         // structure gives nil if there is none, and the error of its FromItem.\n",
    );
    for each in attributes.iter().filter(|each| each.name != "Name") {
        let of = value(&each.kind);
        let words = match &each.kind {
            Kind::Text | Kind::Identifier | Kind::Reference => {
                words("string", "AddText", "string", "AsText")
            }
            Kind::DateTime => words("time.Time", "AddDateTime", "time.Time", "AsDateTime"),
            Kind::Boolean => words("bool", "AddBoolean", "bool", "AsBoolean"),
            Kind::Integer => words("int32", "AddInteger", "int32", "AsInteger"),
            Kind::LongInteger => words("int64", "AddLongInteger", "int64", "AsLongInteger"),
            Kind::Interval => words("uint32", "AddInterval", "uint32", "AsInterval"),
            Kind::Bytes => words("[]byte", "AddBytes", "[]byte", "AsBytes"),
            Kind::Number => words("uint32", "AddEnumeration", "uint32", "AsEnumeration"),
            Kind::Mask(_) => words(&of, "AddMask", &of, "AsInteger"),
            Kind::Enumeration(_) => words(&of, "AddEnumeration", &of, "AsEnumeration"),
            Kind::Structure(_) => words(&of, "", &of, ""),
        };
        let name = tag(&each.name);
        let titled = |start: String, reader: bool| {
            let mut docs = each.docs_with(reader);
            // Go has a type for them.
            if each.kind == Kind::DateTime {
                docs.retain(|line| line != "In seconds since 1970.");
            }
            docs[0] = format!("{start} {}", docs[0]);
            docs
        };
        let add = match each.kind {
            Kind::Structure(_) => format!("addStructure(Tag{name}, value)"),
            Kind::Reference => format!("Add(Reference(Tag{name}, value))"),
            Kind::Mask(_) | Kind::Enumeration(_) => {
                format!("{}(Tag{name}, uint32(value))", words.add)
            }
            _ => format!("{}(Tag{name}, value)", words.add),
        };
        out.push('\n');
        comment(&mut out, "", &titled(format!("Add{name} adds"), false));
        let _ = writeln!(
            out,
            "func (a *Attributes) Add{name}(value {}) *Attributes {{\n\treturn a.{add}\n}}\n",
            words.given
        );
        comment(&mut out, "", &titled(format!("{name} is"), true));
        let get = format!("a.Get(Tag{name})");
        let _ = match each.kind {
            Kind::Structure(_) => writeln!(
                out,
                "func (a *Attributes) {name}() (*{read}, error) {{\n\titem := {get}\n\t\
                 if item == nil {{\n\t\treturn nil, nil\n\t}}\n\tvalue := new({read})\n\t\
                 if err := value.FromItem(item); err != nil {{\n\t\treturn nil, err\n\t}}\n\t\
                 return value, nil\n}}",
                read = words.read
            ),
            Kind::Mask(_) | Kind::Enumeration(_) => writeln!(
                out,
                "func (a *Attributes) {name}() ({read}, bool) {{\n\tvalue, ok := {get}.{}()\n\t\
                 return {read}(value), ok\n}}",
                words.get,
                read = words.read
            ),
            _ => writeln!(
                out,
                "func (a *Attributes) {name}() ({}, bool) {{\n\treturn {get}.{}()\n}}",
                words.read, words.get
            ),
        };
    }
    out
}

/// What C++ had by hand before the others: how it is added, and how it is
/// read.
const CPP_ADDERS: [&str; 16] = [
    "ActivationDate",
    "AlwaysSensitive",
    "CryptographicAlgorithm",
    "CryptographicLength",
    "DeactivationDate",
    "Extractable",
    "LeaseTime",
    "Name",
    "NeverExtractable",
    "ObjectGroup",
    "ObjectType",
    "ProcessStartDate",
    "ProtectStopDate",
    "Sensitive",
    "State",
    "UniqueIdentifier",
];
const CPP_READERS: [&str; 6] = [
    "CryptographicAlgorithm",
    "CryptographicLength",
    "Name",
    "ObjectType",
    "State",
    "UniqueIdentifier",
];

/// The declarations inside the C++ class `Attributes`, and their definitions.
/// `value` is the C++ name of an enumeration, a mask or a structure.
pub(crate) fn cpp(
    attributes: &[Attribute],
    comment: impl Fn(&mut String, &str, &[String]),
    tag: impl Fn(&str) -> String,
    value: impl Fn(&Kind) -> String,
) -> (String, String) {
    let (mut declared, mut defined) = (String::new(), String::new());
    for each in attributes {
        let of = value(&each.kind);
        let reference = format!("const {of}&");
        let words = match &each.kind {
            Kind::Text | Kind::Identifier | Kind::Reference => {
                words("std::string_view", "add_text", "std::string", "as_text")
            }
            Kind::DateTime => words(
                "std::int64_t",
                "add_date_time",
                "std::int64_t",
                "as_date_time",
            ),
            Kind::Boolean => words("bool", "add_boolean", "bool", "as_boolean"),
            Kind::Integer => words("std::int32_t", "add_integer", "std::int32_t", "as_integer"),
            Kind::LongInteger => words(
                "std::int64_t",
                "add_long_integer",
                "std::int64_t",
                "as_long_integer",
            ),
            Kind::Interval => words(
                "std::uint32_t",
                "add_interval",
                "std::uint32_t",
                "as_interval",
            ),
            Kind::Bytes => words(
                "std::span<const std::uint8_t>",
                "add_bytes",
                "std::vector<std::uint8_t>",
                "as_bytes",
            ),
            Kind::Number => words(
                "std::uint32_t",
                "add_enumeration",
                "std::uint32_t",
                "as_enumeration",
            ),
            Kind::Mask(_) => words(&of, "add_mask", &of, "as_mask"),
            Kind::Enumeration(_) => words(&of, "add_enumeration", &of, "as_enumeration"),
            Kind::Structure(_) => words(reference, "add_item", &of, "from_item"),
        };
        let (snake, tag) = (&each.snake, format!("Tag::{}", tag(&each.name)));
        if !CPP_ADDERS.contains(&each.name.as_str()) {
            let add = match each.kind {
                Kind::Structure(_) if each.retagged() => {
                    format!("add_item(Item::structure({tag}, value.to_item().children()))")
                }
                Kind::Structure(_) => "add_item(value.to_item())".to_string(),
                Kind::Reference => format!("add_item(Item::reference({tag}, std::string(value)))"),
                Kind::Mask(_) | Kind::Enumeration(_) => {
                    format!("{}({tag}, spec::to_raw(value))", words.add)
                }
                _ => format!("{}({tag}, value)", words.add),
            };
            comment(&mut declared, "    ", &each.docs_with(false));
            let _ = writeln!(declared, "    Attributes& {snake}({} value);", words.given);
            let _ = writeln!(
                defined,
                "Attributes& Attributes::{snake}({} value) {{\n    return {add};\n}}\n",
                words.given
            );
        }
        if !CPP_READERS.contains(&each.name.as_str()) {
            comment(&mut declared, "    ", &each.docs_with(true));
            let _ = writeln!(
                declared,
                "    [[nodiscard]] std::optional<{}> {snake}() const;",
                words.read
            );
            let get = match each.kind {
                Kind::Structure(_) => format!(
                    "    const Item* item = get({tag});\n    \
                     return item == nullptr ? std::nullopt : std::optional({}::from_item(*item));\n",
                    words.read
                ),
                _ => format!(
                    "    return read<{}>(get({tag}), &Item::{});\n",
                    words.read, words.get
                ),
            };
            let _ = writeln!(
                defined,
                "std::optional<{}> Attributes::{snake}() const {{\n{get}}}\n",
                words.read
            );
        }
    }
    let defined = format!(
        "#include \"kmipkit/attributes.hpp\"\n\
         #include \"kmipkit/generated/types.hpp\"\n\n\
         namespace kmipkit {{\n\
         namespace {{\n\n\
         /// What `get` gives of an item, as a `T`; nothing if there is no item.\n\
         template <typename T, typename Get>\n\
         std::optional<T> read(const Item* item, Get get) {{\n    \
         if (item == nullptr) {{\n        return std::nullopt;\n    }}\n    \
         const auto value = (item->*get)();\n    \
         if (!value) {{\n        return std::nullopt;\n    }}\n    \
         if constexpr (requires {{ T(value->begin(), value->end()); }}) {{\n        \
         return T(value->begin(), value->end());\n    \
         }} else {{\n        return static_cast<T>(*value);\n    }}\n}}\n\n\
         }} // namespace\n\n{defined}}} // namespace kmipkit\n"
    );
    (declared, defined)
}

/// The list the tests of C and C++ make a test of each attribute from:
/// `tests/c/attributes.inc` of `kmipkit-ffi`.
pub(crate) fn test_list(attributes: &[Attribute]) -> String {
    let mut out = String::from(
        "/* Every attribute, by what its value is in C: for the tests of C and C++, which\n \
         * define the macros. */\n",
    );
    for each in attributes.iter().filter(|each| each.name != "Name") {
        let (kind, last) = match &each.kind {
            Kind::Text | Kind::Identifier | Kind::Reference => ("TEXT", String::new()),
            Kind::Bytes => ("BYTES", String::new()),
            Kind::Boolean => ("BOOLEAN", String::new()),
            Kind::Structure(name) => ("STRUCTURE", format!(", kmip_{}", ffi::type_snake(name))),
            Kind::DateTime | Kind::LongInteger => ("NUMBER", ", int64_t".into()),
            Kind::Integer => ("NUMBER", ", int32_t".into()),
            _ => ("NUMBER", ", uint32_t".into()),
        };
        let _ = writeln!(out, "{kind}({}, {}{last})", each.name, each.snake);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_row_of_the_table_is_read() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let all = load(&root).unwrap();
        assert_eq!(all.len(), 122);
        assert_eq!(all[0].name, "ActivationDate");
        assert_eq!(all[0].kind, Kind::DateTime);
        let kind = |name: &str| &all.iter().find(|each| each.name == name).unwrap().kind;
        assert_eq!(*kind("State"), Kind::Enumeration("State".into()));
        assert_eq!(*kind("Digest"), Kind::Structure("Digest".into()));
        assert_eq!(*kind("UniqueIdentifier"), Kind::Identifier);
        assert_eq!(*kind("CertificateLink"), Kind::Reference);
        assert!(all.iter().all(|each| !each.docs.is_empty()));
    }
}
