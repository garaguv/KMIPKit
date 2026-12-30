//! The structures of KMIP as structures of Go (`types_gen.go`), from the types
//! of Rust that `ffi.rs` lists: each becomes an item and is read from one, by
//! the library.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::{Crossing, GoField, NOTICE, Names, comment, crossing, first_doc, getters};
use super::{c_field, structure_fields, wipe_fields};
use crate::ffi::{self, Kind, Type};

/// Written by hand in `structures.go` before the others were generated: the
/// structure is there, and here how it crosses.
const BY_HAND: [&str; 9] = [
    "Certificate",
    "CryptographicDomainParameters",
    ffi::BY_HAND,
    "KeyBlock",
    "PrivateKey",
    "PublicKey",
    "RevocationReason",
    "SecretData",
    "SymmetricKey",
];

/// Fields of those that are a value and not a pointer, absent if zero.
const ZERO_IS_ABSENT: [(&str, &str); 1] = [("RevocationReason", "message")];

/// Words Go writes in capitals, in the names no tag has.
const INITIALS: [&str; 4] = ["Dh", "Dsa", "Ec", "Rsa"];

/// *Protocol Version* is `Version`, and has no type here.
fn is_here(each: &&Type) -> bool {
    each.payload.name != "ProtocolVersion"
}

/// The Go name of a type: as its tag is written (`RngParameters` →
/// `RNGParameters`), and `ObjectName` for *Name*, which is a function.
pub(super) fn type_name(rust: &str, names: &Names) -> String {
    if rust == "Name" {
        return "ObjectName".into();
    }
    if let Some(tag) = names.tags.get(&rust.to_ascii_lowercase()) {
        return tag.clone();
    }
    INITIALS.iter().fold(rust.to_string(), |name, word| {
        // The word whole: `Ec` of `TransparentEcPublicKey`, not of `Secret`.
        match name.find(word) {
            Some(at) if name[at + word.len()..].starts_with(|c: char| c.is_ascii_uppercase()) => {
                name.replacen(word, &word.to_ascii_uppercase(), 1)
            }
            _ => name,
        }
    })
}

fn fields<'a>(each: &'a Type, names: &Names) -> Result<Vec<GoField<'a>>, String> {
    let owner = each.payload.name.as_str();
    let fields = each.payload.fields.iter().map(|field| {
        let optional = !field.is_required();
        let absent = optional.then(|| "Nil if absent.".to_string());
        let of = type_name(ffi::element(&field.rust_type), names);
        let zero = ZERO_IS_ABSENT.contains(&(owner, field.name.as_str()));
        let crossing = match field.kind()? {
            Kind::Text if zero => plain("string", "a.cTextOrNil({v})", "getText({c})"),
            Kind::Nested if optional => Crossing {
                wipe: Some("wipe"),
                note: absent,
                ..plain(
                    &format!("*{of}"),
                    "{v}.toC(a)",
                    &format!("getStructure[{of}]({{c}})"),
                )
            },
            Kind::Nested => Crossing {
                wipe: Some("wipe"),
                ..plain(&of, "{v}.toC(a)", &format!("*getStructure[{of}]({{c}})"))
            },
            Kind::NestedList => Crossing {
                wipe: Some("structures"),
                ..plain(
                    &format!("[]{of}"),
                    &format!("listOf{of}(a, {{v}})"),
                    &format!("getStructures[{of}]({{c}}.items, {{c}}.count)"),
                )
            },
            Kind::Item => Crossing {
                wipe: Some("wipe"),
                note: absent,
                ..plain("*Item", "a.item({v})", "getItem({c})")
            },
            Kind::Text if field.is_secret() && optional => Crossing {
                wipe: Some("optional text"),
                note: absent,
                ..plain(
                    "*SecretText",
                    "a.optionalText((*string)({v}))",
                    "(*SecretText)(getOptionalText({c}))",
                )
            },
            Kind::Text if field.is_secret() => Crossing {
                wipe: Some("text"),
                ..plain(
                    "SecretText",
                    "a.text(string({v}))",
                    "SecretText(getText({c}))",
                )
            },
            _ => crossing(&field.rust_type, field.tag.as_deref(), names)?,
        };
        Ok(GoField {
            field,
            // As the structure written by hand has it.
            go_name: match field.name.as_str() {
                "qlength" => "QLength".into(),
                name => names.field(name),
            },
            c_name: c_field(&field.c_name()),
            crossing,
        })
    });
    fields
        .collect::<Result<_, String>>()
        .map_err(|e| format!("{owner}: {e}"))
}

fn plain(go: &str, put: &str, get: &str) -> Crossing {
    Crossing {
        go: go.into(),
        put: put.into(),
        get: get.into(),
        wipe: None,
        note: None,
    }
}

pub(super) fn file(types: &[Type], names: &Names) -> Result<String, String> {
    let mut out = format!(
        "{NOTICE}\n\n\
         package kmipkit\n\n\
         // The structures of KMIP by their fields: each becomes the *Item a request, a\n\
         // list of attributes or another item takes (ToItem), and is read from the one\n\
         // of a response (FromItem). docs/go/requests.md says how they are used.\n\n\
         /*\n#include \"kmipkit.h\"\n*/\nimport \"C\"\n\nimport \"unsafe\"\n"
    );
    let mut lists = BTreeSet::new();
    for each in types.iter().filter(is_here) {
        let name = type_name(&each.payload.name, names);
        let fields = fields(each, names)?;
        out.push('\n');
        if !BY_HAND.contains(&each.payload.name.as_str()) {
            comment(&mut out, "", &first_doc(&name, &each.payload.docs));
            let _ = writeln!(out, "type {name} struct {{");
            structure_fields(&mut out, &fields);
            out.push_str("}\n\n");
            getters(&mut out, &name, &fields);
        }
        crossings(&mut out, each, &name, &fields);
        fluent_setters(&mut out, &name, &fields);
        for field in &each.payload.fields {
            if matches!(field.kind()?, Kind::NestedList) {
                lists.insert(ffi::element(&field.rust_type));
            }
        }
    }
    for each in types
        .iter()
        .filter(|each| lists.contains(each.payload.name.as_str()))
    {
        let name = type_name(&each.payload.name, names);
        let _ = writeln!(
            out,
            "\nfunc listOf{name}(a *arena, list []{name}) C.kmip_{snake}_list {{\n\
             \tfirst, array := cArray[*C.kmip_{snake}](a, len(list))\n\
             \tfor i := range list {{\n\
             \t\tarray[i] = list[i].toC(a)\n\
             \t}}\n\
             \treturn C.kmip_{snake}_list{{items: first, count: C.size_t(len(list))}}\n}}",
            snake = each.snake
        );
    }
    Ok(out)
}

fn crossings(out: &mut String, each: &Type, name: &str, fields: &[GoField<'_>]) {
    let c = format!("kmip_{}", each.snake);
    let number = format!("C.KMIP_TYPE_{}", each.snake.to_uppercase());
    let _ = writeln!(
        out,
        "// ToItem is its item. It fails if a required field is not set, or if the\n\
         // fields cannot go together.\n\
         func (r {name}) ToItem() (*Item, error) {{\n\
         \ta := newArena()\n\
         \tdefer a.free()\n\
         \treturn typeToItem(a, {number}, unsafe.Pointer(r.toC(a)))\n}}\n\n\
         // FromItem reads what an item says. It fails, naming it, if the item is\n\
         // another structure, lacks a required field or has one this one has no place\n\
         // for; then nothing is changed.\n\
         func (r *{name}) FromItem(item *Item) error {{\n\
         \tvar c C.{c}\n\
         \tc.size = C.sizeof_{c}\n\
         \treturn typeFromItem({number}, item, &c, r)\n}}\n\n\
         func (r *{name}) toC(a *arena) *C.{c} {{\n\
         \tif r == nil {{\n\t\treturn nil\n\t}}\n\
         \tc := (*C.{c})(a.alloc(C.sizeof_{c}))\n\
         \tc.size = C.sizeof_{c}"
    );
    for field in fields {
        let put = field
            .crossing
            .put
            .replace("{v}", &format!("r.{}", field.go_name));
        let _ = writeln!(out, "\tc.{} = {put}", field.c_name);
    }
    let _ = writeln!(out, "\treturn c\n}}\n\nfunc (r *{name}) fromC(c *C.{c}) {{");
    for field in fields {
        let get = field
            .crossing
            .get
            .replace("{c}", &format!("c.{}", field.c_name));
        let name = &field.go_name;
        let _ = writeln!(out, "\tr.{name} = {get}");
    }
    let _ = writeln!(
        out,
        "}}\n\n\
         // Wipe overwrites with zeros what it holds that may be secret. A text cannot be\n\
         // overwritten in Go: it is let go.\n\
         func (r *{name}) Wipe() {{\n\tif r == nil {{\n\t\treturn\n\t}}"
    );
    wipe_fields(out, fields);
    out.push_str("}\n");
}

/// Fluent chainable setters on `*Type` for every field, preserving distinction
/// between omitted (nil) and explicit zero values.
fn fluent_setters(out: &mut String, name: &str, fields: &[GoField<'_>]) {
    for field in fields {
        let go_name = &field.go_name;
        let go_type = &field.crossing.go;
        let _ = writeln!(
            out,
            "\n// With{go_name} sets {go_name} and returns the receiver for fluent chaining.\n\
             func (r *{name}) With{go_name}(value {go_type}) *{name} {{\n\
             \tr.{go_name} = value\n\
             \treturn r\n}}"
        );
    }
}

/// The types by the name Rust gives them, for the test that goes over them.
pub(super) fn test_file(types: &[Type], names: &Names) -> String {
    let mut out = format!(
        "{NOTICE}\n\n\
         package kmipkit_test\n\n\
         import kmipkit \"github.com/garaguv/KMIPKit/bindings/go\"\n\n\
         // structure is what every structure of KMIP has.\n\
         type structure interface {{\n\
         \tToItem() (*kmipkit.Item, error)\n\
         \tFromItem(item *kmipkit.Item) error\n\
         \tWipe()\n}}\n\n\
         // structureOf is an empty one, by the name Rust gives it; nil if there is none.\n\
         func structureOf(name string) structure {{\n\tswitch name {{\n"
    );
    for each in types.iter().filter(is_here) {
        let name = &each.payload.name;
        let _ = writeln!(
            out,
            "\tcase \"{name}\":\n\t\treturn new(kmipkit.{})",
            type_name(name, names)
        );
    }
    out.push_str("\t}\n\treturn nil\n}\n");
    out
}
