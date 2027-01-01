//! The structures of KMIP as plain objects of Node.js (`src/types.ts`), from
//! the types of Rust that `ffi.rs` lists: an interface for each, and how it
//! becomes an item and is read from one, which `src/structure.ts` does.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::{NOTICE, camel, comment};
use crate::ffi::{self, Field, Kind, Type};

/// The type of a field in TypeScript, and the kind `convert.ts` knows it by.
fn field_type(field: &Field) -> Result<(String, String), String> {
    let optional = !field.is_required();
    let or = |kind: &str| {
        let prefix = if optional { "optional_" } else { "" };
        format!("{prefix}{kind}")
    };
    let of = |plain: &str| field.enumeration().unwrap_or(plain).to_string();
    let element = ffi::element(&field.rust_type);
    let (kind, crossing) = match field.kind()? {
        Kind::Int => (of("number"), "value:int32_t".into()),
        Kind::Unsigned if element == "Version" => ("Version".into(), "value:uint32_t".into()),
        Kind::Unsigned => (of("number"), "value:uint32_t".into()),
        Kind::Long => ("bigint".into(), "value:int64_t".into()),
        Kind::Bool => ("boolean".into(), "value:bool".into()),
        Kind::OptionalInt => (of("number"), "optional:int32_t".into()),
        Kind::OptionalUnsigned => (of("number"), "optional:uint32_t".into()),
        Kind::OptionalLong => ("bigint".into(), "optional:int64_t".into()),
        Kind::OptionalBool => ("boolean".into(), "optional:bool".into()),
        Kind::Enumeration if field.is_said() => (of("number"), "value:uint32_t".into()),
        Kind::Enumeration => (of("number"), or("enumeration")),
        Kind::Id => ("Identifier".into(), or("id")),
        Kind::Bytes => ("Buffer".into(), or("bytes")),
        Kind::Text => ("string".into(), or("text")),
        Kind::Attributes => ("Attributes".into(), or("attributes")),
        Kind::Item => ("Item".into(), or("structure")),
        Kind::Nested => (element.into(), "nested".into()),
        Kind::Enumerations => return Ok((format!("{}[]", of("number")), "enumerations".into())),
        Kind::Ids => return Ok(("Identifier[]".into(), "ids".into())),
        Kind::BytesList => return Ok(("Buffer[]".into(), "bytes_list".into())),
        Kind::Texts => return Ok(("string[]".into(), "texts".into())),
        Kind::Items => return Ok(("Item[]".into(), "items".into())),
        Kind::NestedList => return Ok((format!("{element}[]"), "nested_list".into())),
    };
    let absent = if optional { " | null" } else { "" };
    Ok((format!("{kind}{absent}"), crossing))
}

pub(super) fn lower_first(name: &str) -> String {
    let (first, rest) = name.split_at(1);
    format!("{}{rest}", first.to_ascii_lowercase())
}

pub(super) fn module(types: &[Type]) -> Result<String, String> {
    let mut tables = BTreeSet::new();
    let mut body = String::new();
    for each in ffi::in_order(types) {
        let name = &each.payload.name;
        let snake = &each.snake;
        let mut fields = String::new();
        body.push('\n');
        comment(&mut body, "", &each.payload.docs);
        let _ = writeln!(body, "export interface {name} {{");
        for field in &each.payload.fields {
            let (kind, crossing) = field_type(field).map_err(|e| format!("{name}: {e}"))?;
            tables.extend(field.enumeration());
            if field.rust_type == "Version" {
                tables.insert("Version");
            }
            comment(&mut body, "  ", &field.plain_docs());
            let (js, c) = (camel(&field.name), field.c_name());
            let _ = writeln!(body, "  {js}: {kind};");
            let more = if crossing.starts_with("nested") {
                format!(", false, {}", lower_first(ffi::element(&field.rust_type)))
            } else if field.is_secret() {
                ", true".into()
            } else {
                String::new()
            };
            let _ = writeln!(fields, "  ['{js}', '{c}', '{crossing}'{more}],");
        }
        let _ = writeln!(
            body,
            "}}\n\n/** How a `{name}` becomes an item and is read from one. */\n\
             export const {js} = structure<{name}>('{js}', {number}, ffi.kmip_{snake}, [\n{fields}]);",
            js = lower_first(name),
            number = each.number,
        );
    }
    let mut out = format!(
        "// {NOTICE}\n\n\
         /**\n * The structures of KMIP by their fields, as plain objects: `types.usageLimits.toItem({{...}})`\n \
         * makes the item that a request, a list of attributes or another item takes, and\n \
         * `types.usageLimits.fromItem(item)` reads the one of a response. docs/node/requests.md says\n \
         * how they are used.\n *\n * @module\n */\n\n\
         import type {{ Attributes }} from './attributes.ts';\nimport type {{\n"
    );
    for table in tables {
        let _ = writeln!(out, "  {table},");
    }
    out.push_str(
        "} from './constants.ts';\n\
         import type { Identifier } from './core.ts';\n\
         import * as ffi from './ffi.ts';\n\
         import type { Item } from './item.ts';\n\
         import { structure } from './structure.ts';\n\n\
         export type { Given, Structure } from './structure.ts';\n",
    );
    out.push_str(&body);
    Ok(out)
}
