//! The structures of KMIP as structures of C++ (`kmipkit::types`), from the
//! types of Rust that `ffi.rs` lists: each becomes an item and is read from
//! one, by the library.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{Crossing, NOTICE, Names, WipeKind, crossing, doc_comment, member};
use crate::ffi::{self, Kind, Type};

struct TypeField<'a> {
    field: &'a ffi::Field,
    crossing: Crossing,
}

/// Written by hand in `structures.hpp`, before the others were generated.
const BY_HAND: &str = ffi::BY_HAND;

fn type_fields<'a>(each: &'a Type, names: &Names) -> Result<Vec<TypeField<'a>>, String> {
    let owner = &each.payload.name;
    let fields = each.payload.fields.iter().map(|field| {
        let crossing = match field.kind()? {
            Kind::Unsigned if field.rust_type == "Version" => plain(
                "Version",
                "static_cast<std::uint32_t>({v})",
                "static_cast<Version>({c})",
                None,
            ),
            Kind::Enumeration | Kind::Long if field.is_said() => {
                let plain = crossing(&field.rust_type, field.tag.as_deref(), names)?;
                let said = format!("said({{v}}, \"{owner}::{}\")", name_of(field));
                Crossing {
                    cpp_type: format!("std::optional<{}>", plain.cpp_type),
                    put: plain.put.replace("{v}", &said),
                    note: Some("Required: `std::nullopt` is refused.".into()),
                    ..plain
                }
            }
            Kind::Nested => nested(field),
            Kind::NestedList => structures(ffi::element(&field.rust_type)),
            Kind::Item => whole("Item", field.is_required()),
            Kind::Items => crossing("Vec<Ttlv>", None, names)?,
            Kind::Text if field.is_secret() => secret_text(field.is_required()),
            _ => crossing(&field.rust_type, field.tag.as_deref(), names)?,
        };
        Ok(TypeField { field, crossing })
    });
    fields
        .collect::<Result<_, String>>()
        .map_err(|e| format!("{owner}: {e}"))
}

const WIPED: Option<WipeKind> = Some(WipeKind::Member);

fn plain(cpp: &str, put: &str, get: &str, wipe: Option<WipeKind>) -> Crossing {
    Crossing {
        cpp_type: cpp.into(),
        put: put.into(),
        get: get.into(),
        wipe,
        note: None,
    }
}

fn or_absent(mut crossing: Crossing) -> Crossing {
    crossing.cpp_type = format!("std::optional<{}>", crossing.cpp_type);
    crossing.wipe = Some(WipeKind::OptionalMember);
    crossing.note = Some("`std::nullopt` if absent.".into());
    crossing
}

fn nested(field: &ffi::Field) -> Crossing {
    let of = ffi::element(&field.rust_type);
    if field.is_required() {
        return plain(
            of,
            "detail::to_c({v}, arena)",
            "detail::from_c(*{c})",
            WIPED,
        );
    }
    or_absent(plain(
        of,
        "{v}.has_value() ? detail::to_c(*{v}, arena) : nullptr",
        "{c} != nullptr ? std::optional(detail::from_c(*{c})) : std::nullopt",
        None,
    ))
}

fn structures(of: &str) -> Crossing {
    plain(
        &format!("std::vector<{of}>"),
        "detail::list_to_c<decltype(c->{f})>({v}, arena)",
        "detail::list_from_c({c})",
        Some(WipeKind::VectorOfMembers),
    )
}

fn whole(cpp: &str, required: bool) -> Crossing {
    if required {
        plain(cpp, "arena.item({v})", "detail::get_item({c})", WIPED)
    } else {
        or_absent(plain(
            cpp,
            "arena.optional_item({v})",
            "detail::get_optional_item({c})",
            None,
        ))
    }
}

fn secret_text(required: bool) -> Crossing {
    if required {
        plain(
            "Secret",
            "arena.optional_secret_text({v})",
            "Secret(std::string_view({c}))",
            WIPED,
        )
    } else {
        or_absent(plain(
            "Secret",
            "arena.optional_secret_text({v})",
            "{c} != nullptr ? std::optional(Secret(std::string_view({c}))) : std::nullopt",
            None,
        ))
    }
}

pub(super) fn header(types: &[Type], names: &Names) -> Result<String, String> {
    let mut out = format!(
        "{NOTICE}\n\n\
         #pragma once\n\n\
         #include <cstdint>\n\
         #include <optional>\n\
         #include <string>\n\
         #include <utility>\n\
         #include <vector>\n\n\
         #include \"kmipkit/attributes.hpp\"\n\
         #include \"kmipkit/generated/constants.hpp\"\n\
         #include \"kmipkit/item.hpp\"\n\
         #include \"kmipkit/secret.hpp\"\n\
         #include \"kmipkit/structures.hpp\"\n\
         #include \"kmipkit/types.hpp\"\n\n\
         /// The structures of KMIP by their fields. Each becomes the item a request, a list of\n\
         /// attributes or another item takes (`to_item`), and is read from one of a response\n\
         /// (`from_item`): docs/cpp/requests.md.\n\
         namespace kmipkit::types {{\n\n\
         using kmipkit::{BY_HAND};\n"
    );
    for each in ffi::in_order(types) {
        if each.payload.name != BY_HAND && each.payload.name != ALONE {
            structure(&mut out, each, names)?;
        }
    }
    out.push_str("\n} // namespace kmipkit::types\n");
    Ok(out)
}

/// The structure in a header of its own: `CallOptions` and `ResponseInfo`, which the other
/// structures come after, hold it.
const ALONE: &str = "MessageExtension";

pub(super) fn alone(types: &[Type], names: &Names) -> Result<String, String> {
    let mut out = format!(
        "{NOTICE}\n\n\
         #pragma once\n\n\
         #include <string>\n\
         #include <utility>\n\
         #include <vector>\n\n\
         #include \"kmipkit/item.hpp\"\n\n\
         namespace kmipkit::types {{\n"
    );
    for each in types.iter().filter(|each| each.payload.name == ALONE) {
        structure(&mut out, each, names)?;
    }
    out.push_str("\n} // namespace kmipkit::types\n");
    Ok(out)
}

fn structure(out: &mut String, each: &Type, names: &Names) -> Result<(), String> {
    let name = &each.payload.name;
    out.push('\n');
    doc_comment(out, "", &each.payload.docs);
    let _ = writeln!(out, "struct {name} {{");
    let fields = type_fields(each, names)?;
    for TypeField { field, crossing } in &fields {
        let mut docs = field.docs.clone();
        docs.extend(crossing.note.clone());
        doc_comment(out, "    ", &docs);
        let _ = writeln!(out, "    {} {}{{}};", crossing.cpp_type, name_of(field));
    }
    let set: Vec<(String, &str)> = fields
        .iter()
        .map(|each| (name_of(each.field), each.crossing.cpp_type.as_str()))
        .collect();
    super::setters(out, name, &set);
    let _ = writeln!(
        out,
        "\n    /// Its item. Throws `InvalidArgumentError` if a required field is unset, or\n    \
         /// `InvalidRequestError` if the fields cannot go together.\n    \
         [[nodiscard]] Item to_item() const;\n    \
         /// The same, where an item is asked for: a field of a request, a call. From 2.0.0 on.\n    \
         [[nodiscard]] operator Item() const {{ return to_item(); }}\n    \
         /// What an item says. Throws `InvalidArgumentError`, naming it, if it is another\n    \
         /// structure, lacks a required field or has one this one has no place for.\n    \
         [[nodiscard]] static {name} from_item(const Item& item);\n    \
         /// Overwrites its secrets with zeros.\n    \
         void wipe() noexcept;\n}};"
    );
    Ok(())
}

/// A member with the name C has, which C++ can have too.
pub(super) fn name_of(field: &ffi::Field) -> String {
    member(&field.c_name()).to_string()
}

pub(super) fn source(types: &[Type], names: &Names) -> Result<String, String> {
    let mut out = format!(
        "{NOTICE}\n\n\
         #include \"kmipkit/generated/types.hpp\"\n\
         #include \"detail/arena.hpp\"\n\
         #include \"detail/convert.hpp\"\n\n\
         #include \"kmipkit.h\"\n\n\
         namespace kmipkit::detail {{\n\
         namespace {{\n\n"
    );
    let types = ffi::in_order(types);
    for each in &types {
        let (name, snake) = (&each.payload.name, &each.snake);
        let _ = writeln!(
            out,
            "kmip_{snake}* to_c(const types::{name}& value, Arena& arena);\n\
             types::{name} from_c(const kmip_{snake}& c);"
        );
    }
    out.push_str(LISTS);
    for each in &types {
        let (name, snake) = (&each.payload.name, &each.snake);
        let fields = type_fields(each, names)?;
        let _ = writeln!(
            out,
            "\nkmip_{snake}* to_c(const types::{name}& value, Arena& arena) {{\n    \
             auto* c = arena.alloc<kmip_{snake}>();\n    \
             c->size = sizeof(*c);"
        );
        for TypeField { field, crossing } in &fields {
            let put = crossing.put.replace("{f}", &field.c_name());
            let put = put.replace("{v}", &format!("value.{}", name_of(field)));
            let _ = writeln!(out, "    c->{} = {put};", field.c_name());
        }
        let _ = writeln!(
            out,
            "    return c;\n}}\n\n\
             types::{name} from_c(const kmip_{snake}& c) {{\n    \
             types::{name} value{{}};"
        );
        for TypeField { field, crossing } in &fields {
            let get = crossing
                .get
                .replace("{c}", &format!("c.{}", field.c_name()));
            let _ = writeln!(out, "    value.{} = {get};", name_of(field));
        }
        out.push_str("    return value;\n}\n");
    }
    out.push_str("\n} // namespace\n} // namespace kmipkit::detail\n");
    for (space, by_hand) in [("kmipkit", true), ("kmipkit::types", false)] {
        let _ = writeln!(out, "\nnamespace {space} {{");
        for each in types
            .iter()
            .filter(|each| (each.payload.name == BY_HAND) == by_hand)
        {
            members(&mut out, each, &type_fields(each, names)?);
        }
        let _ = writeln!(out, "\n}} // namespace {space}");
    }
    Ok(out)
}

/// The members of a type. The `to_item` of the one written by hand uses the
/// function C has for it.
fn members(out: &mut String, each: &Type, fields: &[TypeField<'_>]) {
    let name = &each.payload.name;
    let number = format!("KMIP_TYPE_{}", each.snake.to_uppercase());
    if name == BY_HAND {
        let _ = writeln!(
            out,
            "\nItem {name}::to_item() const {{\n    \
             detail::Arena arena;\n    \
             return detail::owned_item(\n        \
             kmip_item_{snake}(detail::to_c(*this, arena)), \"the {title}\");\n}}",
            snake = each.snake,
            title = each
                .snake
                .split('_')
                .map(capital)
                .collect::<Vec<_>>()
                .join(" "),
        );
    } else {
        let _ = writeln!(
            out,
            "\nItem {name}::to_item() const {{\n    \
             return detail::type_to_item({number}, *this);\n}}"
        );
    }
    let _ = writeln!(
        out,
        "\n{name} {name}::from_item(const Item& item) {{\n    \
         return detail::type_from_item<kmip_{}>({number}, item);\n}}\n\n\
         void {name}::wipe() noexcept {{",
        each.snake
    );
    super::wipe_members(
        out,
        fields
            .iter()
            .map(|each| (name_of(each.field), each.crossing.wipe)),
    );
    out.push_str("}\n");
}

fn capital(word: &str) -> String {
    let (first, rest) = word.split_at(1);
    format!("{}{rest}", first.to_uppercase())
}

const LISTS: &str = r#"
template <typename List, typename T>
List list_to_c(const std::vector<T>& values, Arena& arena) {
    using Raw = decltype(to_c(values.front(), arena));
    auto* items = arena.alloc_array<const std::remove_pointer_t<Raw>*>(values.size());
    for (std::size_t i = 0; i < values.size(); ++i) {
        items[i] = to_c(values[i], arena);
    }
    List list{};
    list.items = items;
    list.count = values.size();
    return list;
}

template <typename List>
auto list_from_c(const List& list) {
    std::vector<decltype(from_c(**list.items))> values;
    values.reserve(list.count);
    for (std::size_t i = 0; i < list.count; ++i) {
        values.push_back(from_c(*list.items[i]));
    }
    return values;
}

template <typename T>
Item type_to_item(std::uint32_t type, const T& value) {
    Arena arena;
    const auto* c = to_c(value, arena);
    kmip_item* made = nullptr;
    kmip_error* error = nullptr;
    check(kmip_type_to_item(type, c, &made, &error), &error);
    return owned_item(made, "the item");
}

template <typename C>
auto type_from_item(std::uint32_t type, const Item& item) {
    struct Filled {
        std::uint32_t type;
        decltype(&::kmip_type_free) release;
        C c{};
        ~Filled() { release(type, &c); }
    };
    const ItemPtr given = to_c_item(item);
    Filled filled{type, kmip_type_free};
    filled.c.size = sizeof(C);
    kmip_error* error = nullptr;
    check(kmip_type_from_item(type, given.get(), &filled.c, &error), &error);
    return from_c(filled.c);
}
"#;

/// What the C names of the types are called in C++, for the texts of the library.
pub(super) fn c_names(types: &[Type]) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    for each in ffi::in_order(types) {
        let (snake, name) = (&each.snake, &each.payload.name);
        let class = format!("types::{name}");
        names.insert(format!("kmip_{snake}_to_item"), format!("{class}::to_item"));
        names.insert(
            format!("kmip_{snake}_from_item"),
            format!("{class}::from_item"),
        );
        names.insert(format!("kmip_{snake}"), class);
    }
    names
}

/// What the test of the types needs to go over them, as C++ cannot by itself.
pub(super) fn test_header(types: &[Type]) -> String {
    let types = ffi::in_order(types);
    let mut out = format!(
        "{NOTICE}\n\n\
         #pragma once\n\n\
         #include <stdexcept>\n\
         #include <string_view>\n\n\
         #include <kmipkit/kmipkit.hpp>\n\n\
         namespace kmipkit::test {{\n"
    );
    for each in &types {
        let _ = writeln!(
            out,
            "\ntemplate <typename Visit>\n\
             void each_field(types::{}& value, Visit&& visit) {{",
            each.payload.name
        );
        for field in &each.payload.fields {
            let _ = writeln!(
                out,
                "    visit(\"{}\", value.{});",
                field.name,
                name_of(field)
            );
        }
        out.push_str("}\n");
    }
    out.push_str("\n// The same value, given by the method of each member in a chain.\n");
    for each in &types {
        let name = &each.payload.name;
        let _ = write!(
            out,
            "inline types::{name} by_methods(const types::{name}& from) {{\n    \
             types::{name} made{{}};\n    made"
        );
        for field in &each.payload.fields {
            let member = name_of(field);
            let _ = write!(out, "\n        .with_{member}(from.{member})");
        }
        out.push_str(";\n    return made;\n}\n");
    }
    out.push_str(
        "\n/// Calls `use` with an empty value of the type named.\n\
         template <typename Use>\n\
         void with_type(std::string_view name, Use&& use) {\n",
    );
    for each in &types {
        let name = &each.payload.name;
        let _ = writeln!(
            out,
            "    if (name == \"{name}\") return use(types::{name}{{}});"
        );
    }
    out.push_str(
        "    throw std::runtime_error(\"no type \" + std::string(name));\n}\n\n} // namespace kmipkit::test\n",
    );
    out
}
