//! Generates `kmipkit.h`, the header of the C ABI, from the Rust source of
//! `crates/kmipkit-ffi`: every `extern "C"` function, `repr(C)` structure and
//! `KMIP_*` constant, with its documentation. The header cannot say
//! something the library does not do, because nobody writes it.
//!
//! What is read is Rust as `rustfmt` leaves it, and only the few shapes the
//! crate uses; anything else is an error, not a guess.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// The generated file.
pub const HEADER: &str = "crates/kmipkit-ffi/include/kmipkit.h";

const SOURCE: &str = "crates/kmipkit-ffi/src";

/// The modules, in the order their declarations are written. Those of
/// `AFTER_OPERATIONS` need the structures of the operations, so the header
/// that declares them is included before the first of them.
const MODULES: [&str; 17] = [
    "memory",
    "convert",
    "status",
    "logs",
    "item",
    "structures",
    "types",
    "parameters",
    "attributes",
    "client",
    "operations",
    "parts",
    "purge",
    "kem",
    "rotate",
    "batch",
    "aio",
];
const AFTER_OPERATIONS: [&str; 16] = [
    "serve",
    "shortcuts",
    "encoded",
    "daily",
    "seeds",
    "wait",
    "detect",
    "envelope",
    "blind_index",
    "jws",
    "signing",
    "byok",
    "tape",
    "transfer",
    "probe",
    "relay",
];

/// The modules a library built without a feature does not have: the module,
/// the feature and what a program defines to leave its declarations out.
pub const OPTIONAL: [(&str, &str, &str); 2] = [
    ("aio", "async", "KMIP_NO_ASYNC"),
    ("probe", "probe", "KMIP_NO_PROBE"),
];

/// The lists the structures use: the element in Rust, the name in C and the
/// element in C.
const LISTS: [(&str, &str, &str); 11] = [
    ("u32", "kmip_u32_list", "uint32_t"),
    ("*const c_char", "kmip_text_list", "const char *"),
    ("kmip_bytes", "kmip_bytes_list", "kmip_bytes"),
    ("kmip_id", "kmip_id_list", "kmip_id"),
    ("*const kmip_item", "kmip_item_list", "const kmip_item *"),
    ("kmip_vendor", "kmip_vendor_list", "kmip_vendor"),
    ("kmip_done", "kmip_done_list", "kmip_done"),
    ("kmip_left", "kmip_left_list", "kmip_left"),
    ("kmip_purge_link", "kmip_purge_link_list", "kmip_purge_link"),
    (
        "kmip_key_problem",
        "kmip_key_problem_list",
        "kmip_key_problem",
    ),
    ("*const Ttlv", "kmip_item_list", "const kmip_item *"),
];

/// The feature whose declarations start at this line of the header, if one
/// does: `#ifndef KMIP_NO_ASYNC`.
pub fn feature_of(line: &str) -> Option<&'static str> {
    let without = line.strip_prefix("#ifndef ")?;
    OPTIONAL
        .iter()
        .find(|(_, _, defined)| *defined == without.trim())
        .map(|(_, feature, _)| *feature)
}

enum Item {
    Constant {
        name: String,
        value: String,
    },
    Opaque(String),
    Alias {
        name: String,
        target: String,
    },
    Structure {
        name: String,
        fields: Vec<(Vec<String>, String, String)>,
    },
    Function {
        name: String,
        arguments: Vec<(String, String)>,
        returns: Option<String>,
    },
}

struct Documented {
    docs: Vec<String>,
    item: Item,
}

/// The text of the header.
pub fn generate(root: &Path) -> Result<String, String> {
    let read = |name: &str| {
        let path = root.join(SOURCE).join(name);
        fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let mut out = read("preamble.h")?;
    out.push('\n');
    statuses(&mut out, root)?;

    let mut modules = Vec::new();
    for module in MODULES.iter().chain(&AFTER_OPERATIONS) {
        let source = read(&format!("{module}.rs"))?;
        let items = items(&source).map_err(|e| format!("{module}.rs: {e}"))?;
        modules.push((*module, items));
    }

    out.push_str("/* ---- The objects C only sees pointers to ---- */\n\n");
    for (module, items) in &modules {
        let optional = OPTIONAL.iter().find(|(name, _, _)| name == module);
        if let Some((_, _, without)) = optional {
            let _ = writeln!(out, "#ifndef {without}\n");
        }
        for documented in items {
            if let Item::Opaque(name) = &documented.item {
                comment(&mut out, "", &documented.docs);
                let _ = writeln!(out, "typedef struct {name} {name};\n");
            }
        }
        if let Some((_, _, without)) = optional {
            let _ = writeln!(out, "#endif /* {without} */\n");
        }
    }
    list(&mut out, "u32");
    list(&mut out, "*const c_char");
    list(&mut out, "*const kmip_item");

    for (module, items) in &modules {
        if AFTER_OPERATIONS.first() == Some(module) {
            out.push_str(
                "#ifdef __cplusplus\n}\n#endif\n\n\
                 #include \"kmipkit_operations.h\"\n\n\
                 #ifdef __cplusplus\nextern \"C\" {\n#endif\n\n",
            );
        }
        let _ = writeln!(out, "/* ---- {module} ---- */\n");
        let optional = OPTIONAL.iter().find(|(name, _, _)| name == module);
        if let Some((_, feature, without)) = optional {
            let _ = writeln!(
                out,
                "/* Not in a library built without its feature `{feature}`. */\n#ifndef {without}\n"
            );
        }
        for documented in items {
            write(&mut out, documented)?;
        }
        if let Some((_, _, without)) = optional {
            let _ = writeln!(out, "#endif /* {without} */\n");
        }
    }
    out.push_str("#ifdef __cplusplus\n}\n#endif\n\n#endif /* KMIPKIT_H */\n");
    Ok(out)
}

/// What the documentation of the kinds of error calls by its Rust name, and
/// what the header calls it.
const STATUS_NAMES_IN_C: [(&str, &str); 11] = [
    (
        "[`ClientBuilder::retry`](super::ClientBuilder::retry)",
        "`kmip_options.retry`",
    ),
    (
        "[`ClientBuilder::timeout`](super::ClientBuilder::timeout)",
        "`kmip_options.timeout_ms`",
    ),
    ("[`Error::Server`]", "the `kmip_error`"),
    ("`Error::Server`", "the `kmip_error`"),
    ("`Error::Pending`", "`kmip_error_correlation_value`"),
    (" (`Error::NotPerformed`)", ""),
    (" ([`Error::NotPerformed`])", ""),
    ("`Listener::close`", "`kmip_listener_close`"),
    ("`accept` waited", "`kmip_listener_accept` waited"),
    (
        "[`ClientBuilder::request_hook`](super::ClientBuilder::request_hook)",
        "`kmip_options.request_hook`",
    ),
    (" ([`Error::Refused`])", ""),
];

/// The statuses that are the kinds of error of the library: the numbers of
/// `kmipkit::ErrorKind`, read from where they are declared.
fn statuses(out: &mut String, root: &Path) -> Result<(), String> {
    let path = root.join("crates/kmipkit/src/client/kind.rs");
    let source = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let body = source
        .split_once("pub enum ErrorKind {")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .ok_or("kind.rs: no `pub enum ErrorKind`")?
        .0;
    out.push_str("/* ---- The kinds of error of the library (kmip_status) ---- */\n\n");
    let mut docs = Vec::new();
    for line in body.lines().map(str::trim) {
        if let Some(doc) = line.strip_prefix("///") {
            let mut doc = doc.trim_start().to_string();
            for (rust, c) in STATUS_NAMES_IN_C {
                doc = doc.replace(rust, c);
            }
            docs.push(doc);
        } else if let Some((name, value)) = line.trim_end_matches(',').split_once(" = ") {
            comment(out, "", &std::mem::take(&mut docs));
            let mut constant = String::new();
            for c in name.chars() {
                if c.is_ascii_uppercase() && !constant.is_empty() {
                    constant.push('_');
                }
                constant.push(c.to_ascii_uppercase());
            }
            let _ = writeln!(out, "#define KMIP_STATUS_{constant} {value}u\n");
        } else {
            docs.clear();
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reading the Rust
// ---------------------------------------------------------------------------

fn items(source: &str) -> Result<Vec<Documented>, String> {
    let mut found = Vec::new();
    let mut docs: Vec<String> = Vec::new();
    let mut repr_c = false;
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        if line.starts_with("#[cfg(test)]") {
            // Only tests see the item: it is left out, with its documentation,
            // and what follows it is read as usual.
            skip_item(&mut lines)?;
            docs.clear();
            repr_c = false;
            continue;
        }
        if let Some(doc) = line.strip_prefix("///") {
            docs.push(doc.strip_prefix(' ').unwrap_or(doc).to_string());
            continue;
        }
        if line.starts_with("#[repr(C)]") {
            repr_c = true;
            continue;
        }
        if line.starts_with("#[") {
            continue;
        }
        let item = if let Some(rest) = line.strip_prefix("pub const KMIP_") {
            let (name, value) = rest
                .split_once(": u32 = ")
                .or_else(|| rest.split_once(": u64 = "))
                .or_else(|| rest.split_once(": i64 = "))
                .ok_or_else(|| {
                    format!("`{line}`: a constant of the ABI is a u32, a u64 or an i64")
                })?;
            Some(Item::Constant {
                name: format!("KMIP_{name}"),
                value: value.trim_end_matches(';').to_string(),
            })
        } else if let Some(rest) = line.strip_prefix("pub type ") {
            let mut statement = rest.to_string();
            while !statement.ends_with(';') {
                let more = lines.next().ok_or("an alias that does not end")?;
                statement.push_str(more.trim());
            }
            let statement = statement.replace(",>", ">").replace(",)", ")");
            let (name, target) = statement
                .trim_end_matches(';')
                .split_once('=')
                .ok_or_else(|| format!("`{line}`: not a type alias"))?;
            let (name, target) = (name.trim(), target.trim().to_string());
            Some(
                if target.starts_with("Option<") || (target != "Ttlv" && c_type(&target).is_ok()) {
                    Item::Alias {
                        name: name.to_string(),
                        target,
                    }
                } else {
                    Item::Opaque(name.to_string())
                },
            )
        } else if let Some(rest) = line
            .strip_prefix("pub struct ")
            .or_else(|| line.strip_prefix("pub enum "))
        {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if rest[name.len()..].starts_with('<') {
                None // `kmip_list<T>`: written per element, by name.
            } else if repr_c {
                Some(Item::Structure {
                    fields: fields(&mut lines)?,
                    name,
                })
            } else {
                Some(Item::Opaque(name))
            }
        } else if line.starts_with("pub unsafe extern \"C\" fn ")
            || line.starts_with("pub extern \"C\" fn ")
        {
            let mut signature = line.to_string();
            while !signature.ends_with('{') {
                let more = lines.next().ok_or("a function that does not start")?;
                signature.push_str(more.trim());
            }
            Some(function(&signature.replace(",)", ")"))?)
        } else {
            None
        };
        // What the caller must keep is said once, in the preamble.
        if let Some(safety) = docs.iter().position(|doc| doc == "# Safety") {
            docs.truncate(safety);
            while docs.last().is_some_and(String::is_empty) {
                docs.pop();
            }
        }
        if let Some(item) = item {
            found.push(Documented {
                docs: std::mem::take(&mut docs),
                item,
            });
        }
        docs.clear();
        repr_c = false;
    }
    Ok(found)
}

/// Skips the item after a `#[cfg(test)]`, as rustfmt writes it: its other
/// attributes and documentation, then either one line that ends with `;`,
/// or the lines up to the first one in column 0 that ends with `}` or `;`
/// (the end of a `mod`, `fn`, `impl`, `use {...};`...).
fn skip_item<'a>(lines: &mut impl Iterator<Item = &'a str>) -> Result<(), String> {
    let first = loop {
        match lines.next() {
            Some(line) if line.starts_with("#[") || line.starts_with("///") => {}
            Some(line) => break line,
            None => return Err("`#[cfg(test)]` at the end of a file".into()),
        }
    };
    if first.is_empty() || first.starts_with(char::is_whitespace) || first.starts_with("//") {
        return Err(format!(
            "`#[cfg(test)]` followed by `{first}`: not an item this generator can skip"
        ));
    }
    if first.ends_with(';') {
        return Ok(());
    }
    for line in lines {
        let column_0 = !line.is_empty() && !line.starts_with(char::is_whitespace);
        if column_0 && (line.ends_with('}') || line.ends_with(';')) {
            return Ok(());
        }
    }
    Err(format!(
        "`#[cfg(test)]` before `{first}`, which does not end"
    ))
}

/// The fields of a structure, up to its closing brace.
fn fields<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
) -> Result<Vec<(Vec<String>, String, String)>, String> {
    let mut found = Vec::new();
    let mut docs = Vec::new();
    let mut declaration = String::new();
    for line in lines {
        let line = line.trim();
        if line == "}" && declaration.is_empty() {
            return Ok(found);
        }
        if let Some(doc) = line.strip_prefix("///") {
            docs.push(doc.strip_prefix(' ').unwrap_or(doc).to_string());
            continue;
        }
        declaration.push_str(line);
        let depth = |open, close| {
            declaration.matches(open).count() as i64 - declaration.matches(close).count() as i64
        };
        // `->` has a `>` that closes nothing.
        let angles = depth('<', '>') + declaration.matches("->").count() as i64;
        if !line.ends_with(',') || depth('(', ')') != 0 || angles != 0 {
            continue;
        }
        // The commas rustfmt adds at the end of a broken list.
        let whole = std::mem::take(&mut declaration)
            .replace(",>", ">")
            .replace(",)", ")");
        let (name, rust_type) = whole
            .trim_start_matches("pub ")
            .trim_end_matches(',')
            // Without a space if rustfmt put the type on the next line.
            .split_once(':')
            .map(|(name, rust_type)| (name, rust_type.trim_start()))
            .ok_or_else(|| format!("`{whole}`: not a field"))?;
        found.push((
            std::mem::take(&mut docs),
            name.to_string(),
            rust_type.trim_end_matches(',').to_string(),
        ));
    }
    Err("a structure that does not end".into())
}

fn function(signature: &str) -> Result<Item, String> {
    let rest = signature
        .split_once(" fn ")
        .ok_or_else(|| format!("`{signature}`: not a function"))?
        .1;
    let (name, rest) = rest.split_once('(').ok_or("a function without arguments")?;
    let close = rest.rfind(')').ok_or("a function without arguments")?;
    let returns = rest[close + 1..]
        .trim()
        .trim_end_matches('{')
        .trim()
        .strip_prefix("-> ")
        .map(|returns| returns.trim().to_string());
    let mut arguments = Vec::new();
    for argument in split(&rest[..close]) {
        let (name, rust_type) = argument
            .split_once(": ")
            .ok_or_else(|| format!("`{argument}`: not an argument"))?;
        arguments.push((name.trim().to_string(), rust_type.trim().to_string()));
    }
    Ok(Item::Function {
        name: name.to_string(),
        arguments,
        returns,
    })
}

/// Splits at the commas that are not inside brackets.
fn split(list: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0, 0);
    let bytes = list.as_bytes();
    for (index, c) in list.char_indices() {
        match c {
            '(' | '<' => depth += 1,
            ')' => depth -= 1,
            '>' if index == 0 || bytes[index - 1] != b'-' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&list[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&list[start..]);
    parts
        .into_iter()
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Writing the C
// ---------------------------------------------------------------------------

/// The C type for a Rust type of the ABI.
fn c_type(rust: &str) -> Result<String, String> {
    let plain = match rust {
        "u8" => "uint8_t",
        "u16" => "uint16_t",
        "u32" => "uint32_t",
        "u64" => "uint64_t",
        "i32" => "int32_t",
        "i64" => "int64_t",
        "usize" => "size_t",
        "bool" => "bool",
        "c_char" => "char",
        "c_void" => "void",
        "Ttlv" => "kmip_item",
        _ => "",
    };
    if !plain.is_empty() {
        return Ok(plain.to_string());
    }
    if let Some(element) = rust
        .strip_prefix("kmip_list<")
        .and_then(|rest| rest.strip_suffix('>'))
    {
        let known = LISTS.iter().find(|(rust, _, _)| *rust == element);
        return known
            .map(|(_, name, _)| (*name).to_string())
            .ok_or_else(|| format!("no C name for a list of `{element}`"));
    }
    if let Some(target) = rust.strip_prefix("*const ") {
        let target = c_type(target)?;
        let space = if target.ends_with('*') { "" } else { " " };
        return Ok(if target.ends_with('*') {
            format!("{target}const *")
        } else {
            format!("const {target}{space}*")
        });
    }
    if let Some(target) = rust.strip_prefix("*mut ") {
        let target = c_type(target)?;
        let space = if target.ends_with('*') { "" } else { " " };
        return Ok(format!("{target}{space}*"));
    }
    if rust.starts_with("kmip_") && rust.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Ok(rust.to_string());
    }
    Err(format!(
        "`{rust}` has no C type: the header generator does not know it"
    ))
}

/// `type name`, or for a pointer to a function, `returns (*name)(arguments)`.
fn declarator(rust: &str, name: &str) -> Result<String, String> {
    let Some(function) = rust
        .strip_prefix("Option<unsafe extern \"C\" fn(")
        .and_then(|rest| rest.strip_suffix('>'))
    else {
        let c = c_type(rust)?;
        let space = if c.ends_with('*') { "" } else { " " };
        return Ok(format!("{c}{space}{name}"));
    };
    let close = function.rfind(')').ok_or("a function type without `)`")?;
    let returns = match function[close + 1..].trim().strip_prefix("-> ") {
        Some(returns) => c_type(returns.trim())?,
        None => "void".to_string(),
    };
    let arguments: Vec<String> = split(&function[..close])
        .into_iter()
        .map(c_type)
        .collect::<Result<_, _>>()?;
    let space = if returns.ends_with('*') { "" } else { " " };
    Ok(format!(
        "{returns}{space}(*{name})({})",
        arguments.join(", ")
    ))
}

fn comment(out: &mut String, indent: &str, docs: &[String]) {
    if docs.is_empty() {
        return;
    }
    let _ = writeln!(out, "{indent}/**");
    for doc in docs {
        // Links of rustdoc mean nothing in a header.
        let mut doc = doc.replace("*/", "* /").replace("[`", "`");
        while let Some(start) = doc.find("`](") {
            let end = doc[start..]
                .find(')')
                .map_or(doc.len(), |end| start + end + 1);
            doc.replace_range(start + 1..end, "");
        }
        let doc = doc.replace("`]", "`");
        let _ = writeln!(out, "{indent} * {doc}");
    }
    let _ = writeln!(out, "{indent} */");
    *out = out.replace(" * \n", " *\n");
}

fn list(out: &mut String, element: &str) {
    for (rust, name, c) in LISTS {
        if rust == element {
            let space = if c.ends_with('*') { "" } else { " " };
            let _ = writeln!(
                out,
                "/** Several values in a row. `items` null: none, not even an empty list;\n \
                 * with a `count` that is not 0, the list is refused. */\n\
                 typedef struct {name} {{\n    const {c}{space}*items;\n    size_t count;\n}} {name};\n",
            );
            // `const const char * *` is not what is meant.
            *out = out.replace("const const char **items", "const char *const *items");
            *out = out.replace(
                "const const kmip_item **items",
                "const kmip_item *const *items",
            );
        }
    }
}

/// The structures that start with their size and that only the library
/// makes: no `_INIT` macro for them.
const LENT: [&str; 13] = [
    "kmip_done",
    "kmip_left",
    "kmip_purge_link",
    "kmip_key_problem",
    "kmip_error_values",
    "kmip_vendor_entry",
    "kmip_event",
    "kmip_profile_entry",
    "kmip_probe_finding",
    "kmip_transferred_object",
    "kmip_probe_observation",
    "kmip_probe_object",
    "kmip_probe_lost",
];

fn write(out: &mut String, documented: &Documented) -> Result<(), String> {
    match &documented.item {
        Item::Opaque(_) => {}
        Item::Constant { name, value } => {
            comment(out, "", &documented.docs);
            let _ = match value.as_str() {
                "i64::MIN" => writeln!(out, "#define {name} INT64_MIN\n"),
                "i64::MAX" => writeln!(out, "#define {name} INT64_MAX\n"),
                _ => writeln!(out, "#define {name} {value}u\n"),
            };
        }
        Item::Alias { name, target } => {
            comment(out, "", &documented.docs);
            let _ = writeln!(out, "typedef {};\n", declarator(target, name)?);
        }
        Item::Structure { name, fields } => {
            comment(out, "", &documented.docs);
            let _ = writeln!(out, "typedef struct {name} {{");
            for (docs, field, rust_type) in fields {
                comment(out, "    ", docs);
                let _ = writeln!(out, "    {};", declarator(rust_type, field)?);
            }
            let _ = writeln!(out, "}} {name};\n");
            // A structure the library makes and lends has its size too, so
            // that a program can tell which fields it has; nobody starts one.
            if fields.first().is_some_and(|(_, field, _)| field == "size")
                && !LENT.contains(&name.as_str())
            {
                let _ = writeln!(
                    out,
                    "/** A `{name}` with nothing set. */\n{}",
                    crate::ffi::init_macro(name)
                );
            }
            list(out, name);
        }
        Item::Function {
            name,
            arguments,
            returns,
        } => {
            comment(out, "", &documented.docs);
            let returns = match returns {
                Some(returns) => c_type(returns)?,
                None => "void".to_string(),
            };
            let space = if returns.ends_with('*') { "" } else { " " };
            let mut declared = Vec::new();
            for (argument, rust_type) in arguments {
                declared.push(declarator(rust_type, argument)?);
            }
            let arguments = if declared.is_empty() {
                "void".to_string()
            } else {
                declared.join(", ")
            };
            let one_line = format!("{returns}{space}{name}({arguments});");
            if one_line.len() <= 96 {
                let _ = writeln!(out, "{one_line}\n");
            } else {
                let _ = writeln!(
                    out,
                    "{returns}{space}{name}(\n    {});\n",
                    declared.join(",\n    ")
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_types_become_the_c_types_that_mean_the_same() {
        assert_eq!(c_type("*const c_char").unwrap(), "const char *");
        assert_eq!(c_type("*mut *mut kmip_error").unwrap(), "kmip_error **");
        assert_eq!(c_type("kmip_list<u32>").unwrap(), "kmip_u32_list");
        assert_eq!(c_type("*const kmip_item").unwrap(), "const kmip_item *");
        assert!(c_type("Vec<u8>").is_err());
        assert_eq!(
            declarator(
                "Option<unsafe extern \"C\" fn(*mut c_void, *const u8, usize) -> u32>",
                "f"
            )
            .unwrap(),
            "uint32_t (*f)(void *, const uint8_t *, size_t)"
        );
    }

    #[test]
    fn functions_structures_and_constants_are_found_with_their_documentation() {
        let source = "\
/// A constant.
pub const KMIP_ONE: u32 = 1;

/// A structure.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_pair {
    /// The first.
    pub size: usize,
    pub call: Option<
        unsafe extern \"C\" fn(*mut c_void) -> u32,
    >,
}

/// Does it.
///
/// # Safety
/// Whatever.
#[unsafe(no_mangle)]
pub unsafe extern \"C\" fn kmip_do(
    pair: *const kmip_pair,
) -> kmip_status {
}
";
        let items = items(source).unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[2].docs, ["Does it."]);
        let mut out = String::new();
        for item in &items {
            write(&mut out, item).unwrap();
        }
        assert!(out.contains("#define KMIP_ONE 1u"));
        assert!(out.contains("    uint32_t (*call)(void *);"));
        assert!(out.contains("#define KMIP_PAIR_INIT { .size = sizeof(kmip_pair) }"));
        assert!(out.contains("kmip_status kmip_do(const kmip_pair *pair);"));
    }

    #[test]
    fn items_only_tests_see_are_left_out_and_what_follows_is_read() {
        // As in item.rs when `kmip_object_key_bytes` was dropped: a helper of
        // the tests before a function of the ABI.
        let source = "\
/// For the tests.
#[cfg(test)]
pub(crate) fn every_failure() -> Vec<u32> {
    let pub_extern = \"pub extern \\\"C\\\" fn kmip_not_this()\";
    vec![1]
}

#[cfg(test)]
use std::io;

#[cfg(test)]
#[allow(unused)]
use std::{
    fmt,
    io,
};

/// The function.
#[unsafe(no_mangle)]
pub extern \"C\" fn kmip_after() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    #[unsafe(no_mangle)]
    pub extern \"C\" fn kmip_test_only() -> u32 {
        2
    }
}

/// After the tests.
pub const KMIP_LAST: u32 = 3;
";
        let found = items(source).unwrap();
        let names: Vec<&str> = found
            .iter()
            .map(|documented| match &documented.item {
                Item::Function { name, .. } | Item::Constant { name, .. } => name.as_str(),
                _ => "?",
            })
            .collect();
        assert_eq!(names, ["kmip_after", "KMIP_LAST"]);
        assert_eq!(found[0].docs, ["The function."]);

        assert!(items("#[cfg(test)]\n").is_err());
        assert!(items("#[cfg(test)]\n    indented();\n").is_err());
        assert!(items("#[cfg(test)]\nfn never_ends() {\n    1\n").is_err());
    }
}
