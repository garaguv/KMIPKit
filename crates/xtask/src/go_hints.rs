//! The names of the C ABI and their Go names, for `bindings/go/hints_gen.go`.
//!
//! The C library writes its hints and some of its messages with the names a
//! C program knows (`kmip_locate`, `kmip_client_version`, `kmip_options.encoding`,
//! `KMIP_ENCODING_JSON`). The Go binding shows the Go names instead. This table
//! is how: every identifier of the three headers (functions, the
//! per-operation functions, structures and their fields, constants) whose Go
//! counterpart exists in the binding, found by rules, never listed by hand.
//! What has no Go counterpart is left out, and stays as it is in a hint.
//!
//! The rules:
//! - a per-operation function: `kmip_<op>` → `Client.<Op>`, `<Op>` the
//!   operation's name in the specification as Go writes it
//!   (`kmip_mac_verify` → `Client.MACVerify`),
//!   `kmip_async_<op>` → `AsyncPool.<Op>`, `kmip_batch_add_<op>` → `Batch.Add`,
//!   `kmip_batch_get_<op>` → `BatchResults.Err`;
//! - a structure `kmip_x` → the Go type `X` (or `XOptions`), whatever the
//!   case of its letters (`kmip_mac_request` → `MACRequest`), if it exists, and
//!   its field `f` → `X.F` (a field `f_ms` → `X.F`, a `time.Duration` in Go)
//!   if the Go structure has it; a field with a `_` in its name is also
//!   translated alone when every structure that has it agrees: as
//!   `Owner.F` when one Go structure declares it (`maximum_items` →
//!   `LocateRequest.MaximumItems`, `unread_attributes` →
//!   `ResponseInfo.UnreadAttributes`, which every response embeds), else
//!   as `F`;
//! - a function `kmip_x_m` of a structure `kmip_x` → the method `X.M`
//!   (`_new` → `NewX`, `_free` → `X.Close`, `_add_item` → `X.Add` if there
//!   is no `X.AddItem`), a function `kmip_f` → the Go
//!   function `F`, or else the one exported Go function that calls it;
//! - a constant `KMIP_A_B` → the one Go constant whose name is the same
//!   letters (`KMIP_ENCODING_JSON` → `EncodingJSON`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// What the Go sources declare.
#[derive(Default)]
struct Go {
    /// `Client.Version`, `Connect`...
    functions: BTreeSet<String>,
    /// The Go structures (a C structure is one of them, never a number).
    structs: BTreeSet<String>,
    /// Go structure → its exported fields.
    fields: BTreeMap<String, BTreeSet<String>>,
    constants: BTreeSet<String>,
    /// C function → the exported Go functions that call it.
    callers: BTreeMap<String, BTreeSet<String>>,
    /// Function of `shim.c` → the functions of the library it calls: a Go
    /// function that calls the first is a caller of the second.
    wrapped: BTreeMap<String, BTreeSet<String>>,
}

fn exported(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
}

fn identifier_at(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

impl Go {
    fn read(sources: &[String], shim: &str) -> Go {
        let mut go = Go::default();
        go.read_shim(shim);
        for source in sources {
            go.read_one(source);
        }
        go
    }

    /// What each function of `shim.c` calls. A definition starts a line
    /// with its type and has the name before the parenthesis; its body is
    /// indented.
    fn read_shim(&mut self, shim: &str) {
        let mut wrapper: Option<String> = None;
        for line in shim.lines() {
            if !line.starts_with([' ', '\t', '}', '{', '#', '/']) {
                wrapper = line
                    .find("kmipkit_go_")
                    .map(|at| identifier_at(&line[at..]).to_string());
                continue;
            }
            let Some(wrapper) = &wrapper else { continue };
            let mut rest = line;
            while let Some(at) = rest.find("kmip_") {
                let name = identifier_at(&rest[at..]);
                let whole = !rest[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
                if whole && rest[at + name.len()..].starts_with('(') {
                    self.wrapped
                        .entry(wrapper.clone())
                        .or_default()
                        .insert(name.to_string());
                }
                rest = &rest[at + name.len()..];
            }
        }
    }

    fn read_one(&mut self, source: &str) {
        let mut function: Option<String> = None;
        let mut structure: Option<String> = None;
        let mut in_constants = false;
        for line in source.lines() {
            if let Some(rest) = line.strip_prefix("func ") {
                function = Self::function_name(rest);
                if let Some(name) = &function {
                    self.functions.insert(name.clone());
                }
                continue;
            }
            if line == "}" {
                structure = None;
                function = None;
            }
            if line == ")" {
                in_constants = false;
            }
            if let Some(rest) = line.strip_prefix("type ") {
                let name = identifier_at(rest);
                if exported(name) && rest[name.len()..].trim_start().starts_with("struct {") {
                    self.structs.insert(name.to_string());
                    if !rest.trim_end().ends_with('}') {
                        structure = Some(name.to_string());
                    }
                }
                continue;
            }
            if line.starts_with("const (") {
                in_constants = true;
                continue;
            }
            if let Some(rest) = line.strip_prefix("const ") {
                let name = identifier_at(rest);
                if exported(name) {
                    self.constants.insert(name.to_string());
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix('\t') {
                if in_constants && !rest.starts_with(['\t', '/']) {
                    let name = identifier_at(rest);
                    if exported(name) {
                        self.constants.insert(name.to_string());
                    }
                }
                if let Some(owner) = &structure
                    && !rest.starts_with(['\t', '/'])
                {
                    let declared = rest.split_once([' ', '\t']);
                    for name in declared.map_or(rest, |(names, _)| names).split(", ") {
                        let name = identifier_at(name.trim());
                        if exported(name) {
                            self.fields
                                .entry(owner.clone())
                                .or_default()
                                .insert(name.to_string());
                        }
                    }
                }
            }
            if let Some(caller) = &function {
                let mut rest = line;
                while let Some(at) = rest.find("C.kmip_") {
                    let name = identifier_at(&rest[at + 2..]);
                    self.callers
                        .entry(name.to_string())
                        .or_default()
                        .insert(caller.clone());
                    rest = &rest[at + 2 + name.len()..];
                }
                let mut rest = line;
                while let Some(at) = rest.find("C.kmipkit_go_") {
                    let name = identifier_at(&rest[at + 2..]);
                    for wrapped in self.wrapped.get(name).into_iter().flatten() {
                        self.callers
                            .entry(wrapped.clone())
                            .or_default()
                            .insert(caller.clone());
                    }
                    rest = &rest[at + 2 + name.len()..];
                }
            }
        }
    }

    /// `(c *Client) Version() Version {` → `Client.Version`; `Connect(...` →
    /// `Connect`; `None` for what is not exported.
    fn function_name(rest: &str) -> Option<String> {
        let (receiver, rest) = match rest.strip_prefix('(') {
            Some(inside) => {
                let (receiver, rest) = inside.split_once(')')?;
                let typ = receiver.split_whitespace().last()?.trim_start_matches('*');
                (Some(identifier_at(typ).to_string()), rest.trim_start())
            }
            None => (None, rest),
        };
        let name = identifier_at(rest);
        if !exported(name) {
            return None;
        }
        match receiver {
            Some(typ) if exported(&typ) => Some(format!("{typ}.{name}")),
            Some(_) => None,
            None => Some(name.to_string()),
        }
    }

    /// The field of the structure, itself or in a structure it embeds
    /// (every response embeds ResponseInfo), whose name has the letters of
    /// `field` whatever their case (`HttpsPath` finds `HTTPSPath`).
    fn field(&self, structure: &str, field: &str) -> Option<String> {
        let fields = self.fields.get(structure)?;
        let same = |name: &&String| name.eq_ignore_ascii_case(field);
        fields.iter().find(same).cloned().or_else(|| {
            fields
                .iter()
                .filter_map(|embedded| self.fields.get(embedded))
                .find_map(|inner| inner.iter().find(same).cloned())
        })
    }

    /// The Go structure that declares the field `field` of `structure`:
    /// itself, or the structure it embeds that has it.
    fn owner(&self, structure: &str, field: &str) -> Option<String> {
        let fields = self.fields.get(structure)?;
        if fields.contains(field) {
            return Some(structure.to_string());
        }
        fields
            .iter()
            .find(|embedded| {
                self.fields
                    .get(*embedded)
                    .is_some_and(|inner| inner.contains(field))
            })
            .cloned()
    }

    /// The function whose name has the letters of `name` whatever their case.
    fn function(&self, name: &str) -> Option<String> {
        self.functions
            .iter()
            .find(|function| function.eq_ignore_ascii_case(name))
            .cloned()
    }
}

/// `unique_identifier` → `UniqueIdentifier`.
fn camel(snake: &str) -> String {
    super::field_name(snake)
}

/// What the headers declare.
struct C {
    functions: BTreeSet<String>,
    /// Structure → its fields.
    structures: BTreeMap<String, Vec<String>>,
    constants: BTreeSet<String>,
}

impl C {
    fn read(header: &str, constants: &str) -> C {
        let mut c = C {
            functions: BTreeSet::new(),
            structures: BTreeMap::new(),
            constants: BTreeSet::new(),
        };
        let mut structure: Option<String> = None;
        let mut depth = 0usize;
        for line in header.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("typedef struct ") {
                let name = identifier_at(rest).to_string();
                if rest.trim_end().ends_with('{') {
                    structure = Some(name.clone());
                    depth = 1;
                }
                c.structures.entry(name).or_default();
                continue;
            }
            if let Some(owner) = structure.clone() {
                depth += trimmed.matches('{').count();
                depth -= trimmed.matches('}').count().min(depth);
                if depth == 0 {
                    structure = None;
                } else if depth == 1 && trimmed.ends_with(';') && !trimmed.starts_with(['*', '/']) {
                    let declaration = trimmed.trim_end_matches(';');
                    let name = match declaration.split_once("(*") {
                        Some((_, rest)) => identifier_at(rest),
                        None => {
                            let last = declaration.split_whitespace().last().unwrap_or("");
                            identifier_at(last.trim_start_matches('*'))
                        }
                    };
                    if !name.is_empty() {
                        c.structures
                            .get_mut(&owner)
                            .expect("inserted above")
                            .push(name.to_string());
                    }
                }
                continue;
            }
            // A declaration: the identifier right before `(`.
            if !line.starts_with([' ', '\t', '*', '/', '#'])
                && let Some(at) = line.find("kmip_")
                && let Some(open) = line[at..].find('(')
            {
                let candidate = line[at..at + open].rsplit([' ', '*']).next().unwrap_or("");
                if candidate.starts_with("kmip_")
                    && candidate
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    c.functions.insert(candidate.to_string());
                }
            }
        }
        for text in [header, constants] {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("#define KMIP_") {
                    let name = identifier_at(rest);
                    // Macros with arguments and the guards are not names
                    // a hint uses.
                    if !rest[name.len()..].starts_with('(') && !name.ends_with("_H") {
                        c.constants.insert(format!("KMIP_{name}"));
                    }
                }
            }
        }
        c
    }
}

/// The table, as Go source.
pub(super) fn file(
    notice: &str,
    headers: &str,
    constants: &str,
    methods: &BTreeMap<String, String>,
    go_sources: &[String],
    shim: &str,
    products: &[(String, Vec<String>)],
) -> String {
    let go = Go::read(go_sources, shim);
    let c = C::read(headers, constants);
    let mut table: BTreeMap<String, String> = BTreeMap::new();

    // The per-operation functions of kmipkit_operations.h, by the Go names
    // of the operations (`kmip_mac_verify` is `Client.MACVerify`).
    for (snake, method) in methods {
        table.insert(format!("kmip_{snake}"), format!("Client.{method}"));
        table.insert(format!("kmip_async_{snake}"), format!("AsyncPool.{method}"));
        table.insert(format!("kmip_batch_add_{snake}"), "Batch.Add".into());
        table.insert(format!("kmip_batch_get_{snake}"), "BatchResults.Err".into());
    }

    // `Go` and `SendWith` share what calls it, which is not exported.
    table.insert("kmip_async_send_with".into(), "AsyncPool.Go".into());
    // What an error knows and what a vendor adds are read all at once; the
    // rest shim.c calls.
    for (function, name) in [
        ("kmip_listener_address", "Listener.Address"),
        ("kmip_listener_incoming", "Listener.Incoming"),
        ("kmip_incoming_peer", "Incoming.Peer"),
        ("kmip_incoming_read_exactly", "Incoming.ReadExactly"),
        ("kmip_incoming_handshake", "Incoming.Handshake"),
        ("kmip_incoming_free", "Incoming.Close"),
        ("kmip_error_get_values", "Error.Values"),
        ("kmip_message_length", "MessageLength"),
        ("kmip_pool_send_with", "Pool.SendWith"),
        ("kmip_async_exchange", "AsyncPool.GoExchange"),
        ("kmip_async_pool_acquire", "AsyncPool.Acquire"),
        ("kmip_async_client_pool", "AsyncClient"),
        ("kmip_async_client_free", "AsyncClient.Close"),
        ("kmip_vendor_load_file", "LoadVendor"),
        ("kmip_vendor_load_text", "ParseVendor"),
        ("kmip_vendor_validate", "ValidateVendor"),
        ("kmip_error_problem_at", "Error.Problems"),
        ("kmip_settings_naming", "Settings.Naming"),
        ("kmip_vendor_tag_count", "VendorTags"),
        ("kmip_vendor_tag_at", "VendorTags"),
        ("kmip_vendor_value_count", "VendorValues"),
        ("kmip_vendor_value_at", "VendorValues"),
    ] {
        table.insert(function.into(), name.into());
    }
    // What TLS agreed on is read all at once.
    table.insert(
        "kmip_async_pool_copy_tls_details".into(),
        "AsyncPool.TLSDetails".into(),
    );
    table.insert("kmip_async_pool_cancel".into(), "Pending.Cancel".into());

    // Structures and their fields.
    let mut types: BTreeMap<&str, String> = BTreeMap::new();
    for structure in c.structures.keys() {
        let base = camel(structure.trim_start_matches("kmip_"));
        // Whatever the case of its letters: `kmip_mac_request` is
        // `MACRequest`.
        let go_type = [base.clone(), format!("{base}Options")]
            .into_iter()
            .find_map(|name| {
                go.structs
                    .iter()
                    .find(|go_name| go_name.eq_ignore_ascii_case(&name))
                    .cloned()
            });
        if let Some(go_type) = go_type {
            table.insert(structure.clone(), go_type.clone());
            types.insert(structure, go_type);
        }
    }
    // The profile of `kmip_options` is two texts in C, the product and its
    // version, and one field in Go (`Options.Profile`, a `*Profile` that
    // `FindProfile` makes).
    if go.field("Options", "Profile").is_some() {
        for field in ["profile_product", "profile_version"] {
            if c.structures
                .get("kmip_options")
                .is_some_and(|fields| fields.iter().any(|f| f == field))
            {
                table.insert(format!("kmip_options.{field}"), "Options.Profile".into());
            }
        }
    }
    // A field alone: its name, and the Go structures that declare it.
    let mut alone: BTreeMap<&str, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for (structure, go_type) in &types {
        for field in &c.structures[*structure] {
            let found = [field.as_str(), field.trim_end_matches("_ms")]
                .into_iter()
                .find_map(|name| go.field(go_type, &camel(name)));
            if let Some(name) = found {
                table.insert(format!("{structure}.{field}"), format!("{go_type}.{name}"));
                if field.contains('_') {
                    let (names, owners) = alone.entry(field).or_default();
                    owners.extend(go.owner(go_type, &name));
                    names.insert(name);
                }
            }
        }
    }
    for (field, (names, owners)) in alone {
        if names.len() == 1 && !table.contains_key(field) {
            let name = names.into_iter().next().expect("one");
            let go_name = match owners.len() {
                1 => format!("{}.{name}", owners.into_iter().next().expect("one")),
                _ => name,
            };
            table.insert(field.to_string(), go_name);
        }
    }

    // The functions of kmipkit.h.
    let mut prefixes: Vec<(&str, &String)> = types.iter().map(|(c, go)| (*c, go)).collect();
    prefixes.sort_by_key(|(c, _)| std::cmp::Reverse(c.len()));
    for function in &c.functions {
        if table.contains_key(function) {
            continue;
        }
        let mut candidates = Vec::new();
        for (structure, go_type) in &prefixes {
            if let Some(method) = function
                .strip_prefix(*structure)
                .and_then(|rest| rest.strip_prefix('_'))
            {
                candidates.push(match method {
                    "new" => format!("New{go_type}"),
                    "free" => format!("{go_type}.Close"),
                    _ => format!("{go_type}.{}", camel(method)),
                });
                // What adds an item is the plain adder: Go's items need no
                // word for what they are (`kmip_attributes_add_item` is
                // `Attributes.Add`).
                if let Some(adder) = method.strip_suffix("_item") {
                    candidates.push(format!("{go_type}.{}", camel(adder)));
                }
            }
        }
        // A function of the client before a function of the package of the
        // same name: `kmip_send` is `Client.Send`, not the `Send` of a
        // request hook's verdict.
        let plain = camel(function.trim_start_matches("kmip_"));
        candidates.push(format!("Client.{plain}"));
        candidates.push(plain);
        let found = candidates
            .into_iter()
            .find_map(|name| go.function(&name))
            .or_else(|| {
                let callers = go.callers.get(function)?;
                (callers.len() == 1).then(|| callers.iter().next().expect("one").clone())
            });
        if let Some(name) = found {
            table.insert(function.clone(), name);
        }
    }

    // Constants.
    let mut by_letters: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for name in &go.constants {
        by_letters
            .entry(name.to_lowercase())
            .or_default()
            .push(name);
    }
    for constant in &c.constants {
        let letters = constant["KMIP_".len()..].replace('_', "").to_lowercase();
        if let Some([name]) = by_letters.get(&letters).map(Vec::as_slice) {
            table.insert(constant.clone(), (*name).clone());
        }
    }

    // The package of each product: its constants, the structures written by
    // hand in it, and the `Item` that makes one
    // (`kmip_item_cosmian_certificate_attributes`).
    for (module, sources) in products {
        let go = Go::read(sources, "");
        let prefix = format!("KMIP_{}_", module.to_ascii_uppercase());
        for constant in c.constants.iter().filter(|c| c.starts_with(&prefix)) {
            let letters = constant[prefix.len()..].replace('_', "");
            if let Some(name) = go
                .constants
                .iter()
                .find(|name| name.eq_ignore_ascii_case(&letters))
            {
                table.insert(constant.clone(), format!("{module}.{name}"));
            }
        }
        for (structure, fields) in &c.structures {
            let Some(rest) = structure.strip_prefix(&format!("kmip_{module}_")) else {
                continue;
            };
            let Some(go_type) = go
                .structs
                .iter()
                .find(|name| name.eq_ignore_ascii_case(&camel(rest)))
            else {
                continue;
            };
            let whole = format!("{module}.{go_type}");
            table.insert(structure.clone(), whole.clone());
            table.insert(
                format!("kmip_item_{module}_{rest}"),
                format!("{whole}.Item"),
            );
            for field in fields {
                if let Some(name) = go.field(go_type, &camel(field)) {
                    table.insert(format!("{structure}.{field}"), format!("{whole}.{name}"));
                    if field.contains('_') {
                        table
                            .entry(field.clone())
                            .or_insert_with(|| format!("{whole}.{name}"));
                    }
                }
            }
        }
    }

    let mut out = format!(
        "{notice}\n\n\
         package kmipkit\n\n\
         // goNames are the identifiers of the C ABI and their Go names, for the\n\
         // hints and messages of the library: crates/xtask/src/go_hints.rs says\n\
         // how each is found. An identifier of the ABI that is not here has no Go\n\
         // counterpart and is shown as it is.\n\
         var goNames = func() map[string]string {{\n\
         \tnames := make(map[string]string, len(goNamesTable))\n\
         \tfor _, pair := range goNamesTable {{\n\
         \t\tnames[pair[0]] = pair[1]\n\
         \t}}\n\
         \treturn names\n\
         }}()\n\n\
         var goNamesTable = [...][2]string{{\n"
    );
    for (c_name, go_name) in &table {
        let _ = writeln!(out, "\t{{{c_name:?}, {go_name:?}}},");
    }
    out.push_str("}\n");
    out
}
