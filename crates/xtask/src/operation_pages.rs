//! The pages of the operations: one for each operation in each language
//! (`docs/<language>/operations/<operation>.md`).
//!
//! The examples of a page are written by hand, in the page. Everything else
//! is the same in every language but for the names, and is written here
//! between two comments:
//!
//! ```text
//! <!-- generated: about -->
//! ...
//! <!-- /generated -->
//! ```
//!
//! What an operation is for and what can go wrong come from
//! `docs/operations.yaml`; the KMIP versions, from `spec/`; the fields, their
//! types and what each is, from the sources `cargo xtask ffi`, `java`,
//! `python`, `go` and `node` generate, which are what a program is compiled against.
//! The index of each language (`docs/<language>/operations.md`) and its part
//! of the sidebar (`docs/website/SUMMARY.md`) are written too.
//!
//! An operation without a page gets one with its examples to be written
//! ([`TO_WRITE`]); `--check` fails while one is left so. The examples are
//! compiled by the tests of each language, as every block of its guide.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use saphyr_parser::{Event, Parser};

use crate::codegen::Spec;
use crate::ffi::{self, Operation, Payload};
use crate::{VERSIONS, cpp, go, ident, java, node, python};

const TEXTS: &str = "docs/operations.yaml";
const SUMMARY: &str = "docs/website/SUMMARY.md";

/// What a new page has where its examples go.
const TO_WRITE: &str = "(to be written)";

/// The group of `operations.yaml` whose operations a server sends and the
/// client answers. Their pages are in `operations/server/`.
const SERVER: &str = "Sent by the server";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Language {
    Rust,
    C,
    Java,
    CSharp,
    Cpp,
    Python,
    Go,
    Node,
}

const LANGUAGES: [Language; 8] = [
    Language::Rust,
    Language::C,
    Language::Java,
    Language::CSharp,
    Language::Cpp,
    Language::Python,
    Language::Go,
    Language::Node,
];

impl Language {
    fn directory(self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::C => "c",
            Language::Java => "java",
            Language::CSharp => "csharp",
            Language::Cpp => "cpp",
            Language::Python => "python",
            Language::Go => "go",
            Language::Node => "node",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Language::Rust => "Rust",
            Language::C => "C",
            Language::Java => "Java",
            Language::CSharp => "C#",
            Language::Cpp => "C++",
            Language::Python => "Python",
            Language::Go => "Go",
            Language::Node => "Node.js",
        }
    }

    /// The front page of the guide, from `docs/`.
    fn guide(self) -> &'static str {
        match self {
            Language::Rust => "rust.md",
            Language::C => "c-abi.md",
            Language::Java => "java.md",
            Language::CSharp => "csharp.md",
            Language::Cpp => "cpp.md",
            Language::Python => "python.md",
            Language::Go => "go.md",
            Language::Node => "node.md",
        }
    }
}

/// What `operations.yaml` says of an operation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Entry {
    /// One line, for the index.
    short: String,
    /// What it is for, in Markdown.
    about: String,
    /// What it can destroy or change for everybody, as a `[!WARNING]`; empty if nothing.
    warning: String,
    /// What can go wrong, a point each.
    wrong: Vec<String>,
    /// The operations to read next.
    related: Vec<String>,
}

type Groups = Vec<(String, Vec<(String, Entry)>)>;

/// A field as a language has it.
struct Field {
    name: String,
    kind: String,
    text: String,
}

/// An operation as a language has it.
struct Spelled {
    /// `client.encrypt`, `kmip_encrypt`...
    call: String,
    request_type: String,
    response_type: String,
    request: Vec<Field>,
    response: Vec<Field>,
}

/// Writes the pages, or with `check` fails if one is out of date, missing or
/// without its examples.
pub(crate) fn run(root: &Path, check: bool) -> Result<(), String> {
    let spec = Spec::load(&root.join("spec"))?;
    let operations = ffi::load(root)?;
    let texts = read(root, TEXTS)?;
    let groups = entries(&texts).map_err(|e| format!("{TEXTS}: {e}"))?;
    let names = go::operation_names(&operations, &spec)?;
    covered(&operations, &groups)?;

    let mut out = Output {
        root,
        check,
        stale: Vec::new(),
        unwritten: Vec::new(),
        count: 0,
    };
    let mut summary = read(root, SUMMARY)?;
    for language in LANGUAGES {
        let sources = Sources::load(root, language, &spec)?;
        let mut spelled = BTreeMap::new();
        for operation in &operations {
            spelled.insert(
                operation.snake.as_str(),
                sources
                    .spell(operation, &names[&operation.snake].0)
                    .map_err(|e| format!("{}, {}: {e}", language.title(), operation.snake))?,
            );
        }
        for (group, entries) in &groups {
            let server = group == SERVER;
            for (snake, entry) in entries {
                let title = &names[snake].1;
                let versions = versions(&spec, title);
                let page = Page {
                    language,
                    server,
                    title,
                    versions: &versions,
                    entry,
                    spelled: &spelled[snake.as_str()],
                    names: &names,
                    groups: &groups,
                };
                out.page(&path(language, server, snake), &page)?;
            }
        }
        let index = format!("docs/{}/operations.md", language.directory());
        let text = read(root, &index)?;
        let table = index_table(&spec, &groups, &names, &spelled);
        let with = replaced(&text, "index", &table).map_err(|e| format!("{index}: {e}"))?;
        out.file(&index, &text, &with)?;
        summary = with_sidebar(&summary, language, &groups, &names)?;
    }
    let before = read(root, SUMMARY)?;
    out.file(SUMMARY, &before, &summary)?;
    out.left_over(&groups)?;
    out.finish()
}

fn read(root: &Path, name: &str) -> Result<String, String> {
    fs::read_to_string(root.join(name))
        .map(|text| text.replace("\r\n", "\n"))
        .map_err(|e| format!("{name}: {e}"))
}

/// Where the page of an operation is, from the root of the repository.
fn path(language: Language, server: bool, snake: &str) -> String {
    format!(
        "docs/{}/{}",
        language.directory(),
        from_index(server, snake)
    )
}

/// Where the page of an operation is, from the index of its language.
fn from_index(server: bool, snake: &str) -> String {
    let directory = if server { "server/" } else { "" };
    format!("operations/{directory}{}.md", snake.replace('_', "-"))
}

/// Every operation has an entry; what `operations.yaml` names exists.
fn covered(operations: &[Operation], groups: &Groups) -> Result<(), String> {
    let known = |snake: &str| operations.iter().any(|o| o.snake == snake);
    let all = || groups.iter().flat_map(|(_, entries)| entries);
    let mut wrong = Vec::new();
    for operation in operations {
        if !all().any(|(snake, _)| *snake == operation.snake) {
            wrong.push(format!("`{}` has no entry", operation.snake));
        }
    }
    for (snake, entry) in all() {
        if !known(snake) {
            wrong.push(format!("`{snake}` is not an operation of the library"));
        }
        for related in &entry.related {
            if !known(related) {
                wrong.push(format!(
                    "`{snake}`: related `{related}` is not an operation"
                ));
            }
        }
        if entry.short.is_empty() || entry.about.is_empty() || entry.wrong.is_empty() {
            wrong.push(format!(
                "`{snake}`: `short`, `about` and `wrong` are needed"
            ));
        }
    }
    if !groups.iter().any(|(group, _)| group == SERVER) {
        wrong.push(format!("there is no group `{SERVER}`"));
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!("{TEXTS}: {}", wrong.join("\n  ")))
    }
}

/// The KMIP versions that have an operation.
fn versions(spec: &Spec, title: &str) -> Vec<&'static str> {
    spec.enumerations["Operation"]
        .entries
        .values()
        .filter(|entry| entry.name == title)
        .flat_map(|entry| {
            VERSIONS
                .iter()
                .enumerate()
                .filter(|(index, _)| entry.is_in(*index))
                .map(|(_, version)| *version)
        })
        .collect()
}

// --- Writing -----------------------------------------------------------------

struct Output<'a> {
    root: &'a Path,
    check: bool,
    stale: Vec<String>,
    unwritten: Vec<String>,
    count: usize,
}

impl Output<'_> {
    fn file(&mut self, name: &str, before: &str, after: &str) -> Result<(), String> {
        if before == after {
            return Ok(());
        }
        if self.check {
            self.stale.push(name.to_string());
            return Ok(());
        }
        let path = self.root.join(name);
        let directory = path.parent().expect("a page is in a directory");
        fs::create_dir_all(directory).map_err(|e| format!("{name}: {e}"))?;
        fs::write(&path, after).map_err(|e| format!("{name}: {e}"))
    }

    fn page(&mut self, name: &str, page: &Page<'_>) -> Result<(), String> {
        self.count += 1;
        let exists = self.root.join(name).exists();
        let before = if exists {
            read(self.root, name)?
        } else {
            String::new()
        };
        let text = if exists { before.clone() } else { page.empty() };
        let text = replaced(&text, "about", &page.about()).map_err(|e| format!("{name}: {e}"))?;
        let text =
            replaced(&text, "reference", &page.reference()).map_err(|e| format!("{name}: {e}"))?;
        if let Some(wrong) = unwritten(&text) {
            self.unwritten.push(format!("{name}: {wrong}"));
        }
        self.file(name, &before, &text)
    }

    /// Pages of operations that no longer are.
    fn left_over(&mut self, groups: &Groups) -> Result<(), String> {
        for language in LANGUAGES {
            for server in [false, true] {
                let directory = format!(
                    "docs/{}/operations{}",
                    language.directory(),
                    if server { "/server" } else { "" }
                );
                let Ok(files) = fs::read_dir(self.root.join(&directory)) else {
                    continue;
                };
                for file in files {
                    let file = file.map_err(|e| e.to_string())?;
                    let name = format!("{directory}/{}", file.file_name().to_string_lossy());
                    let known = groups.iter().any(|(group, entries)| {
                        (group == SERVER) == server
                            && entries
                                .iter()
                                .any(|(snake, _)| path(language, server, snake) == name)
                    });
                    if name.ends_with(".md") && !known {
                        self.stale
                            .push(format!("{name} (of no operation: delete it)"));
                    }
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<(), String> {
        if !self.stale.is_empty() {
            return Err(format!(
                "not what the library has; run `cargo xtask operation-pages`:\n  {}",
                self.stale.join("\n  ")
            ));
        }
        if self.check && !self.unwritten.is_empty() {
            return Err(format!(
                "pages of operations without their examples:\n  {}",
                self.unwritten.join("\n  ")
            ));
        }
        println!(
            "operation-pages: {} pages; examples to be written in {}",
            self.count,
            self.unwritten.len()
        );
        Ok(())
    }
}

/// What a page lacks of what is written by hand.
fn unwritten(text: &str) -> Option<String> {
    if text.contains(TO_WRITE) {
        return Some("an example is to be written".into());
    }
    for heading in ["## Basic example", "## Advanced example"] {
        let Some((_, after)) = text.split_once(&format!("\n{heading}\n")) else {
            return Some(format!("there is no `{heading}`"));
        };
        let section = after.split("\n## ").next().unwrap_or_default();
        if !section.contains("\n```") {
            return Some(format!("`{heading}` has no code"));
        }
    }
    None
}

/// `text` with the part between `<!-- generated: name -->` and the next
/// `<!-- /generated -->` replaced.
pub(crate) fn replaced(text: &str, name: &str, with: &str) -> Result<String, String> {
    const END: &str = "<!-- /generated -->";
    let start = format!("<!-- generated: {name} -->\n");
    let at = text
        .find(&start)
        .ok_or_else(|| format!("there is no `{}`", start.trim_end()))?
        + start.len();
    let end = text[at..]
        .find(END)
        .ok_or_else(|| format!("`{}` does not end with `{END}`", start.trim_end()))?
        + at;
    Ok(format!(
        "{}\n{}\n\n{}",
        &text[..at],
        with.trim(),
        &text[end..]
    ))
}

struct Page<'a> {
    language: Language,
    server: bool,
    title: &'a str,
    versions: &'a [&'static str],
    entry: &'a Entry,
    spelled: &'a Spelled,
    names: &'a BTreeMap<String, (String, String)>,
    groups: &'a Groups,
}

impl Page<'_> {
    fn up(&self) -> &'static str {
        if self.server { "../../" } else { "../" }
    }

    fn empty(&self) -> String {
        let title = if self.server {
            format!(
                "{}, sent by the server ({})",
                self.title,
                self.language.title()
            )
        } else {
            format!("{} ({})", self.title, self.language.title())
        };
        format!(
            "# {title}\n\n<!-- generated: about -->\n<!-- /generated -->\n\n\
             ## Basic example\n\n{TO_WRITE}\n\n## Advanced example\n\n{TO_WRITE}\n\n\
             <!-- generated: reference -->\n<!-- /generated -->\n"
        )
    }

    fn about(&self) -> String {
        let up = self.up();
        let mut out = format!(
            "Part of the [{} guide]({up}../{}): [every operation]({up}operations.md).\n\n{}\n\n",
            self.language.title(),
            self.language.guide(),
            self.entry.about.trim()
        );
        if !self.entry.warning.is_empty() {
            let warning = self.entry.warning.trim().replace('\n', "\n> ");
            let _ = writeln!(out, "> [!WARNING]\n> {warning}\n");
        }
        out += "| | |\n|---|---|\n";
        let _ = writeln!(out, "| KMIP | {} |", self.versions.join(", "));
        if self.server {
            let _ = writeln!(
                out,
                "| Who sends it | The server; the client answers ([how]({up}server-requests.md)) |"
            );
        } else {
            let _ = writeln!(out, "| Call | `{}` |", self.spelled.call);
        }
        let _ = writeln!(out, "| Request | `{}` |", self.spelled.request_type);
        let _ = writeln!(out, "| Response | `{}` |", self.spelled.response_type);
        out
    }

    fn reference(&self) -> String {
        let mut out = String::new();
        let (request, response) = if self.server {
            ("What the server sends", "What the client answers")
        } else {
            ("The request", "The response")
        };
        table(&mut out, request, &self.spelled.request);
        table(&mut out, response, &self.spelled.response);
        out += "## What can go wrong\n\n";
        for wrong in &self.entry.wrong {
            let _ = writeln!(out, "- {}", wrong.trim());
        }
        if !self.entry.related.is_empty() {
            let links: Vec<String> = self
                .entry
                .related
                .iter()
                .map(|snake| {
                    // The one the client sends, if it sends it.
                    let server = !self.groups.iter().any(|(group, entries)| {
                        group != SERVER && entries.iter().any(|(known, _)| known == snake)
                    });
                    // Both are in `operations/`.
                    let path = from_index(server, snake);
                    format!(
                        "[{}]({}{})",
                        self.names[snake].1,
                        if self.server { "../" } else { "" },
                        path.trim_start_matches("operations/")
                    )
                })
                .collect();
            let _ = write!(out, "\n## Related\n\n{}.\n", links.join(", "));
        }
        out
    }
}

fn table(out: &mut String, heading: &str, fields: &[Field]) {
    let _ = write!(out, "## {heading}\n\n");
    if fields.is_empty() {
        *out += "No fields.\n\n";
        return;
    }
    *out += "| Field | Type | What it is |\n|---|---|---|\n";
    for field in fields {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | {} |",
            field.name,
            field.kind.replace('|', "\\|"),
            field.text.replace('|', "\\|")
        );
    }
    *out += "\n";
}

fn index_table(
    spec: &Spec,
    groups: &Groups,
    names: &BTreeMap<String, (String, String)>,
    spelled: &BTreeMap<&str, Spelled>,
) -> String {
    let mut out = String::new();
    for (group, entries) in groups {
        let server = group == SERVER;
        let _ = write!(out, "## {group}\n\n");
        out += if server {
            "The client answers these ([how](server-requests.md)).\n\n\
             | Operation | KMIP | What it does |\n|---|---|---|\n"
        } else {
            "| Operation | Call | KMIP | What it does |\n|---|---|---|---|\n"
        };
        for (snake, entry) in entries {
            let title = &names[snake].1;
            let versions = versions(spec, title);
            let versions = if versions.len() == VERSIONS.len() {
                "all".to_string()
            } else {
                versions.join(", ")
            };
            let _ = write!(out, "| [{title}]({}) |", from_index(server, snake));
            if !server {
                let _ = write!(out, " `{}` |", spelled[snake.as_str()].call);
            }
            let _ = writeln!(out, " {versions} | {} |", entry.short);
        }
        out += "\n";
    }
    out
}

/// The sidebar with the pages of a language under its index: the lines
/// after it that are deeper than it.
fn with_sidebar(
    summary: &str,
    language: Language,
    groups: &Groups,
    names: &BTreeMap<String, (String, String)>,
) -> Result<String, String> {
    let index = format!("](../{}/operations.md)", language.directory());
    let depth = |line: &str| line.len() - line.trim_start().len();
    let mut out = String::new();
    let mut lines = summary.lines().peekable();
    let mut found = false;
    while let Some(line) = lines.next() {
        out.push_str(line);
        out.push('\n');
        if !line.contains(&index) {
            continue;
        }
        found = true;
        let at = depth(line);
        while lines
            .peek()
            .is_some_and(|next| !next.trim().is_empty() && depth(next) > at)
        {
            lines.next();
        }
        for (group, entries) in groups {
            let server = group == SERVER;
            let _ = writeln!(out, "{}- [{group}]()", " ".repeat(at + 2));
            for (snake, _) in entries {
                let _ = writeln!(
                    out,
                    "{}- [{}](../{}/{})",
                    " ".repeat(at + 4),
                    names[snake].1,
                    language.directory(),
                    from_index(server, snake)
                );
            }
        }
    }
    if found {
        Ok(out)
    } else {
        Err(format!("{SUMMARY}: no line with `{index}`"))
    }
}

// --- The names of each language ----------------------------------------------

/// The generated sources of a language, where its names and types are.
struct Sources {
    language: Language,
    /// Request and response types by name, each field with its type.
    types: BTreeMap<String, Vec<(String, String)>>,
    /// What the header says of each field, by structure and name, without
    /// what only C needs.
    texts: BTreeMap<(String, String), String>,
}

impl Sources {
    fn load(root: &Path, language: Language, spec: &Spec) -> Result<Sources, String> {
        let header = read(root, "crates/kmipkit-ffi/include/kmipkit_operations.h")?;
        let (structures, mut texts) = c_structures(&header);
        let tags = tag_constants(language, spec)?;
        for text in texts.values_mut() {
            *text = with_constant(text, &tags);
        }
        let types = match language {
            Language::Rust => BTreeMap::new(),
            Language::C => structures,
            Language::Cpp => cpp_types(&read(
                root,
                "bindings/cpp/include/kmipkit/generated/operations.hpp",
            )?),
            Language::Java => java_types(root)?,
            Language::CSharp => csharp_types(root)?,
            Language::Python => {
                python_types(&read(root, "bindings/python/src/kmipkit/operations.py")?)
            }
            Language::Go => go_types(&read(root, "bindings/go/operations_gen.go")?),
            Language::Node => node_types(&read(root, "bindings/node/src/operations.ts")?),
        };
        Ok(Sources {
            language,
            types,
            texts,
        })
    }

    fn spell(&self, operation: &Operation, go: &str) -> Result<Spelled, String> {
        let snake = &operation.snake;
        let (call, request_type, response_type) = match self.language {
            Language::Rust => (
                format!("client.{snake}"),
                operation.request.name.clone(),
                operation.response.name.clone(),
            ),
            Language::C => (
                format!("kmip_{snake}"),
                format!("kmip_{snake}_request"),
                format!("kmip_{snake}_response"),
            ),
            Language::Cpp => (
                format!("client.{}", cpp::operation_method_name(snake)),
                format!("{go}Request"),
                format!("{go}Response"),
            ),
            Language::Java => (
                format!("client.{}", java::lower_camel(snake)),
                format!("{}Request", java::upper_camel(snake)),
                format!("{}Response", java::upper_camel(snake)),
            ),
            Language::CSharp => (
                format!("client.{}", java::upper_camel(snake)),
                format!("{}Request", java::upper_camel(snake)),
                format!("{}Response", java::upper_camel(snake)),
            ),
            Language::Python => (
                format!("client.{}", python::operation_method(snake)),
                operation.request.name.clone(),
                operation.response.name.clone(),
            ),
            Language::Go => (
                format!("client.{go}"),
                format!("{go}Request"),
                format!("{go}Response"),
            ),
            Language::Node => (
                format!("client.{}", node::camel(snake)),
                format!("{}Request", java::upper_camel(snake)),
                format!("{}Response", java::upper_camel(snake)),
            ),
        };
        let request = self.fields(&operation.request, &request_type, snake, "request")?;
        let response = self.fields(&operation.response, &response_type, snake, "response")?;
        Ok(Spelled {
            call,
            request_type,
            response_type,
            request,
            response,
        })
    }

    fn fields(
        &self,
        payload: &Payload,
        declared: &str,
        snake: &str,
        side: &str,
    ) -> Result<Vec<Field>, String> {
        let structure = format!("kmip_{snake}_{side}");
        payload
            .fields
            .iter()
            .map(|field| {
                let name = match self.language {
                    Language::Rust | Language::C | Language::Python => field.name.clone(),
                    Language::Cpp => cpp::member(&field.name).to_string(),
                    Language::Java => java::lower_camel(&field.name),
                    Language::Node => node::camel(&field.name),
                    Language::CSharp => java::upper_camel(&field.name),
                    Language::Go => go::field_name(&field.name),
                };
                let kind = if self.language == Language::Rust {
                    field.rust_type.clone()
                } else {
                    // Go writes some words in capitals (`IVCounterNonce`).
                    self.types
                        .get(declared)
                        .and_then(|fields| {
                            fields
                                .iter()
                                .find(|(known, _)| known.eq_ignore_ascii_case(&name))
                        })
                        .map(|(_, kind)| kind.clone())
                        .ok_or_else(|| format!("{declared} has no `{name}` in its source"))?
                };
                let name = self
                    .types
                    .get(declared)
                    .and_then(|fields| {
                        fields
                            .iter()
                            .find(|(known, _)| known.eq_ignore_ascii_case(&name))
                    })
                    .map_or(name, |(known, _)| known.clone());
                let mut text = if self.language == Language::Rust {
                    field.docs.join(" ")
                } else {
                    self.texts
                        .get(&(structure.clone(), field.name.clone()))
                        .cloned()
                        .ok_or_else(|| format!("{structure}.{} is not documented", field.name))?
                };
                if self.language == Language::Cpp {
                    // The enumerations that may be absent are a `std::optional`, not a number.
                    text = text.replace("; 0 if absent.", ".");
                }
                if side == "request" && required(&field.rust_type) {
                    text = format!("**Required.** {text}");
                }
                Ok(Field { name, kind, text })
            })
            .collect()
    }
}

/// Whether a field of a request must be given: its Rust type has no way to
/// say that it is not. (Bytes have no list that may be empty: without them
/// the request is refused.)
fn required(rust_type: &str) -> bool {
    rust_type == "Vec<u8>"
        || !["Option<", "Vec<", "Attributes", "bool"]
            .iter()
            .any(|start| rust_type.starts_with(start))
}

/// The structures of the header with the type of each field, and what it
/// says of each.
#[allow(clippy::type_complexity)]
fn c_structures(
    header: &str,
) -> (
    BTreeMap<String, Vec<(String, String)>>,
    BTreeMap<(String, String), String>,
) {
    let mut types: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut texts = BTreeMap::new();
    let mut structure: Option<String> = None;
    let mut docs: Vec<String> = Vec::new();
    for line in header.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("typedef struct ") {
            structure = rest.strip_suffix(" {").map(str::to_string);
            docs.clear();
            continue;
        }
        let Some(name) = &structure else { continue };
        if line.starts_with('}') {
            structure = None;
        } else if let Some(doc) = line.strip_prefix("/**") {
            docs.clear();
            let doc = doc.trim_end_matches("*/").trim();
            if !doc.is_empty() {
                docs.push(doc.to_string());
            }
        } else if line == "*/" {
        } else if let Some(doc) = line.strip_prefix('*') {
            docs.push(doc.trim().to_string());
        } else if let Some(declaration) = line.strip_suffix(';') {
            let at = declaration
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |at| at + 1);
            let (kind, field) = declaration.split_at(at);
            types
                .entry(name.clone())
                .or_default()
                .push((field.to_string(), kind.trim().to_string()));
            let text: Vec<String> = std::mem::take(&mut docs)
                .into_iter()
                .filter(|line| !java::is_c_note(line))
                .map(|line| line.replace("; null if absent.", "."))
                .collect();
            texts.insert((name.clone(), field.to_string()), text.join(" "));
        }
    }
    (types, texts)
}

/// The constant of each tag in `language`, by its Rust name: `RngParameters`,
/// `TagRNGParameters` in Go.
fn tag_constants(language: Language, spec: &Spec) -> Result<BTreeMap<String, String>, String> {
    let go = go::tag_names(spec)?;
    let mut constants = BTreeMap::new();
    for entry in spec.tags.entries.values() {
        let rust = ident::camel("Tag", &entry.name)?;
        let constant = match language {
            Language::Rust => format!("Tag::{rust}"),
            Language::Cpp => format!("Tag::{}", cpp::cpp_pascal(&entry.name)?),
            Language::C => format!("KMIP_TAG_{}", ffi::screaming(&entry.name)),
            Language::Java | Language::Python | Language::Node => {
                format!("Tag.{}", ffi::screaming(&entry.name))
            }
            Language::CSharp => format!("Tag.{rust}"),
            Language::Go => format!("Tag{}", go[&rust.to_ascii_lowercase()]),
        };
        constants.insert(rust, constant);
    }
    Ok(constants)
}

/// A text of the header with the constant of the tag it names.
fn with_constant(text: &str, tags: &BTreeMap<String, String>) -> String {
    let Some((before, rest)) = text.split_once("with tag `") else {
        return text.to_string();
    };
    let tag = rest.split('`').next().unwrap_or(rest);
    let name = tags.get(tag).map_or(tag, String::as_str);
    format!("{before}with tag `{name}{}", &rest[tag.len()..])
}

/// The dataclasses of `operations.py`: `    name: type = default`.
fn python_types(source: &str) -> BTreeMap<String, Vec<(String, String)>> {
    let mut types: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut class = String::new();
    let mut documentation = false;
    for line in source.lines() {
        if let Some(rest) = line.strip_prefix("class ") {
            class = rest
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            continue;
        }
        if !line.starts_with(' ') && !line.is_empty() {
            class.clear();
        }
        if line.matches("\"\"\"").count() == 1 {
            documentation = !documentation;
            continue;
        }
        let Some(declaration) = line.strip_prefix("    ") else {
            continue;
        };
        if documentation
            || class.is_empty()
            || !declaration.starts_with(|c: char| c.is_ascii_lowercase())
        {
            continue;
        }
        if let Some((name, rest)) = declaration.split_once(": ")
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            let kind = rest.split(" = ").next().unwrap_or(rest);
            types
                .entry(class.clone())
                .or_default()
                .push((name.to_string(), kind.to_string()));
        }
    }
    types
}

/// The interfaces of `operations.ts`: `  name?: type;`. The fields of a
/// request are those of `XFields`, which its constructor takes: any that is
/// not required may be left out, `null` or `undefined`, so its type does not
/// say so.
fn node_types(source: &str) -> BTreeMap<String, Vec<(String, String)>> {
    let mut types: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut interface: Option<String> = None;
    for line in source.lines() {
        if let Some(rest) = line.strip_prefix("export interface ") {
            interface = rest.strip_suffix(" {").map(|name| {
                name.strip_suffix("Fields").map_or_else(
                    || name.to_string(),
                    |operation| format!("{operation}Request"),
                )
            });
        } else if line == "}" {
            interface = None;
        } else if let Some(name) = &interface
            && let Some((field, kind)) = line
                .strip_prefix("  ")
                .and_then(|line| line.strip_suffix(';'))
                .and_then(|line| line.split_once(": "))
        {
            let field = field.trim_start_matches("readonly ").trim_end_matches('?');
            types
                .entry(name.clone())
                .or_default()
                .push((field.to_string(), kind.replace(" | null | undefined", "")));
        }
    }
    types
}

/// The structures of `bindings/cpp/include/kmipkit/generated/operations.hpp`.
fn cpp_types(source: &str) -> BTreeMap<String, Vec<(String, String)>> {
    let mut types: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut structure: Option<String> = None;
    for line in source.lines() {
        if let Some(rest) = line.strip_prefix("struct ")
            && let Some(name) = rest.strip_suffix(" {")
            && (name.ends_with("Request") || name.ends_with("Response"))
        {
            structure = Some(name.to_string());
            continue;
        }
        let Some(name) = &structure else { continue };
        if line.starts_with("};") {
            structure = None;
            continue;
        }
        let Some(declaration) = line.strip_prefix("    ") else {
            continue;
        };
        if declaration.starts_with("//")
            || declaration.starts_with("static ")
            || declaration.starts_with("void ")
            || declaration.starts_with("using ")
            || declaration.is_empty()
        {
            continue;
        }
        if let Some(without_init) = declaration.strip_suffix("{};")
            && let Some((kind, field)) = without_init.rsplit_once(' ')
        {
            types
                .entry(name.clone())
                .or_default()
                .push((field.trim().to_string(), kind.trim().to_string()));
        }
    }
    types
}

/// The structures of `operations_gen.go`.
fn go_types(source: &str) -> BTreeMap<String, Vec<(String, String)>> {
    let mut types: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut structure: Option<String> = None;
    for line in source.lines() {
        if let Some(rest) = line.strip_prefix("type ") {
            structure = rest.strip_suffix(" struct {").map(str::to_string);
            continue;
        }
        let Some(name) = &structure else { continue };
        if line.starts_with('}') {
            structure = None;
            continue;
        }
        let line = line.trim();
        if line.starts_with("//") {
            continue;
        }
        if let Some((field, kind)) = line.split_once(' ') {
            types
                .entry(name.clone())
                .or_default()
                .push((field.to_string(), kind.trim().to_string()));
        }
    }
    types
}

/// The generated classes of Java: the private fields of a request, the
/// components of the record of a response.
fn java_types(root: &Path) -> Result<BTreeMap<String, Vec<(String, String)>>, String> {
    let mut types = BTreeMap::new();
    let directory = root.join("bindings/java/src/main/java/io/github/kmipkit");
    let files = fs::read_dir(&directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    for file in files {
        let path = file.map_err(|e| e.to_string())?.path();
        let class = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if !class.ends_with("Request") && !class.ends_with("Response") {
            continue;
        }
        let source = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut fields = Vec::new();
        let mut record = false;
        for line in source.lines() {
            if line.starts_with("public record ") {
                record = true;
                // `public record PingResponse(byte[] rawTtlv, ...`
                continue;
            }
            let trimmed = line.trim();
            let declaration = if record {
                let end = trimmed.contains(')');
                let declaration = trimmed
                    .split(')')
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches(',');
                record = !end;
                Some(declaration)
            } else {
                line.strip_prefix("    private ")
                    .filter(|rest| !rest.starts_with("static"))
                    .and_then(|rest| rest.strip_suffix(';'))
            };
            if let Some((kind, name)) = declaration.and_then(|text| text.rsplit_once(' ')) {
                fields.push((name.to_string(), kind.to_string()));
            }
        }
        types.insert(class, fields);
    }
    Ok(types)
}

/// The generated classes of C#: the public auto-properties of each request and response.
fn csharp_types(root: &Path) -> Result<BTreeMap<String, Vec<(String, String)>>, String> {
    let mut types = BTreeMap::new();
    let directory = root.join("bindings/csharp/src/KmipKit/Generated/Operations");
    let files = fs::read_dir(&directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    for file in files {
        let path = file.map_err(|e| e.to_string())?.path();
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(class) = file_name.strip_suffix(".g.cs") else {
            continue;
        };
        if !class.ends_with("Request") && !class.ends_with("Response") {
            continue;
        }
        let source = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut fields = Vec::new();
        for line in source.lines() {
            let Some(rest) = line.strip_prefix("    public ") else {
                continue;
            };
            if rest.starts_with("override ")
                || rest.starts_with("static ")
                || rest.starts_with("const ")
            {
                continue;
            }
            let Some((decl, _)) = rest.split_once(" { get;") else {
                continue;
            };
            if let Some((kind, name)) = decl.trim().rsplit_once(' ') {
                fields.push((name.to_string(), kind.trim().to_string()));
            }
        }
        types.insert(class.to_string(), fields);
    }
    Ok(types)
}

// --- operations.yaml -----------------------------------------------------------

/// The line of each operation of the specification, as `docs/operations.yaml`
/// has it: `(Rust variant, line)`. Of one that both sides send, the line it has
/// as a request of the client.
pub(crate) fn lines(root: &Path, operations: &[String]) -> Result<Vec<(String, String)>, String> {
    let groups = entries(&read(root, TEXTS)?).map_err(|e| format!("{TEXTS}: {e}"))?;
    let entries: Vec<_> = groups.iter().flat_map(|(_, entries)| entries).collect();
    let of = |name: &String| {
        let variant = ident::camel("Operation", name)?;
        let snake = ffi::snake(&variant);
        let found = entries.iter().find(|(of, _)| *of == snake);
        let (_, entry) = found.ok_or_else(|| format!("{TEXTS} has no `{snake}`"))?;
        Ok((variant, entry.short.clone()))
    };
    operations.iter().map(of).collect()
}

enum Node {
    Text(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

fn entries(text: &str) -> Result<Groups, String> {
    let mut parser = Parser::new_from_str(text);
    let mut next = || match parser.next_event() {
        Some(Ok((event, _))) => Ok(event),
        Some(Err(error)) => Err(format!("line {}: {}", error.marker().line(), error.info())),
        None => Err("the text ends too soon".to_string()),
    };
    loop {
        let event = next()?;
        if !matches!(event, Event::StreamStart | Event::DocumentStart(_)) {
            let Node::Map(groups) = node(&mut next, event)? else {
                return Err("a mapping of groups is expected".into());
            };
            return groups
                .into_iter()
                .map(|(group, node)| {
                    let Node::Map(operations) = node else {
                        return Err(format!("{group}: a mapping of operations is expected"));
                    };
                    let operations = operations
                        .into_iter()
                        .map(|(snake, node)| {
                            let entry = entry(node).map_err(|e| format!("{snake}: {e}"))?;
                            Ok((snake, entry))
                        })
                        .collect::<Result<_, String>>()?;
                    Ok((group, operations))
                })
                .collect();
        }
    }
}

fn node<'a>(
    next: &mut impl FnMut() -> Result<Event<'a>, String>,
    event: Event<'a>,
) -> Result<Node, String> {
    match event {
        Event::Scalar(text, ..) => Ok(Node::Text(text.into_owned())),
        Event::SequenceStart(..) => {
            let mut items = Vec::new();
            loop {
                match next()? {
                    Event::SequenceEnd => return Ok(Node::List(items)),
                    event => items.push(node(next, event)?),
                }
            }
        }
        Event::MappingStart(..) => {
            let mut entries = Vec::new();
            loop {
                match next()? {
                    Event::MappingEnd => return Ok(Node::Map(entries)),
                    Event::Scalar(key, ..) => {
                        let event = next()?;
                        entries.push((key.into_owned(), node(next, event)?));
                    }
                    _ => return Err("a key is a text".into()),
                }
            }
        }
        _ => Err("a value was expected".into()),
    }
}

fn entry(node: Node) -> Result<Entry, String> {
    let Node::Map(keys) = node else {
        return Err("a mapping is expected".into());
    };
    let list = |items: Vec<Node>| -> Result<Vec<String>, String> {
        items
            .into_iter()
            .map(|item| match item {
                Node::Text(text) => Ok(text),
                _ => Err("a list of texts is expected (quote one with `: `)".to_string()),
            })
            .collect()
    };
    let mut entry = Entry::default();
    for (key, value) in keys {
        match (key.as_str(), value) {
            ("short", Node::Text(text)) => entry.short = text,
            ("about", Node::Text(text)) => entry.about = text,
            ("warning", Node::Text(text)) => entry.warning = text,
            ("wrong", Node::List(items)) => entry.wrong = list(items)?,
            ("related", Node::List(items)) => entry.related = list(items)?,
            _ => return Err(format!("`{key}`: not a key, or not its type of value")),
        }
    }
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_has_no_way_to_be_absent_is_required() {
        for rust_type in ["Vec<u8>", "Enumerated<ObjectType>", "i32", "Identifier"] {
            assert!(required(rust_type), "{rust_type}");
        }
        for rust_type in ["Option<Vec<u8>>", "Vec<Vec<u8>>", "Vec<Attribute>", "bool"] {
            assert!(!required(rust_type), "{rust_type}");
        }
    }

    #[test]
    fn the_texts_are_read() {
        let groups = entries(
            "Keys:\n  create:\n    short: Makes one.\n    about: |\n      One.\n\n      Two.\n    \
             wrong:\n      - No.\n    related: [get]\n",
        )
        .unwrap();
        assert_eq!(groups[0].0, "Keys");
        let (snake, entry) = &groups[0].1[0];
        assert_eq!(snake, "create");
        assert_eq!(entry.about, "One.\n\nTwo.\n");
        assert_eq!(entry.related, ["get"]);
        assert!(entries("Keys:\n  create:\n    shrot: x\n").is_err());
    }

    #[test]
    fn only_the_generated_part_changes() {
        let text = "a\n<!-- generated: about -->\nold\n<!-- /generated -->\nb\n";
        let new = replaced(text, "about", "new\n").unwrap();
        assert_eq!(
            new,
            "a\n<!-- generated: about -->\n\nnew\n\n<!-- /generated -->\nb\n"
        );
        assert_eq!(replaced(&new, "about", "new").unwrap(), new);
        assert!(replaced(text, "reference", "x").is_err());
    }

    #[test]
    fn a_page_needs_code_in_both_examples() {
        let page = |basic: &str, advanced: &str| {
            format!("# X\n\n## Basic example\n\n{basic}\n\n## Advanced example\n\n{advanced}\n")
        };
        let code = "Text.\n\n```rust\nx();\n```";
        assert_eq!(unwritten(&page(code, code)), None);
        assert!(unwritten(&page(code, "Text.")).is_some());
        assert!(unwritten(&page(TO_WRITE, code)).is_some());
    }

    #[test]
    fn each_language_says_its_types() {
        let python = python_types(
            "class EncryptRequest(Request):\n    \"\"\"Doc\n\n    data: not this\n    \"\"\"\n\n    \
             data: bytes | None = field(default=None)\n",
        );
        assert_eq!(
            python["EncryptRequest"],
            [("data".to_string(), "bytes | None".to_string())]
        );
        let go = go_types("type EncryptRequest struct {\n\t// Data.\n\tIVCounterNonce []byte\n}\n");
        assert_eq!(
            go["EncryptRequest"],
            [("IVCounterNonce".to_string(), "[]byte".to_string())]
        );
        let node = node_types(
            "export interface EncryptFields {\n  /** *Data*. */\n  data?: Data;\n}\n\
             export interface EncryptRequest extends EncryptFields {}\n\
             export interface EncryptResponse {\n  readonly data: Buffer | undefined;\n}\n",
        );
        assert_eq!(
            node["EncryptRequest"],
            [("data".to_string(), "Data".to_string())]
        );
        assert_eq!(
            node["EncryptResponse"],
            [("data".to_string(), "Buffer | undefined".to_string())]
        );
        let (types, texts) = c_structures(
            "typedef struct kmip_x_request {\n    /**\n     * *Data*.\n     * Null if absent.\n     \
             */\n    const kmip_item *data;\n} kmip_x_request;\n",
        );
        assert_eq!(
            types["kmip_x_request"],
            [("data".to_string(), "const kmip_item *".to_string())]
        );
        assert_eq!(texts[&("kmip_x_request".into(), "data".into())], "*Data*.");
        let cpp = cpp_types(
            "struct EncryptRequest {\n    /// Data.\n    std::optional<OperationData> data{};\n    static constexpr int operation = 1;\n    void wipe() noexcept;\n};\n",
        );
        assert_eq!(
            cpp["EncryptRequest"],
            [(
                "data".to_string(),
                "std::optional<OperationData>".to_string()
            )]
        );
    }

    #[test]
    fn a_page_names_the_constant_of_a_tag() {
        let tags = BTreeMap::from([("RngParameters".to_string(), "TagRNGParameters".to_string())]);
        assert_eq!(
            with_constant("One. Items with tag `RngParameters`.", &tags),
            "One. Items with tag `TagRNGParameters`."
        );
        assert_eq!(with_constant("The `Data`.", &tags), "The `Data`.");
    }

    #[test]
    fn the_names_of_the_files_have_hyphens() {
        assert_eq!(
            path(Language::Go, true, "set_endpoint_role"),
            "docs/go/operations/server/set-endpoint-role.md"
        );
    }
}
